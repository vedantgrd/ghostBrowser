"""Chromium (Google Chrome & Microsoft Edge) read-only SQLite parsers."""

import sqlite3
from pathlib import Path
from typing import Dict, List, Any

from ..timestamps import from_webkit_microseconds
from ..privacy import extract_domain, redact_cookie_value, is_sensitive_cookie_name


def _open_readonly(path: Path) -> sqlite3.Connection:
    uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
    conn.row_factory = sqlite3.Row
    return conn


def parse_chromium_history(path: Path, browser_name: str = "chrome", is_synthetic: int = 0) -> List[Dict[str, Any]]:
    """Parse Chromium History database (urls, visits, downloads)."""
    results: List[Dict[str, Any]] = []
    conn = None
    try:
        conn = _open_readonly(path)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {r[0].lower() for r in cur.fetchall()}

        # 1. URLs + Visits
        if "urls" in tables:
            has_visits = "visits" in tables
            if has_visits:
                cur.execute("""
                    SELECT u.id as url_id, u.url, u.title, u.visit_count, u.typed_count,
                           u.last_visit_time, v.id as visit_id, v.visit_time, v.from_visit, v.transition
                    FROM urls u
                    LEFT JOIN visits v ON v.url = u.id
                    ORDER BY COALESCE(v.visit_time, u.last_visit_time) DESC
                """)
            else:
                cur.execute("""
                    SELECT id as url_id, url, title, visit_count, typed_count, last_visit_time,
                           NULL as visit_id, NULL as visit_time, NULL as from_visit, NULL as transition
                    FROM urls
                    ORDER BY last_visit_time DESC
                """)

            for row in cur.fetchall():
                raw_ts = row["visit_time"] if row["visit_time"] else row["last_visit_time"]
                dt, orig_ts, ts_fmt = from_webkit_microseconds(raw_ts)
                url = row["url"] or ""
                src_id = f"urls.id={row['url_id']}"
                if row["visit_id"] is not None:
                    src_id += f", visits.id={row['visit_id']}"

                results.append({
                    "artifact_type": "history",
                    "browser_name": browser_name,
                    "url": url,
                    "domain": extract_domain(url),
                    "title": row["title"] or "",
                    "artifact_timestamp": dt,
                    "original_timestamp": orig_ts,
                    "timestamp_format": ts_fmt,
                    "source_identifier": src_id,
                    "recovery_method": "direct_parse",
                    "evidence_status": "confirmed",
                    "confidence": 1.0,
                    "is_synthetic": is_synthetic,
                    "raw_metadata": {
                        "visit_count": row["visit_count"],
                        "typed_count": row["typed_count"],
                        "from_visit": row["from_visit"],
                        "transition": row["transition"],
                        "source_table": "urls/visits",
                    },
                })

        # 2. Downloads
        if "downloads" in tables:
            cur.execute("PRAGMA table_info(downloads)")
            cols = {r[1].lower() for r in cur.fetchall()}
            has_chain = "downloads_url_chains" in tables

            url_chains: Dict[int, List[str]] = {}
            if has_chain:
                cur.execute("SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index")
                for r in cur.fetchall():
                    url_chains.setdefault(r["id"], []).append(r["url"])

            select_cols = [
                "id",
                "target_path" if "target_path" in cols else "'' as target_path",
                "start_time" if "start_time" in cols else "0 as start_time",
                "end_time" if "end_time" in cols else "0 as end_time",
                "received_bytes" if "received_bytes" in cols else "0 as received_bytes",
                "total_bytes" if "total_bytes" in cols else "0 as total_bytes",
                "state" if "state" in cols else "0 as state",
                "mime_type" if "mime_type" in cols else "'' as mime_type",
                "tab_url" if "tab_url" in cols else "'' as tab_url",
                "referrer" if "referrer" in cols else "'' as referrer",
            ]
            cur.execute(f"SELECT {', '.join(select_cols)} FROM downloads")
            state_map = {0: "in_progress", 1: "complete", 2: "cancelled", 3: "interrupted", 4: "interrupted_danger"}

            for row in cur.fetchall():
                dt, orig_ts, ts_fmt = from_webkit_microseconds(row["start_time"])
                end_dt, _, _ = from_webkit_microseconds(row["end_time"])
                chain = url_chains.get(row["id"], [])
                dl_url = chain[-1] if chain else (row["tab_url"] or "")
                target_path = row["target_path"] or ""
                filename = Path(target_path).name if target_path else "unknown_download"

                results.append({
                    "artifact_type": "download",
                    "browser_name": browser_name,
                    "url": dl_url,
                    "domain": extract_domain(dl_url or row["tab_url"]),
                    "title": filename,
                    "artifact_timestamp": dt,
                    "original_timestamp": orig_ts,
                    "timestamp_format": ts_fmt,
                    "source_identifier": f"downloads.id={row['id']}",
                    "recovery_method": "direct_parse",
                    "evidence_status": "confirmed",
                    "confidence": 1.0,
                    "is_synthetic": is_synthetic,
                    "raw_metadata": {
                        "target_path": target_path,
                        "filename": filename,
                        "received_bytes": row["received_bytes"],
                        "total_bytes": row["total_bytes"],
                        "mime_type": row["mime_type"],
                        "state": state_map.get(row["state"], str(row["state"])),
                        "end_time_utc": end_dt.isoformat() if end_dt else None,
                        "tab_url": row["tab_url"],
                        "referrer": row["referrer"],
                        "url_chain": chain,
                    },
                })
    finally:
        if conn:
            conn.close()
    return results


def parse_chromium_cookies(path: Path, browser_name: str = "chrome", is_synthetic: int = 0) -> List[Dict[str, Any]]:
    """Parse Chromium Cookies SQLite database with automatic value redaction."""
    results: List[Dict[str, Any]] = []
    conn = None
    try:
        conn = _open_readonly(path)
        cur = conn.cursor()
        cur.execute("PRAGMA table_info(cookies)")
        cols = {r[1].lower() for r in cur.fetchall()}
        if not cols:
            return results

        select_cols = [
            "host_key" if "host_key" in cols else "'' as host_key",
            "name" if "name" in cols else "'' as name",
            "path" if "path" in cols else "'/' as path",
            "creation_utc" if "creation_utc" in cols else "0 as creation_utc",
            "expires_utc" if "expires_utc" in cols else "0 as expires_utc",
            "last_access_utc" if "last_access_utc" in cols else "0 as last_access_utc",
            "is_secure" if "is_secure" in cols else "0 as is_secure",
            "is_httponly" if "is_httponly" in cols else "0 as is_httponly",
            "samesite" if "samesite" in cols else "-1 as samesite",
            "length(value) as val_len" if "value" in cols else "0 as val_len",
        ]
        cur.execute(f"SELECT rowid, {', '.join(select_cols)} FROM cookies")
        samesite_map = {-1: "unspecified", 0: "none", 1: "lax", 2: "strict"}

        for row in cur.fetchall():
            dt, orig_ts, ts_fmt = from_webkit_microseconds(row["last_access_utc"] or row["creation_utc"])
            created_dt, _, _ = from_webkit_microseconds(row["creation_utc"])
            expires_dt, _, _ = from_webkit_microseconds(row["expires_utc"])
            domain = (row["host_key"] or "").lstrip(".").lower()
            name = row["name"] or ""

            results.append({
                "artifact_type": "cookie",
                "browser_name": browser_name,
                "url": f"https://{domain}{row['path']}" if domain else "",
                "domain": domain,
                "title": name,
                "artifact_timestamp": dt,
                "original_timestamp": orig_ts,
                "timestamp_format": ts_fmt,
                "source_identifier": f"cookies.rowid={row['rowid']}",
                "recovery_method": "direct_parse",
                "evidence_status": "confirmed",
                "confidence": 0.95,
                "is_synthetic": is_synthetic,
                "raw_metadata": {
                    "host_key": row["host_key"],
                    "cookie_name": name,
                    "path": row["path"],
                    "value_preview": redact_cookie_value(name, int(row["val_len"] or 0)),
                    "is_sensitive": is_sensitive_cookie_name(name),
                    "is_secure": bool(row["is_secure"]),
                    "is_httponly": bool(row["is_httponly"]),
                    "samesite": samesite_map.get(row["samesite"], str(row["samesite"])),
                    "created_utc": created_dt.isoformat() if created_dt else None,
                    "expires_utc": expires_dt.isoformat() if expires_dt else None,
                },
            })
    finally:
        if conn:
            conn.close()
    return results
