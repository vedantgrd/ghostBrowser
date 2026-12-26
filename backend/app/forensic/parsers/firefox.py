"""Mozilla Firefox read-only SQLite parsers (places.sqlite, cookies.sqlite)."""

import sqlite3
from pathlib import Path
from typing import Dict, List, Any

from ..timestamps import from_prtime_microseconds, from_unix_auto
from ..privacy import extract_domain, redact_cookie_value, is_sensitive_cookie_name


def _open_readonly(path: Path) -> sqlite3.Connection:
    uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
    conn.row_factory = sqlite3.Row
    return conn


def parse_firefox_places(path: Path, is_synthetic: int = 0) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    conn = None
    try:
        conn = _open_readonly(path)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {r[0].lower() for r in cur.fetchall()}

        if "moz_places" in tables:
            has_hv = "moz_historyvisits" in tables
            if has_hv:
                cur.execute("""
                    SELECT p.id as place_id, p.url, p.title, p.visit_count, p.typed,
                           p.last_visit_date, hv.id as visit_id, hv.visit_date, hv.from_visit, hv.visit_type
                    FROM moz_places p
                    LEFT JOIN moz_historyvisits hv ON hv.place_id = p.id
                    ORDER BY COALESCE(hv.visit_date, p.last_visit_date) DESC
                """)
            else:
                cur.execute("""
                    SELECT id as place_id, url, title, visit_count, typed, last_visit_date,
                           NULL as visit_id, NULL as visit_date, NULL as from_visit, NULL as visit_type
                    FROM moz_places
                    ORDER BY last_visit_date DESC
                """)

            for row in cur.fetchall():
                raw_ts = row["visit_date"] if row["visit_date"] else row["last_visit_date"]
                dt, orig_ts, ts_fmt = from_prtime_microseconds(raw_ts)
                url = row["url"] or ""
                src_id = f"moz_places.id={row['place_id']}"
                if row["visit_id"] is not None:
                    src_id += f", moz_historyvisits.id={row['visit_id']}"

                results.append({
                    "artifact_type": "history",
                    "browser_name": "firefox",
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
                        "typed": bool(row["typed"]),
                        "from_visit": row["from_visit"],
                        "visit_type": row["visit_type"],
                        "source_table": "moz_places/moz_historyvisits",
                    },
                })
    finally:
        if conn:
            conn.close()
    return results


def parse_firefox_cookies(path: Path, is_synthetic: int = 0) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    conn = None
    try:
        conn = _open_readonly(path)
        cur = conn.cursor()
        cur.execute("PRAGMA table_info(moz_cookies)")
        cols = {r[1].lower() for r in cur.fetchall()}
        if not cols:
            return results

        select_cols = [
            "host" if "host" in cols else "'' as host",
            "name" if "name" in cols else "'' as name",
            "path" if "path" in cols else "'/' as path",
            "creationTime" if "creationtime" in cols else "0 as creationTime",
            "expiry" if "expiry" in cols else "0 as expiry",
            "lastAccessed" if "lastaccessed" in cols else "0 as lastAccessed",
            "isSecure" if "issecure" in cols else "0 as isSecure",
            "isHttpOnly" if "ishttponly" in cols else "0 as isHttpOnly",
            "sameSite" if "samesite" in cols else "0 as sameSite",
            "length(value) as val_len" if "value" in cols else "0 as val_len",
        ]
        cur.execute(f"SELECT rowid, {', '.join(select_cols)} FROM moz_cookies")
        samesite_map = {0: "none", 1: "lax", 2: "strict"}

        for row in cur.fetchall():
            dt, orig_ts, ts_fmt = from_prtime_microseconds(row["lastAccessed"] or row["creationTime"])
            created_dt, _, _ = from_prtime_microseconds(row["creationTime"])
            exp_dt, _, _ = from_unix_auto(row["expiry"])
            domain = (row["host"] or "").lstrip(".").lower()
            name = row["name"] or ""

            results.append({
                "artifact_type": "cookie",
                "browser_name": "firefox",
                "url": f"https://{domain}{row['path']}" if domain else "",
                "domain": domain,
                "title": name,
                "artifact_timestamp": dt,
                "original_timestamp": orig_ts,
                "timestamp_format": ts_fmt,
                "source_identifier": f"moz_cookies.rowid={row['rowid']}",
                "recovery_method": "direct_parse",
                "evidence_status": "confirmed",
                "confidence": 0.95,
                "is_synthetic": is_synthetic,
                "raw_metadata": {
                    "host_key": row["host"],
                    "cookie_name": name,
                    "path": row["path"],
                    "value_preview": redact_cookie_value(name, int(row["val_len"] or 0)),
                    "is_sensitive": is_sensitive_cookie_name(name),
                    "is_secure": bool(row["isSecure"]),
                    "is_httponly": bool(row["isHttpOnly"]),
                    "samesite": samesite_map.get(row["sameSite"], str(row["sameSite"])),
                    "created_utc": created_dt.isoformat() if created_dt else None,
                    "expires_utc": exp_dt.isoformat() if exp_dt else None,
                },
            })
    finally:
        if conn:
            conn.close()
    return results
