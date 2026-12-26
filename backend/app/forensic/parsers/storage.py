"""Local Storage, IndexedDB, and Session Restore artifact parsers."""

import json
import sqlite3
from pathlib import Path
from typing import Dict, List, Any

from ..timestamps import from_iso, from_unix_auto
from ..privacy import extract_domain


def parse_storage_or_session(path: Path, file_type: str, default_browser: str = "chrome") -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    if path.suffix.lower() in (".sqlite", ".db", ".sqlite3"):
        return _parse_firefox_webappsstore(path)

    if path.suffix.lower() != ".json":
        return results

    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return results

    is_syn = 1 if (isinstance(payload, dict) and payload.get("synthetic")) else 0
    browser = (payload.get("browser") if isinstance(payload, dict) else None) or default_browser

    # Session restore JSON (GhostBrowser normalized or Firefox-like windows/tabs)
    if file_type == "session" or (isinstance(payload, dict) and ("windows" in payload or "tabs" in payload or "sessions" in payload)):
        tabs = []
        if isinstance(payload, dict):
            if "tabs" in payload:
                tabs.extend(payload["tabs"])
            if "sessions" in payload:
                tabs.extend(payload["sessions"])
            for w_idx, win in enumerate(payload.get("windows", [])):
                for t in win.get("tabs", []):
                    t_copy = dict(t)
                    t_copy.setdefault("window_index", w_idx)
                    tabs.append(t_copy)
        elif isinstance(payload, list):
            tabs = payload

        for idx, t in enumerate(tabs):
            if not isinstance(t, dict):
                continue
            url = t.get("url", "")
            title = t.get("title", "")
            raw_ts = t.get("timestamp") or t.get("last_accessed")
            if isinstance(raw_ts, str):
                dt, orig_ts, ts_fmt = from_iso(raw_ts)
            else:
                dt, orig_ts, ts_fmt = from_unix_auto(raw_ts)

            results.append({
                "artifact_type": "session",
                "browser_name": t.get("browser", browser),
                "url": url,
                "domain": extract_domain(url),
                "title": title or "session_tab",
                "artifact_timestamp": dt,
                "original_timestamp": orig_ts,
                "timestamp_format": ts_fmt,
                "source_identifier": f"{path.name}:tab[{idx}]",
                "recovery_method": "direct_parse",
                "evidence_status": "confirmed" if dt else "uncertain",
                "confidence": 0.9 if url else 0.5,
                "is_synthetic": 1 if (is_syn or t.get("synthetic")) else 0,
                "raw_metadata": {
                    "window_index": t.get("window_index", 0),
                    "closed": bool(t.get("closed", False)),
                    "pinned": bool(t.get("pinned", False)),
                    "referrer": t.get("referrer", ""),
                },
            })
        return results

    # Local Storage / IndexedDB JSON
    items = []
    if isinstance(payload, dict):
        items = payload.get("local_storage", payload.get("items", payload.get("origins", [])))
    elif isinstance(payload, list):
        items = payload

    for idx, it in enumerate(items):
        if not isinstance(it, dict):
            continue
        origin = it.get("origin") or it.get("url") or ""
        key = it.get("key") or it.get("name") or "storage_key"
        raw_ts = it.get("timestamp") or it.get("modified_at")
        if isinstance(raw_ts, str):
            dt, orig_ts, ts_fmt = from_iso(raw_ts)
        else:
            dt, orig_ts, ts_fmt = from_unix_auto(raw_ts)

        # Redact values that look sensitive
        val = str(it.get("value_preview", it.get("value", "")))
        if any(h in key.lower() for h in ("token", "auth", "secret", "jwt", "session", "pass")):
            val = "[REDACTED sensitive storage value]"
        elif len(val) > 120:
            val = val[:117] + "..."

        results.append({
            "artifact_type": it.get("artifact_type", "local_storage"),
            "browser_name": it.get("browser", browser),
            "url": origin,
            "domain": extract_domain(origin),
            "title": key,
            "artifact_timestamp": dt,
            "original_timestamp": orig_ts,
            "timestamp_format": ts_fmt,
            "source_identifier": f"{path.name}:item[{idx}]",
            "recovery_method": "direct_parse",
            "evidence_status": "confirmed" if dt else "uncertain",
            "confidence": 0.8 if origin else 0.5,
            "is_synthetic": 1 if (is_syn or it.get("synthetic")) else 0,
            "raw_metadata": {
                "origin": origin,
                "storage_key": key,
                "value_preview": val,
                "database": it.get("database", ""),
            },
        })
    return results


def _parse_firefox_webappsstore(path: Path) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    conn = None
    try:
        uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT rowid, originKey, key, length(value) as val_len FROM webappsstore2 LIMIT 500")
        for r in cur.fetchall():
            origin_rev = (r["originKey"] or "").split(":")[0]
            # Firefox stores originKey reversed e.g. "moc.elpmaxe."
            domain = origin_rev.rstrip(".")[::-1] if origin_rev.endswith(".") else origin_rev
            results.append({
                "artifact_type": "local_storage",
                "browser_name": "firefox",
                "url": f"https://{domain}" if domain else "",
                "domain": domain,
                "title": r["key"] or "",
                "artifact_timestamp": None,
                "original_timestamp": "",
                "timestamp_format": "missing",
                "source_identifier": f"webappsstore2.rowid={r['rowid']}",
                "recovery_method": "direct_parse",
                "evidence_status": "confirmed",
                "confidence": 0.85,
                "is_synthetic": 0,
                "raw_metadata": {
                    "origin_key": r["originKey"],
                    "storage_key": r["key"],
                    "value_preview": f"[REDACTED, {r['val_len']} bytes]",
                },
            })
    except sqlite3.Error:
        return results
    finally:
        if conn:
            conn.close()
    return results
