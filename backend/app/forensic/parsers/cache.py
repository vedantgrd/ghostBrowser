"""Browser cache metadata parser (structured cache exports & index manifests)."""

import json
import re
from pathlib import Path
from typing import Dict, List, Any

from ..timestamps import from_iso, from_unix_auto
from ..privacy import extract_domain

URL_REGEX = re.compile(rb"https?://[A-Za-z0-9\-\._~:/\?#\[\]@!\$&'\(\)\*\+,;=%]{4,300}")


def parse_cache_file(path: Path, default_browser: str = "chrome") -> List[Dict[str, Any]]:
    """Parse JSON cache metadata manifests or extract URL strings safely from raw cache index files."""
    results: List[Dict[str, Any]] = []
    if path.suffix.lower() == ".json":
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return results

        entries = payload if isinstance(payload, list) else payload.get("entries", payload.get("cache", []))
        is_syn = 1 if (isinstance(payload, dict) and payload.get("synthetic")) else 0
        browser = (payload.get("browser") if isinstance(payload, dict) else None) or default_browser

        for idx, item in enumerate(entries):
            if not isinstance(item, dict):
                continue
            url = item.get("url", "")
            raw_ts = item.get("timestamp") or item.get("cached_at") or item.get("last_modified")
            if isinstance(raw_ts, str):
                dt, orig_ts, ts_fmt = from_iso(raw_ts)
            else:
                dt, orig_ts, ts_fmt = from_unix_auto(raw_ts)

            results.append({
                "artifact_type": "cache",
                "browser_name": item.get("browser", browser),
                "url": url,
                "domain": extract_domain(url),
                "title": item.get("resource_type") or item.get("mime_type") or "cached_resource",
                "artifact_timestamp": dt,
                "original_timestamp": orig_ts,
                "timestamp_format": ts_fmt,
                "source_identifier": f"{path.name}[{idx}]",
                "recovery_method": "direct_parse",
                "evidence_status": "confirmed" if dt else "uncertain",
                "confidence": 0.85 if dt else 0.65,
                "is_synthetic": 1 if (is_syn or item.get("synthetic")) else 0,
                "raw_metadata": {
                    "mime_type": item.get("mime_type", "unknown"),
                    "resource_type": item.get("resource_type", "resource"),
                    "size_bytes": item.get("size_bytes", 0),
                    "http_status": item.get("http_status"),
                    "cache_key": item.get("cache_key", ""),
                    "note": "Cache entry indicates a resource was fetched; does not alone prove a top-level user visit.",
                },
            })
        return results

    # Fallback: safe binary URL scan on cache index / blob metadata (capped at 5 MB)
    try:
        data = path.read_bytes()[:5 * 1024 * 1024]
    except OSError:
        return results

    seen = set()
    for m in URL_REGEX.finditer(data):
        url = m.group(0).decode("ascii", errors="ignore").rstrip(".,;\"')")
        if url in seen or len(seen) >= 500:
            continue
        seen.add(url)
        results.append({
            "artifact_type": "cache",
            "browser_name": default_browser,
            "url": url,
            "domain": extract_domain(url),
            "title": "carved_cache_url",
            "artifact_timestamp": None,
            "original_timestamp": "",
            "timestamp_format": "missing",
            "source_identifier": f"{path.name}@offset=0x{m.start():x}",
            "recovery_method": "binary_url_scan",
            "evidence_status": "uncertain",
            "confidence": 0.45,
            "is_synthetic": 0,
            "raw_metadata": {
                "offset": m.start(),
                "note": "URL string extracted from raw cache binary without timestamp metadata.",
            },
        })
    return results
