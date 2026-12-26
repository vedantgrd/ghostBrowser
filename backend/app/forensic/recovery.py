"""Deleted browser history reconstruction & SQLite residual analysis engine.

Performs read-only forensic inspection of:
1. SQLite freelist pages & unallocated cell slack space (raw page carving)
2. SQLite WAL (-wal) frame-by-frame carving
3. SQLite rollback journal (-journal) residual carving
4. Deletion indicators (gaps in row IDs, freelist_count > 0, WAL presence)

Strict forensic honesty:
- Only records actually found in bytes/frames/pages are marked `recovered`.
- Every recovered record preserves exact byte offset / page / frame identifier.
- Never fabricates missing records; records absent from surviving tables AND unrecoverable
  pages are reported as a limitation.
"""

import re
import sqlite3
import struct
from pathlib import Path
from typing import Dict, List, Any, Set, Tuple

from .timestamps import from_webkit_microseconds, from_prtime_microseconds
from .privacy import extract_domain

URL_BYTES_RE = re.compile(rb"https?://[A-Za-z0-9\-\._~:/\?#\[\]@!\$&'\(\)\*\+,;=%]{5,280}")
PRINTABLE_TITLE_RE = re.compile(rb"[A-Za-z0-9][A-Za-z0-9 \-_,.:;()'\[\]/|]{3,90}")


def analyze_sqlite_residuals(
    db_path: Path,
    surviving_urls: Set[str],
    browser_name: str = "chrome",
    is_synthetic: int = 0,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Inspect a SQLite DB file's header, freelist pages, and unallocated slack for deleted URLs.

    Returns (recovered_records, deletion_indicators).
    """
    recovered: List[Dict[str, Any]] = []
    indicators: List[Dict[str, Any]] = []

    try:
        raw = db_path.read_bytes()
    except OSError:
        return recovered, indicators

    if len(raw) < 100 or not raw.startswith(b"SQLite format 3\x00"):
        return recovered, indicators

    page_size = struct.unpack(">H", raw[16:18])[0]
    if page_size == 1:
        page_size = 65536
    if page_size < 512:
        return recovered, indicators

    freelist_trunk = struct.unpack(">I", raw[32:36])[0]
    freelist_count = struct.unpack(">I", raw[36:40])[0]
    total_pages = len(raw) // page_size

    if freelist_count > 0:
        indicators.append({
            "artifact_type": "deletion_indicator",
            "browser_name": browser_name,
            "url": "",
            "domain": "",
            "title": f"SQLite freelist contains {freelist_count} unallocated page(s)",
            "artifact_timestamp": None,
            "original_timestamp": "",
            "timestamp_format": "missing",
            "source_identifier": f"{db_path.name}:header[36:40] freelist_trunk={freelist_trunk}",
            "recovery_method": "sqlite_header_analysis",
            "evidence_status": "confirmed",
            "confidence": 0.9,
            "is_synthetic": is_synthetic,
            "raw_metadata": {
                "page_size": page_size,
                "total_pages": total_pages,
                "freelist_count": freelist_count,
                "freelist_trunk_page": freelist_trunk,
                "explanation": "Non-zero freelist pages indicate prior deletions/modifications before VACUUM.",
            },
        })

    # Detect ID gaps in primary history table (indicator of deletion)
    id_gaps = _detect_id_gaps(db_path, browser_name)
    for gap in id_gaps:
        indicators.append({
            "artifact_type": "deletion_indicator",
            "browser_name": browser_name,
            "url": "",
            "domain": "",
            "title": f"ID gap detected in {gap['table']} ({gap['missing_count']} missing IDs)",
            "artifact_timestamp": None,
            "original_timestamp": "",
            "timestamp_format": "missing",
            "source_identifier": f"{db_path.name}:{gap['table']}[{gap['start']}..{gap['end']}]",
            "recovery_method": "rowid_gap_analysis",
            "evidence_status": "uncertain",
            "confidence": 0.65,
            "is_synthetic": is_synthetic,
            "raw_metadata": gap,
        })

    # Walk freelist pages first (highest confidence recovery source)
    freelist_pages = _collect_freelist_pages(raw, page_size, freelist_trunk, freelist_count)
    seen_urls: Set[str] = set()

    for page_no in freelist_pages:
        start = (page_no - 1) * page_size
        page_bytes = raw[start:start + page_size]
        _carve_urls_from_bytes(
            page_bytes,
            base_offset=start,
            source_label=f"{db_path.name}:freelist_page={page_no}",
            recovery_method="freelist_carve",
            confidence=0.82,
            surviving_urls=surviving_urls,
            seen_urls=seen_urls,
            browser_name=browser_name,
            is_synthetic=is_synthetic,
            out=recovered,
        )

    # Scan unallocated space inside active B-tree leaf pages (page type 0x0D)
    for page_no in range(1, total_pages + 1):
        if page_no in freelist_pages:
            continue
        start = (page_no - 1) * page_size
        page_bytes = raw[start:start + page_size]
        hdr_off = 100 if page_no == 1 else 0
        if len(page_bytes) <= hdr_off + 8:
            continue
        page_type = page_bytes[hdr_off]
        if page_type != 0x0D:  # B-tree table leaf page
            continue
        # Header: type(1), first_freeblock(2), cell_count(2), cell_content_start(2), frag_free(1)
        first_freeblock, cell_count, cell_content_start = struct.unpack(">HHH", page_bytes[hdr_off + 1:hdr_off + 7])
        if cell_content_start == 0:
            cell_content_start = page_size
        ptr_end = hdr_off + 8 + (cell_count * 2)
        if ptr_end < cell_content_start <= page_size:
            unalloc_slice = page_bytes[ptr_end:cell_content_start]
            if len(unalloc_slice) >= 12:
                _carve_urls_from_bytes(
                    unalloc_slice,
                    base_offset=start + ptr_end,
                    source_label=f"{db_path.name}:page={page_no}:unalloc",
                    recovery_method="unallocated_space_carve",
                    confidence=0.76,
                    surviving_urls=surviving_urls,
                    seen_urls=seen_urls,
                    browser_name=browser_name,
                    is_synthetic=is_synthetic,
                    out=recovered,
                )

    return recovered, indicators


def analyze_wal_or_journal(
    path: Path,
    surviving_urls: Set[str],
    kind: str = "wal",
    browser_name: str = "chrome",
    is_synthetic: int = 0,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Carve deleted URL records from SQLite WAL (-wal) or rollback journal (-journal)."""
    recovered: List[Dict[str, Any]] = []
    indicators: List[Dict[str, Any]] = []

    try:
        raw = path.read_bytes()
    except OSError:
        return recovered, indicators

    if len(raw) < 32:
        return recovered, indicators

    indicators.append({
        "artifact_type": "deletion_indicator",
        "browser_name": browser_name,
        "url": "",
        "domain": "",
        "title": f"Residual SQLite {kind.upper()} file present ({len(raw)} bytes)",
        "artifact_timestamp": None,
        "original_timestamp": "",
        "timestamp_format": "missing",
        "source_identifier": f"{path.name}:0x0",
        "recovery_method": f"{kind}_inspection",
        "evidence_status": "confirmed",
        "confidence": 0.9,
        "is_synthetic": is_synthetic,
        "raw_metadata": {
            "file_size": len(raw),
            "kind": kind,
            "explanation": f"Uncheckpointed {kind.upper()} frames can retain prior versions of deleted history rows.",
        },
    })

    seen_urls: Set[str] = set()
    if kind == "wal" and len(raw) >= 32:
        # WAL header is 32 bytes; frame header is 24 bytes + page_size bytes
        page_size = struct.unpack(">I", raw[8:12])[0]
        if page_size in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
            offset = 32
            frame_no = 1
            while offset + 24 + page_size <= len(raw):
                page_no = struct.unpack(">I", raw[offset:offset + 4])[0]
                frame_bytes = raw[offset + 24:offset + 24 + page_size]
                _carve_urls_from_bytes(
                    frame_bytes,
                    base_offset=offset + 24,
                    source_label=f"{path.name}:frame={frame_no}:page={page_no}",
                    recovery_method="wal_frame_carve",
                    confidence=0.88,
                    surviving_urls=surviving_urls,
                    seen_urls=seen_urls,
                    browser_name=browser_name,
                    is_synthetic=is_synthetic,
                    out=recovered,
                )
                offset += 24 + page_size
                frame_no += 1
            return recovered, indicators

    # Fallback / rollback journal scan
    _carve_urls_from_bytes(
        raw,
        base_offset=0,
        source_label=f"{path.name}:{kind}",
        recovery_method="journal_carve" if kind == "journal" else "wal_raw_carve",
        confidence=0.78,
        surviving_urls=surviving_urls,
        seen_urls=seen_urls,
        browser_name=browser_name,
        is_synthetic=is_synthetic,
        out=recovered,
    )
    return recovered, indicators


def _collect_freelist_pages(raw: bytes, page_size: int, trunk_page: int, max_count: int) -> List[int]:
    pages: List[int] = []
    visited: Set[int] = set()
    cur = trunk_page
    total_pages = len(raw) // page_size
    while 0 < cur <= total_pages and cur not in visited and len(pages) < max(max_count, 200):
        visited.add(cur)
        pages.append(cur)
        off = (cur - 1) * page_size
        if off + 8 > len(raw):
            break
        next_trunk, leaf_count = struct.unpack(">II", raw[off:off + 8])
        for i in range(min(leaf_count, (page_size - 8) // 4)):
            leaf_no = struct.unpack(">I", raw[off + 8 + i * 4:off + 12 + i * 4])[0]
            if 0 < leaf_no <= total_pages and leaf_no not in visited:
                pages.append(leaf_no)
        cur = next_trunk
    return pages


def _detect_id_gaps(db_path: Path, browser_name: str) -> List[Dict[str, Any]]:
    gaps: List[Dict[str, Any]] = []
    conn = None
    try:
        uri = f"file:{db_path.as_posix()}?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        cur = conn.cursor()
        table = "moz_places" if browser_name == "firefox" else "urls"
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,))
        if not cur.fetchone():
            return gaps
        cur.execute(f"SELECT id FROM {table} ORDER BY id ASC LIMIT 5000")
        ids = [r[0] for r in cur.fetchall()]
        if len(ids) >= 2:
            prev = ids[0]
            for cid in ids[1:]:
                if cid - prev > 1:
                    gaps.append({
                        "table": table,
                        "start": prev + 1,
                        "end": cid - 1,
                        "missing_count": cid - prev - 1,
                    })
                prev = cid
                if len(gaps) >= 15:
                    break
    except sqlite3.Error:
        return gaps
    finally:
        if conn:
            conn.close()
    return gaps


def _carve_urls_from_bytes(
    data: bytes,
    base_offset: int,
    source_label: str,
    recovery_method: str,
    confidence: float,
    surviving_urls: Set[str],
    seen_urls: Set[str],
    browser_name: str,
    is_synthetic: int,
    out: List[Dict[str, Any]],
):
    for m in URL_BYTES_RE.finditer(data):
        raw_url = m.group(0).decode("ascii", errors="ignore").rstrip(".,;\"')\\")
        if len(raw_url) < 10 or raw_url in surviving_urls or raw_url in seen_urls:
            continue
        seen_urls.add(raw_url)

        # Peek slightly ahead for a printable title fragment
        after = data[m.end():m.end() + 120]
        tm = PRINTABLE_TITLE_RE.search(after)
        title = tm.group(0).decode("ascii", errors="ignore").strip() if tm else "(title not recovered)"

        # Best-effort embedded timestamp probe near record bytes (8-byte big-endian int64)
        window = data[max(0, m.start() - 32):m.end() + 64]
        dt, orig_ts, ts_fmt = _probe_nearby_timestamp(window, browser_name)

        out.append({
            "artifact_type": "history",
            "browser_name": browser_name,
            "url": raw_url,
            "domain": extract_domain(raw_url),
            "title": title,
            "artifact_timestamp": dt,
            "original_timestamp": orig_ts,
            "timestamp_format": ts_fmt,
            "source_identifier": f"{source_label}@offset=0x{base_offset + m.start():x}",
            "recovery_method": recovery_method,
            "evidence_status": "recovered",
            "confidence": confidence if dt else round(confidence - 0.1, 2),
            "is_synthetic": is_synthetic,
            "raw_metadata": {
                "byte_offset": base_offset + m.start(),
                "recovery_source": source_label,
                "timestamp_recovered": bool(dt),
                "note": "Recovered from non-active SQLite residual bytes; original record may have been deleted or modified.",
            },
        })


def _probe_nearby_timestamp(window: bytes, browser_name: str):
    # Probe 8-byte aligned big-endian integers for plausible WebKit (Chrome/Edge) or PRTime (Firefox) timestamps
    for i in range(0, max(0, len(window) - 8)):
        val = struct.unpack(">Q", window[i:i + 8])[0]
        if browser_name == "firefox":
            if 1_500_000_000_000_000 <= val <= 2_100_000_000_000_000:
                dt, orig, fmt = from_prtime_microseconds(val)
                if dt:
                    return dt, orig, f"{fmt}_carved"
        else:
            if 13_000_000_000_000_000 <= val <= 14_500_000_000_000_000:
                dt, orig, fmt = from_webkit_microseconds(val)
                if dt:
                    return dt, orig, f"{fmt}_carved"
    return None, "", "missing"
