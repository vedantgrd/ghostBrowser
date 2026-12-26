"""Read-only evidence acquisition, SHA-256 hashing, profile detection, and audit logging."""

import hashlib
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from ..config import EVIDENCE_DIR, MAX_UPLOAD_BYTES
from ..models import EvidenceFile, BrowserProfile, AuditLog


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_filename(name: str) -> str:
    base = Path(name).name
    cleaned = "".join(c if c.isalnum() or c in "._- " else "_" for c in base).strip()
    return cleaned or "evidence_file"


def classify_evidence_file(path: Path) -> Tuple[str, str]:
    """Classify an evidence file into (file_type, browser_hint)."""
    name = path.name.lower()
    if name.endswith("-wal") or name.endswith(".wal"):
        return "wal", _browser_hint_from_name(name)
    if name.endswith("-journal") or name.endswith(".journal"):
        return "journal", _browser_hint_from_name(name)
    if name.endswith("-shm"):
        return "shm", _browser_hint_from_name(name)
    if name in ("history", "history.sqlite", "history.db"):
        return "history_db", "chromium"
    if name == "places.sqlite":
        return "history_db", "firefox"
    if name in ("cookies", "cookies.db"):
        return "cookies_db", "chromium"
    if name == "cookies.sqlite":
        return "cookies_db", "firefox"
    if "cache" in name and name.endswith(".json"):
        return "cache", "unknown"
    if "session" in name or name in ("tabs", "current tabs", "last tabs", "recovery.json", "sessionstore.json"):
        return "session", "firefox" if "recovery" in name or "sessionstore" in name else "unknown"
    if "localstorage" in name or "local_storage" in name or "webappsstore" in name or "indexeddb" in name:
        return "local_storage", "firefox" if "webappsstore" in name else "unknown"
    if name.endswith(".sqlite") or name.endswith(".db") or name.endswith(".sqlite3"):
        # Peek at SQLite magic header safely
        try:
            with path.open("rb") as f:
                header = f.read(16)
            if header.startswith(b"SQLite format 3"):
                return _classify_sqlite_tables(path)
        except OSError:
            pass
        return "sqlite_other", "unknown"
    # Check magic header for extensionless Chromium files like "History" or "Cookies"
    try:
        with path.open("rb") as f:
            header = f.read(16)
        if header.startswith(b"SQLite format 3"):
            return _classify_sqlite_tables(path)
    except OSError:
        pass
    if name.endswith(".json"):
        return "json_artifact", "unknown"
    return "unknown", "unknown"


def _browser_hint_from_name(name: str) -> str:
    if "places" in name or "firefox" in name:
        return "firefox"
    if "edge" in name:
        return "edge"
    if "history" in name or "chrome" in name:
        return "chromium"
    return "unknown"


def _classify_sqlite_tables(path: Path) -> Tuple[str, str]:
    try:
        uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {r[0].lower() for r in cur.fetchall()}
        conn.close()
        if "moz_places" in tables:
            return "history_db", "firefox"
        if "moz_cookies" in tables:
            return "cookies_db", "firefox"
        if "webappsstore2" in tables:
            return "local_storage", "firefox"
        if "urls" in tables or "visits" in tables or "downloads" in tables:
            return "history_db", "chromium"
        if "cookies" in tables:
            return "cookies_db", "chromium"
        return "sqlite_other", "unknown"
    except sqlite3.Error:
        return "sqlite_corrupted", "unknown"


def detect_integrity_status(path: Path, file_type: str) -> Tuple[str, str]:
    if file_type == "sqlite_corrupted":
        return "corrupted", "SQLite header present but schema query failed; database may be truncated or corrupted."
    if file_type in ("history_db", "cookies_db", "sqlite_other", "local_storage") and path.stat().st_size >= 16:
        try:
            with path.open("rb") as f:
                hdr = f.read(16)
            if hdr.startswith(b"SQLite format 3"):
                uri = f"file:{path.as_posix()}?mode=ro&immutable=1"
                conn = sqlite3.connect(uri, uri=True, timeout=2.0)
                cur = conn.cursor()
                cur.execute("PRAGMA quick_check(5)")
                res = [r[0] for r in cur.fetchall()]
                conn.close()
                if res == ["ok"]:
                    return "verified", "SHA-256 verified; SQLite quick_check passed."
                return "warning", f"SQLite quick_check reported: {'; '.join(res[:3])}"
        except sqlite3.Error as exc:
            return "corrupted", f"SQLite read error: {exc}"
    if file_type == "unknown":
        return "unsupported", "File type not recognized as a supported browser artifact."
    return "verified", "SHA-256 recorded; read-only working copy created."


def record_audit(db: Session, investigation_id: Optional[str], action: str, details: str):
    entry = AuditLog(
        investigation_id=investigation_id,
        action=action,
        details=details,
        timestamp=datetime.now(timezone.utc),
    )
    db.add(entry)
    db.flush()


def store_working_copy_from_bytes(
    db: Session,
    investigation_id: str,
    original_name: str,
    data: bytes,
    source_path: str = "uploaded",
    browser_hint: Optional[str] = None,
) -> EvidenceFile:
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError(f"Evidence file exceeds limit of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")

    inv_dir = (EVIDENCE_DIR / investigation_id).resolve()
    if EVIDENCE_DIR.resolve() not in inv_dir.parents:
        raise ValueError("Invalid investigation storage path.")
    inv_dir.mkdir(parents=True, exist_ok=True)

    fname = safe_filename(original_name)
    # Prevent overwriting existing working copy if duplicate name imported
    dest = inv_dir / fname
    counter = 1
    while dest.exists():
        dest = inv_dir / f"{Path(fname).stem}_{counter}{Path(fname).suffix}"
        counter += 1

    dest.write_bytes(data)
    file_hash = sha256_file(dest)
    file_type, detected_browser = classify_evidence_file(dest)
    integrity_status, note = detect_integrity_status(dest, file_type)

    ev = EvidenceFile(
        investigation_id=investigation_id,
        filename=fname,
        source_path=source_path,
        working_path=str(dest),
        file_type=file_type,
        sha256=file_hash,
        file_size=len(data),
        acquired_at=datetime.now(timezone.utc),
        integrity_status=integrity_status,
        notes=note,
    )
    db.add(ev)
    db.flush()

    bname = browser_hint or detected_browser
    if bname and bname not in ("unknown", "chromium"):
        _ensure_profile(db, investigation_id, bname, "Imported Profile", source_path)

    record_audit(
        db,
        investigation_id,
        "EVIDENCE_ACQUIRED",
        f"Acquired '{fname}' ({len(data)} bytes, type={file_type}, integrity={integrity_status}, sha256={file_hash[:16]}...)",
    )
    return ev


def import_local_path_readonly(
    db: Session,
    investigation_id: str,
    target_path_str: str,
) -> List[EvidenceFile]:
    """Copy supported browser artifacts from an authorized local path without modifying originals."""
    target = Path(target_path_str).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")

    imported: List[EvidenceFile] = []
    if target.is_file():
        data = target.read_bytes()
        ev = store_working_copy_from_bytes(db, investigation_id, target.name, data, source_path=str(target))
        imported.append(ev)
        return imported

    # Directory import: scan shallowly for browser profile files
    candidates = []
    for p in target.rglob("*"):
        if p.is_file() and p.stat().st_size <= MAX_UPLOAD_BYTES:
            # Skip huge media/cache blobs, keep metadata & DB files
            if p.name.lower() in (
                "history", "history-wal", "history-journal",
                "cookies", "cookies-wal", "cookies-journal",
                "places.sqlite", "places.sqlite-wal", "places.sqlite-journal",
                "cookies.sqlite", "cookies.sqlite-wal",
                "webappsstore.sqlite", "cache_index.json", "session_restore.json",
                "local_storage.json", "metadata.json", "recovery.json",
            ) or p.suffix.lower() in (".sqlite", ".db", ".wal", ".journal", ".json"):
                candidates.append(p)
        if len(candidates) >= 60:
            break

    if not candidates:
        raise ValueError("No supported browser artifact files found in the selected directory.")

    browser_hint = _detect_browser_from_path(target)
    _ensure_profile(db, investigation_id, browser_hint, target.name, str(target))

    for p in candidates:
        data = p.read_bytes()
        ev = store_working_copy_from_bytes(
            db, investigation_id, p.name, data, source_path=str(p), browser_hint=browser_hint
        )
        imported.append(ev)

    return imported


def _detect_browser_from_path(path: Path) -> str:
    s = str(path).lower()
    if "edge" in s:
        return "edge"
    if "firefox" in s or "mozilla" in s:
        return "firefox"
    if "chrome" in s or "chromium" in s:
        return "chrome"
    return "unknown"


def _ensure_profile(db: Session, investigation_id: str, browser_name: str, profile_name: str, profile_path: str):
    existing = (
        db.query(BrowserProfile)
        .filter(
            BrowserProfile.investigation_id == investigation_id,
            BrowserProfile.browser_name == browser_name,
            BrowserProfile.profile_name == profile_name,
        )
        .first()
    )
    if existing:
        return existing
    prof = BrowserProfile(
        investigation_id=investigation_id,
        browser_name=browser_name,
        profile_name=profile_name,
        profile_path=profile_path,
        detection_status="detected" if browser_name != "unknown" else "manual",
    )
    db.add(prof)
    db.flush()
    return prof
