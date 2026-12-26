"""Generate clearly labeled SYNTHETIC browser forensic test datasets.

All generated records use `.test` / `.example` reserved domains and are strictly
for testing, validation, and academic demonstration of GhostBrowser.
"""

import json
import sqlite3
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from app.config import SYNTHETIC_DIR  # noqa: E402

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _to_webkit(dt: datetime) -> int:
    return int((dt - WEBKIT_EPOCH).total_seconds() * 1_000_000)


def _to_prtime(dt: datetime) -> int:
    return int((dt - UNIX_EPOCH).total_seconds() * 1_000_000)


def _create_chromium_history_db(path: Path, urls: list, downloads: list, delete_urls: list = None, keep_wal: bool = False):
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    if keep_wal:
        conn.execute("PRAGMA journal_mode=WAL")
    else:
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA auto_vacuum=NONE")
        conn.execute("PRAGMA secure_delete=OFF")

    conn.executescript("""
        CREATE TABLE urls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0,
            typed_count INTEGER DEFAULT 0,
            last_visit_time INTEGER NOT NULL,
            hidden INTEGER DEFAULT 0
        );
        CREATE TABLE visits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url INTEGER NOT NULL,
            visit_time INTEGER NOT NULL,
            from_visit INTEGER DEFAULT 0,
            transition INTEGER DEFAULT 0
        );
        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY,
            target_path LONGVARCHAR NOT NULL,
            start_time INTEGER NOT NULL,
            end_time INTEGER NOT NULL,
            received_bytes INTEGER NOT NULL,
            total_bytes INTEGER NOT NULL,
            state INTEGER NOT NULL,
            mime_type VARCHAR NOT NULL,
            tab_url LONGVARCHAR NOT NULL,
            referrer LONGVARCHAR NOT NULL
        );
        CREATE TABLE downloads_url_chains (
            id INTEGER NOT NULL,
            chain_index INTEGER NOT NULL,
            url LONGVARCHAR NOT NULL
        );
    """)

    for u in urls:
        cur = conn.execute(
            "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time) VALUES (?, ?, ?, ?, ?)",
            (u["url"], u["title"], u.get("visit_count", 1), u.get("typed_count", 0), _to_webkit(u["time"])),
        )
        uid = cur.lastrowid
        conn.execute(
            "INSERT INTO visits (url, visit_time, from_visit, transition) VALUES (?, ?, 0, 805306368)",
            (uid, _to_webkit(u["time"])),
        )

    for idx, dl in enumerate(downloads, start=1):
        conn.execute(
            """INSERT INTO downloads
               (id, target_path, start_time, end_time, received_bytes, total_bytes, state, mime_type, tab_url, referrer)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                idx,
                dl["target_path"],
                _to_webkit(dl["time"]),
                _to_webkit(dl["time"] + timedelta(seconds=12)),
                dl["size"],
                dl["size"],
                1,
                dl["mime"],
                dl["tab_url"],
                dl["referrer"],
            ),
        )
        conn.execute(
            "INSERT INTO downloads_url_chains (id, chain_index, url) VALUES (?, 0, ?)",
            (idx, dl["url"]),
        )

    conn.commit()

    if delete_urls:
        # Delete selected history rows WITHOUT VACUUM so residual bytes remain in unallocated page space / WAL!
        placeholders = ",".join("?" for _ in delete_urls)
        conn.execute(f"DELETE FROM visits WHERE url IN (SELECT id FROM urls WHERE url IN ({placeholders}))", delete_urls)
        conn.execute(f"DELETE FROM urls WHERE url IN ({placeholders})", delete_urls)
        conn.commit()

    if keep_wal:
        # Copy WAL before closing cleanly (which would checkpoint it)
        wal_src = Path(str(path) + "-wal")
        if wal_src.exists():
            # Keep a snapshot of WAL before closing
            wal_bytes = wal_src.read_bytes()
            conn.close()
            wal_src.write_bytes(wal_bytes)
            return
    conn.close()


def _create_chromium_cookies_db(path: Path, cookies: list):
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(str(path))
    conn.execute("""
        CREATE TABLE cookies (
            creation_utc INTEGER NOT NULL,
            host_key TEXT NOT NULL,
            name TEXT NOT NULL,
            value TEXT NOT NULL,
            path TEXT NOT NULL,
            expires_utc INTEGER NOT NULL,
            is_secure INTEGER NOT NULL,
            is_httponly INTEGER NOT NULL,
            last_access_utc INTEGER NOT NULL,
            samesite INTEGER NOT NULL
        )
    """)
    for c in cookies:
        conn.execute(
            "INSERT INTO cookies VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                _to_webkit(c["created"]),
                c["host"],
                c["name"],
                c.get("value", "synthetic_redacted_token_123456"),
                c.get("path", "/"),
                _to_webkit(c["created"] + timedelta(days=30)),
                1 if c.get("secure") else 0,
                1 if c.get("httponly") else 0,
                _to_webkit(c["last_access"]),
                c.get("samesite", 1),
            ),
        )
    conn.commit()
    conn.close()


def generate_deleted_history_chrome(out_dir: Path):
    """Primary showcase scenario: suspicious activity deleted from Chrome History, surviving in unallocated bytes, WAL, Cache, Cookies, Session, and LocalStorage."""
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = datetime(2026, 11, 14, 9, 30, 0, tzinfo=timezone.utc)

    all_urls = [
        {"url": "https://university-portal.example/dashboard", "title": "Student Dashboard [SYNTHETIC]", "time": t0, "visit_count": 4, "typed_count": 2},
        {"url": "https://docs.python.org/3/library/sqlite3.html", "title": "sqlite3 — DB-API 2.0 interface", "time": t0 + timedelta(minutes=8), "visit_count": 2},
        {"url": "https://github.com/explore", "title": "Explore GitHub", "time": t0 + timedelta(minutes=14), "visit_count": 1},
        # These 2 suspicious URLs will be DELETED from active tables!
        {"url": "https://suspicious-site.test/login/verify-account", "title": "Account Verification Portal [SYNTHETIC]", "time": t0 + timedelta(minutes=22), "visit_count": 3, "typed_count": 1},
        {"url": "https://malware-drop.test/files/invoice_update.exe", "title": "Download Mirror [SYNTHETIC]", "time": t0 + timedelta(minutes=28), "visit_count": 1},
        {"url": "https://mail.example/inbox", "title": "Webmail Inbox [SYNTHETIC]", "time": t0 + timedelta(minutes=40), "visit_count": 5},
    ]
    deleted = [
        "https://suspicious-site.test/login/verify-account",
        "https://malware-drop.test/files/invoice_update.exe",
    ]
    downloads = [
        {
            "url": "https://malware-drop.test/files/invoice_update.exe",
            "target_path": "C:\\Users\\Investigator\\Downloads\\invoice_update.exe",
            "time": t0 + timedelta(minutes=29),
            "size": 482304,
            "mime": "application/x-msdownload",
            "tab_url": "https://suspicious-site.test/login/verify-account",
            "referrer": "https://suspicious-site.test/",
        }
    ]
    _create_chromium_history_db(out_dir / "History", all_urls, downloads, delete_urls=deleted, keep_wal=True)

    # Also embed a synthetic WAL snapshot header + frame containing the deleted URLs so WAL carving is deterministic too
    wal_path = out_dir / "History-wal"
    if not wal_path.exists() or wal_path.stat().st_size < 100:
        page_size = 4096
        hdr = struct.pack(">IIIIIIII", 0x377F0682, 3007000, page_size, 1, 0, 0, 0, 0)
        frame_hdr = struct.pack(">IIIIII", 2, 2, 0, 0, 0, 0)
        payload = (
            b"SYNTHETIC_WAL_FRAME "
            b"https://suspicious-site.test/login/verify-account Account Verification Portal "
            + struct.pack(">Q", _to_webkit(t0 + timedelta(minutes=22)))
            + b" https://malware-drop.test/files/invoice_update.exe Download Mirror "
            + struct.pack(">Q", _to_webkit(t0 + timedelta(minutes=28)))
        ).ljust(page_size, b"\x00")
        wal_path.write_bytes(hdr + frame_hdr + payload)

    _create_chromium_cookies_db(out_dir / "Cookies", [
        {"host": ".university-portal.example", "name": "portal_pref", "created": t0, "last_access": t0 + timedelta(minutes=5), "secure": True, "httponly": True, "samesite": 1},
        {"host": "suspicious-site.test", "name": "session_id", "created": t0 + timedelta(minutes=22), "last_access": t0 + timedelta(minutes=27), "secure": False, "httponly": False, "samesite": 0},
        {"host": "malware-drop.test", "name": "dl_token", "created": t0 + timedelta(minutes=28), "last_access": t0 + timedelta(minutes=29), "secure": False, "httponly": False, "samesite": 0},
        {"host": "mail.example", "name": "ui_theme", "created": t0 + timedelta(minutes=40), "last_access": t0 + timedelta(minutes=41), "secure": True, "httponly": True, "samesite": 2},
    ])

    cache_manifest = {
        "synthetic": True,
        "browser": "chrome",
        "entries": [
            {"url": "https://university-portal.example/static/app.js", "mime_type": "application/javascript", "resource_type": "script", "size_bytes": 42100, "http_status": 200, "timestamp": (t0 + timedelta(minutes=1)).isoformat()},
            {"url": "https://suspicious-site.test/assets/login-form.js", "mime_type": "application/javascript", "resource_type": "script", "size_bytes": 18420, "http_status": 200, "timestamp": (t0 + timedelta(minutes=22, seconds=14)).isoformat()},
            {"url": "https://suspicious-site.test/assets/logo.png", "mime_type": "image/png", "resource_type": "image", "size_bytes": 9310, "http_status": 200, "timestamp": (t0 + timedelta(minutes=22, seconds=15)).isoformat()},
            {"url": "https://malware-drop.test/robots.txt", "mime_type": "text/plain", "resource_type": "document", "size_bytes": 124, "http_status": 200, "timestamp": (t0 + timedelta(minutes=28, seconds=5)).isoformat()},
        ],
    }
    (out_dir / "cache_index.json").write_text(json.dumps(cache_manifest, indent=2), encoding="utf-8")

    session_restore = {
        "synthetic": True,
        "browser": "chrome",
        "windows": [
            {
                "tabs": [
                    {"url": "https://university-portal.example/dashboard", "title": "Student Dashboard", "timestamp": (t0 + timedelta(minutes=2)).isoformat()},
                    {"url": "https://suspicious-site.test/login/verify-account", "title": "Account Verification", "timestamp": (t0 + timedelta(minutes=24)).isoformat(), "closed": True},
                    {"url": "https://mail.example/inbox", "title": "Webmail Inbox", "timestamp": (t0 + timedelta(minutes=42)).isoformat()},
                ]
            }
        ],
    }
    (out_dir / "session_restore.json").write_text(json.dumps(session_restore, indent=2), encoding="utf-8")

    local_storage = {
        "synthetic": True,
        "browser": "chrome",
        "local_storage": [
            {"origin": "https://university-portal.example", "key": "theme_mode", "value": "dark", "timestamp": (t0 + timedelta(minutes=3)).isoformat()},
            {"origin": "https://suspicious-site.test", "key": "auth_flow_state", "value": "step2_submitted_synthetic", "timestamp": (t0 + timedelta(minutes=25)).isoformat()},
        ],
    }
    (out_dir / "local_storage.json").write_text(json.dumps(local_storage, indent=2), encoding="utf-8")


def generate_firefox_profile(out_dir: Path):
    """Synthetic Firefox profile with places.sqlite & cookies.sqlite."""
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = datetime(2026, 11, 15, 14, 0, 0, tzinfo=timezone.utc)
    places = out_dir / "places.sqlite"
    if places.exists():
        places.unlink()
    conn = sqlite3.connect(str(places))
    conn.executescript("""
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed INTEGER, last_visit_date INTEGER);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, from_visit INTEGER, visit_type INTEGER);
    """)
    rows = [
        (1, "https://mozilla.org/en-US/", "Internet for people — Mozilla", 2, 1, _to_prtime(t0)),
        (2, "https://phish-login.example/reset", "Password Reset [SYNTHETIC]", 1, 0, _to_prtime(t0 + timedelta(minutes=11))),
    ]
    conn.executemany("INSERT INTO moz_places VALUES (?, ?, ?, ?, ?, ?)", rows)
    conn.executemany("INSERT INTO moz_historyvisits VALUES (?, ?, ?, 0, 1)", [(1, 1, rows[0][5]), (2, 2, rows[1][5])])
    conn.commit()
    conn.close()

    cookies = out_dir / "cookies.sqlite"
    if cookies.exists():
        cookies.unlink()
    conn = sqlite3.connect(str(cookies))
    conn.execute("""
        CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT, path TEXT, creationTime INTEGER, expiry INTEGER, lastAccessed INTEGER, isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER)
    """)
    conn.execute(
        "INSERT INTO moz_cookies VALUES (?, ?, ?, '/', ?, ?, ?, 0, 0, 0)",
        ("phish-login.example", "sess_token", "synthetic_ff_val", _to_prtime(t0 + timedelta(minutes=11)), int((t0 + timedelta(days=7)).timestamp()), _to_prtime(t0 + timedelta(minutes=12))),
    )
    conn.commit()
    conn.close()


def generate_corrupted_db(out_dir: Path):
    """Synthetic truncated/corrupted SQLite file to verify graceful error handling."""
    out_dir.mkdir(parents=True, exist_ok=True)
    bad = out_dir / "corrupted_history.sqlite"
    bad.write_bytes(b"SQLite format 3\x00" + b"\xff" * 400 + b"https://suspicious-site.test/fragment " + b"\x00" * 100)


def generate_all_scenarios(base_dir: Path = SYNTHETIC_DIR):
    generate_deleted_history_chrome(base_dir / "deleted_history_chrome")
    generate_firefox_profile(base_dir / "firefox_profile")
    generate_corrupted_db(base_dir / "corrupted_sample")
    print(f"Generated synthetic forensic datasets in {base_dir}")


if __name__ == "__main__":
    generate_all_scenarios()
