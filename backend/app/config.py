"""Application configuration for GhostBrowser."""

from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("GHOSTBROWSER_DATA_DIR", BASE_DIR / "data")).resolve()
EVIDENCE_DIR = DATA_DIR / "evidence_copies"
REPORTS_DIR = DATA_DIR / "reports"
SYNTHETIC_DIR = DATA_DIR / "synthetic_samples"
DB_PATH = Path(os.getenv("GHOSTBROWSER_DB_PATH", DATA_DIR / "ghostbrowser.db")).resolve()

MAX_UPLOAD_BYTES = int(os.getenv("GHOSTBROWSER_MAX_UPLOAD_MB", "250")) * 1024 * 1024
ALLOWED_UPLOAD_EXTENSIONS = {
    "", ".sqlite", ".db", ".sqlite3", ".wal", ".shm", ".journal",
    ".json", ".jsonlz4", ".baklz4", ".txt", ".log", ".ldb", ".csv",
    ".idx", ".cache", ".bin", ".zip"
}

# Privacy defaults: never expose raw cookie values or session tokens by default
REDACT_SENSITIVE_VALUES = os.getenv("GHOSTBROWSER_REDACT_SECRETS", "true").lower() in ("1", "true", "yes")

# Optional external AI API configuration (disabled by default; local analysis always works)
AI_PROVIDER = os.getenv("GHOSTBROWSER_AI_PROVIDER", "local")  # "local" | "ollama" | "openai_compatible"
AI_API_URL = os.getenv("GHOSTBROWSER_AI_API_URL", "")
AI_API_KEY = os.getenv("GHOSTBROWSER_AI_API_KEY", "")
AI_MODEL = os.getenv("GHOSTBROWSER_AI_MODEL", "")

# Default suspicious domain indicators (clearly labeled local heuristic watchlist)
DEFAULT_SUSPICIOUS_DOMAINS = [
    "suspicious-site.test",
    "phish-login.example",
    "malware-drop.test",
    "c2-beacon.test",
    "paypa1-verify.test",
    "secure-login-update.test",
    "free-crypto-claim.test",
    "credential-harvest.test",
    "exfil-upload.test",
    "dark-dl.test",
]

DEFAULT_SUSPICIOUS_EXTENSIONS = {
    ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".hta", ".scr", ".pif", ".dll", ".jar", ".iso", ".img", ".lnk", ".sh"
}

for d in (DATA_DIR, EVIDENCE_DIR, REPORTS_DIR, SYNTHETIC_DIR):
    d.mkdir(parents=True, exist_ok=True)
