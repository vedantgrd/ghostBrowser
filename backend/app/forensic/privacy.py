"""Privacy and redaction utilities for sensitive browser metadata."""

import re
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

SENSITIVE_COOKIE_HINTS = (
    "session", "sess", "token", "auth", "jwt", "sid", "pass", "secret",
    "csrf", "xsrf", "oauth", "bearer", "api_key", "apikey", "login", "id_token"
)

SENSITIVE_QUERY_KEYS = {
    "token", "access_token", "id_token", "auth", "code", "password", "passwd",
    "secret", "api_key", "apikey", "session", "sessionid", "sid", "jwt", "sig"
}


def is_sensitive_cookie_name(name: str) -> bool:
    low = (name or "").lower()
    return any(h in low for h in SENSITIVE_COOKIE_HINTS)


def redact_cookie_value(name: str, length: int = 0) -> str:
    tag = "auth/session-sensitive" if is_sensitive_cookie_name(name) else "value"
    if length > 0:
        return f"[REDACTED {tag}, {length} bytes]"
    return f"[REDACTED {tag}]"


def sanitize_url_for_ai(url: str) -> str:
    """Strip sensitive query parameter values before any external AI prompt."""
    if not url:
        return ""
    try:
        parsed = urlparse(url)
        if not parsed.query:
            return url
        pairs = []
        for k, v in parse_qsl(parsed.query, keep_blank_values=True):
            if k.lower() in SENSITIVE_QUERY_KEYS:
                pairs.append((k, "[REDACTED]"))
            else:
                pairs.append((k, v))
        return urlunparse(parsed._replace(query=urlencode(pairs)))
    except Exception:
        return re.sub(r"(token|auth|session|password|key)=[^&]+", r"\1=[REDACTED]", url, flags=re.I)


def extract_domain(url_or_host: str) -> str:
    if not url_or_host:
        return ""
    s = url_or_host.strip()
    if "://" in s:
        try:
            host = urlparse(s).hostname or ""
            return host.lower().lstrip(".")
        except Exception:
            return ""
    # bare host or domain
    host = s.split("/")[0].split(":")[0].lower().lstrip(".")
    return host
