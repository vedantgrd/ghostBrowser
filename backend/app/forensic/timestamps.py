"""Browser timestamp normalization utilities.

Preserves original timestamp values while converting to UTC datetime objects.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def from_webkit_microseconds(raw: Optional[int]) -> Tuple[Optional[datetime], str, str]:
    """Convert Chrome/Edge WebKit timestamp (microseconds since 1601-01-01 UTC)."""
    if raw is None or raw <= 0:
        return None, str(raw) if raw is not None else "", "webkit_us"
    try:
        # Sanity bounds: year 1995 to 2100
        dt = WEBKIT_EPOCH + timedelta(microseconds=int(raw))
        if dt.year < 1995 or dt.year > 2100:
            return None, str(raw), "webkit_us_out_of_range"
        return dt, str(raw), "webkit_us"
    except (OverflowError, ValueError, OSError):
        return None, str(raw), "webkit_us_invalid"


def from_prtime_microseconds(raw: Optional[int]) -> Tuple[Optional[datetime], str, str]:
    """Convert Firefox PRTime (microseconds since 1970-01-01 UTC)."""
    if raw is None or raw <= 0:
        return None, str(raw) if raw is not None else "", "prtime_us"
    try:
        dt = UNIX_EPOCH + timedelta(microseconds=int(raw))
        if dt.year < 1995 or dt.year > 2100:
            return None, str(raw), "prtime_us_out_of_range"
        return dt, str(raw), "prtime_us"
    except (OverflowError, ValueError, OSError):
        return None, str(raw), "prtime_us_invalid"


def from_unix_auto(raw: Optional[float]) -> Tuple[Optional[datetime], str, str]:
    """Convert Unix timestamp in seconds, milliseconds, or microseconds."""
    if raw is None or raw <= 0:
        return None, str(raw) if raw is not None else "", "unix"
    try:
        val = float(raw)
        if val > 1e14:  # microseconds
            dt = datetime.fromtimestamp(val / 1_000_000.0, tz=timezone.utc)
            fmt = "unix_us"
        elif val > 1e11:  # milliseconds
            dt = datetime.fromtimestamp(val / 1_000.0, tz=timezone.utc)
            fmt = "unix_ms"
        else:  # seconds
            dt = datetime.fromtimestamp(val, tz=timezone.utc)
            fmt = "unix_s"
        if dt.year < 1995 or dt.year > 2100:
            return None, str(raw), f"{fmt}_out_of_range"
        return dt, str(raw), fmt
    except (OverflowError, ValueError, OSError):
        return None, str(raw), "unix_invalid"


def from_iso(raw: Optional[str]) -> Tuple[Optional[datetime], str, str]:
    """Parse ISO-8601 timestamp strings into UTC."""
    if not raw:
        return None, "", "iso8601"
    try:
        s = raw.strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt, raw, "iso8601"
    except ValueError:
        return None, raw, "iso8601_invalid"
