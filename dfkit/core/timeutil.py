"""Time normalisation.

FAT stores local wall-clock time with no zone; log sources are usually ISO-8601
or epoch. The timeline module refuses to invent a zone: it takes one explicit
``--tz`` for the local sources and records, per event, whether the value was
naive (assumed local) or aware.
"""

from __future__ import annotations

import datetime as _dt

UTC = _dt.timezone.utc


def parse_ts(value: str | int | float, tz: _dt.tzinfo | None = UTC) -> _dt.datetime:
    """Parse ISO-8601, 'YYYY-MM-DD HH:MM:SS', or epoch seconds into an aware UTC datetime."""
    if isinstance(value, (int, float)):
        return _dt.datetime.fromtimestamp(float(value), UTC)
    text = str(value).strip()
    if not text:
        raise ValueError("empty timestamp")
    if text.isdigit():
        return _dt.datetime.fromtimestamp(float(text), UTC)
    text = text.replace("Z", "+00:00")
    try:
        d = _dt.datetime.fromisoformat(text)
    except ValueError:
        d = _dt.datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    if d.tzinfo is None:
        d = d.replace(tzinfo=tz or UTC)
    return d.astimezone(UTC)


def iso(d: _dt.datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def human_delta(seconds: float) -> str:
    seconds = abs(seconds)
    if seconds < 60:
        return f"{seconds:.0f}s"
    if seconds < 3600:
        return f"{seconds / 60:.1f}m"
    if seconds < 86400:
        return f"{seconds / 3600:.1f}h"
    return f"{seconds / 86400:.1f}d"
