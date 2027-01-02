"""Take values out of exported records, whose every field an attacker may have chosen."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from marshal_ai._terminal import _terminal_safe


def _clean(value: Any, limit: int = 256) -> str:
    """A string from a file, short and unable to break or forge a printed line."""
    if not isinstance(value, str):
        return ""
    text = value[:limit]
    if text.isprintable():  # nothing below could change it, and this runs several times per log line
        return text
    text = _terminal_safe(text).replace("\u2028", " ").replace("\u2029", " ")
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _dict(value: Any) -> dict:
    """A nested object, whether logged as one or as JSON text; {} for anything else."""
    if isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return {}
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _epoch(value: Any) -> float:
    """ISO 8601 text, or GitHub's milliseconds. Raises ValueError for anything else."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        at = value / 1000.0
    elif isinstance(value, str):
        moment = datetime.fromisoformat(value)
        at = (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
    else:
        raise ValueError("no time")
    if not 0 < at < 10_000_000_000:
        raise ValueError("time out of range")
    return at


def _flat(value: Any) -> dict:
    """Keys lower-cased and without "-" or "_": one vendor's API says riskLevel where its CLI says risk-level."""
    return {str(key).replace("-", "").replace("_", "").lower(): item for key, item in _dict(value).items()}
