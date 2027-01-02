"""Add "did you mean" to an error about a misspelled name. It changes the
message only: the name is still refused."""

from __future__ import annotations

from difflib import get_close_matches
from typing import Any, Iterable


def did_you_mean(given: Any, known: Iterable[str]) -> str:
    """`; did you mean 'x'?`, or "" when nothing known is close."""
    found = get_close_matches(str(given)[:100], sorted(known), n=1)
    return f"; did you mean {found[0]!r}?" if found else ""
