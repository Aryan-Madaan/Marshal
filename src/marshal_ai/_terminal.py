"""Make untrusted text safe to print in a terminal."""

from __future__ import annotations

import re

# Audit entries carry attacker-influenced text (queries, tool names,
# reasons echoing model output). Printed raw, an ESC sequence could
# rewrite the terminal, forge earlier lines, or plant an OSC 8 hyperlink;
# bidi and tag characters can make a line read differently than it is.
_UNSAFE_FOR_TERMINAL = re.compile("[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")


def _terminal_safe(text: str) -> str:
    return _UNSAFE_FOR_TERMINAL.sub(lambda m: f"\\x{{{ord(m.group()):x}}}", text)
