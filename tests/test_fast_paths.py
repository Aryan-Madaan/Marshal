"""A shortcut that skips work must give what the long way gives."""

import sys

from marshal_ai._terminal import _terminal_safe
from marshal_ai._fields import _clean


def test_the_printable_shortcut_in_clean_changes_nothing_for_any_character():
    for code in range(sys.maxunicode + 1):
        text = f"a{chr(code)}b"
        long_way = _terminal_safe(text).replace("\u2028", " ").replace("\u2029", " ")
        assert _clean(text) == long_way.encode("utf-8", "backslashreplace").decode("utf-8"), hex(code)
