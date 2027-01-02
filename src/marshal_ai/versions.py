"""Compare version numbers the way each package ecosystem does.

"Is 1.2.0~rc1-1 older than 1.2.0-1?" has a different answer in every packaging
system, and a wrong answer is either a missed vulnerability or a false alarm.
So each comparison follows that system's own rules, and a string those rules
cannot read raises `ValueError`: the caller reports it as not checked.

- PyPI: https://packaging.python.org/en/latest/specifications/version-specifiers/
- npm: https://semver.org/spec/v2.0.0.html
- Debian, Ubuntu: Debian Policy 5.6.12 (the `dpkg` algorithm)
- Alpine, Wolfi, Chainguard: apk-tools `src/version.c`
- Red Hat, Rocky, AlmaLinux: rpm `rpmio/rpmvercmp.cc`
"""

from __future__ import annotations

import re
from typing import Any, Callable, Optional

MAX_VERSION = 200  # longer is not a real version, and bounds the pattern matching below

# The pattern published in the version-specifiers specification.
_PEP440 = re.compile(
    r"v?(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)"
    r"(?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?"
    r"(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?"
    r"(?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?",
    re.IGNORECASE,
)
_SEMVER = re.compile(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?")
_DPKG = re.compile(r"(?:[0-9]+:)?[A-Za-z0-9.+~:-]+")
_RPM = re.compile(r"(?:[0-9]+:)?[A-Za-z0-9._+~^-]+")


def _sign(a: Any, b: Any) -> int:
    return (a > b) - (a < b)


def _pep440_key(text: str) -> tuple[Any, ...]:
    match = _PEP440.fullmatch(text.strip())
    if not match:
        raise ValueError("not a PEP 440 version")
    release = [int(part) for part in match["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    post = int(match["post_n1"] or match["post_n2"] or 0) if match["post"] else -1
    if match["pre"]:
        letter = match["pre_l"].lower()
        letter = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(letter, letter)
        pre: tuple[Any, ...] = (1, letter, int(match["pre_n"] or 0))
    else:
        pre = (0,) if match["dev"] and post < 0 else (2,)  # 1.0.dev1 sorts before 1.0a1
    dev = (0, int(match["dev_n"] or 0)) if match["dev"] else (1,)
    local = tuple(
        (1, int(part), "") if part.isdigit() else (0, 0, part.lower())
        for part in re.split(r"[-_.]", match["local"]) if part
    ) if match["local"] else ()
    return int(match["epoch"] or 0), tuple(release), pre, post, dev, local


def _pep440(a: str, b: str) -> int:
    return _sign(_pep440_key(a), _pep440_key(b))


def _semver_key(text: str) -> tuple[Any, ...]:
    match = _SEMVER.fullmatch(text.strip())
    if not match:
        raise ValueError("not a semantic version")
    pre = match[4]
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return int(match[1]), int(match[2]), int(match[3]), (0, parts) if pre else (1, ())


def _semver(a: str, b: str) -> int:
    return _sign(_semver_key(a), _semver_key(b))


def _dpkg_order(char: str) -> int:
    if not char or char.isdigit():
        return 0
    if char == "~":
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


def _dpkg_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            left, right = _dpkg_order(a[i:i + 1]), _dpkg_order(b[j:j + 1])
            if left != right:
                return _sign(left, right)
            i, j = i + 1, j + 1
        start_a, start_b = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        left, right = int(a[start_a:i] or 0), int(b[start_b:j] or 0)
        if left != right:
            return _sign(left, right)
    return 0


def _evr(text: str, pattern: re.Pattern[str]) -> tuple[int, str, str]:
    """[epoch:]version[-release]"""
    if not pattern.fullmatch(text):
        raise ValueError("not a package version")
    epoch, colon, rest = text.partition(":")
    if not colon:
        epoch, rest = "0", text
    version, dash, release = rest.rpartition("-")
    if not dash:
        version, release = rest, ""
    return int(epoch), version, release


def _dpkg(a: str, b: str) -> int:
    (epoch_a, up_a, rev_a), (epoch_b, up_b, rev_b) = _evr(a, _DPKG), _evr(b, _DPKG)
    return _sign(epoch_a, epoch_b) or _dpkg_part(up_a, up_b) or _dpkg_part(rev_a, rev_b)


_RPM_TOKEN = re.compile(r"[0-9]+|[A-Za-z]+|~|\^")


def _rpm_part(a: str, b: str) -> int:
    left, right = _RPM_TOKEN.findall(a), _RPM_TOKEN.findall(b)
    for i in range(max(len(left), len(right))):
        x = left[i] if i < len(left) else ""
        y = right[i] if i < len(right) else ""
        if x == y:
            continue
        if "~" in (x, y):  # sorts before everything, even the end
            return -1 if x == "~" else 1
        if "^" in (x, y):  # after the end, before anything else
            if not x or not y:
                return -1 if not x else 1
            return -1 if x == "^" else 1
        if not x or not y:
            return -1 if not x else 1
        if x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        if result := _sign(int(x), int(y)) if x.isdigit() else _sign(x, y):
            return result
    return 0


def _rpm(a: str, b: str) -> int:
    (epoch_a, ver_a, rel_a), (epoch_b, ver_b, rel_b) = _evr(a, _RPM), _evr(b, _RPM)
    return _sign(epoch_a, epoch_b) or _rpm_part(ver_a, ver_b) or _rpm_part(rel_a, rel_b)


# apk token kinds, in the order apk-tools ranks them.
_FIRST, _DIGIT, _LETTER, _SUFFIX, _SUFFIX_NO, _HASH, _REVISION, _END = range(8)
_APK_SUFFIXES = ("alpha", "beta", "pre", "rc", "", "cvs", "svn", "git", "hg", "p")
_APK_NO_SUFFIX = _APK_SUFFIXES.index("")
_APK_TOKEN = re.compile(
    r"(?P<letter>[a-z])|(?P<dot>\.)?(?P<digits>[0-9]+)|_(?P<suffix>[a-z]+)|~(?P<hash>[0-9a-f]+)|-r(?P<revision>[0-9]+)"
)


def _apk_tokens(text: str) -> list[tuple[int, Any]]:
    first = re.match(r"[0-9]+", text)
    if not first:
        raise ValueError("not an apk version")
    tokens: list[tuple[int, Any]] = [(_FIRST, int(first[0]))]
    at = first.end()
    while at < len(text):
        match = _APK_TOKEN.match(text, at)
        previous = tokens[-1][0]
        if not match:
            raise ValueError("not an apk version")
        at = match.end()
        if match["letter"] and previous <= _DIGIT:
            tokens.append((_LETTER, match["letter"]))
        elif match["digits"] and match["dot"] and previous <= _DIGIT:
            tokens.append((_DIGIT, match["digits"]))
        elif match["digits"] and not match["dot"] and previous == _SUFFIX:
            tokens.append((_SUFFIX_NO, int(match["digits"])))
        elif match["suffix"] in _APK_SUFFIXES and match["suffix"] and previous <= _SUFFIX_NO:
            tokens.append((_SUFFIX, _APK_SUFFIXES.index(match["suffix"])))
        elif match["hash"] and previous < _HASH:
            tokens.append((_HASH, match["hash"]))
        elif match["revision"] and previous < _REVISION:
            tokens.append((_REVISION, int(match["revision"])))
        else:
            raise ValueError("not an apk version")
    tokens.append((_END, 0))
    return tokens


def _apk(a: str, b: str) -> int:
    left, right = _apk_tokens(a), _apk_tokens(b)
    for (kind_a, x), (kind_b, y) in zip(left, right):
        if kind_a != kind_b:
            break
        if kind_a == _END:
            return 0
        if kind_a == _DIGIT and not (x[0] == "0" or y[0] == "0"):
            x, y = int(x), int(y)
        if result := _sign(x, y):
            return result
    # One side goes on: it is the newer one, unless what follows marks a pre-release.
    if kind_a == _SUFFIX and x < _APK_NO_SUFFIX:
        return -1
    if kind_b == _SUFFIX and y < _APK_NO_SUFFIX:
        return 1
    return _sign(kind_b, kind_a)


_COMPARATORS: dict[str, Callable[[str, str], int]] = {
    "PyPI": _pep440, "npm": _semver, "Debian": _dpkg, "Ubuntu": _dpkg, "Alpine": _apk, "Wolfi": _apk,
    "Chainguard": _apk, "Red Hat": _rpm, "Rocky Linux": _rpm, "AlmaLinux": _rpm,
}


def comparator(ecosystem: str) -> Optional[Callable[[str, str], int]]:
    """`compare(a, b)` returning -1, 0 or 1 for an OSV ecosystem such as
    "Debian:12", or None when Marshal cannot compare its versions. The
    function raises `ValueError` for a version string it cannot read."""
    compare = _COMPARATORS.get(ecosystem.split(":")[0])
    if compare is None:
        return None

    def checked(a: str, b: str) -> int:
        if len(a) > MAX_VERSION or len(b) > MAX_VERSION:
            raise ValueError("version too long")
        return compare(a, b)

    return checked
