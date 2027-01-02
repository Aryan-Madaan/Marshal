"""Is anything installed here known to be vulnerable or no longer supported?

    marshal-ai machine --update-db      # download the vulnerability list, then check this machine
    marshal-ai machine --project . --sbom image.cdx.json --fail-on high

`check` takes an `Inventory` (see `marshal_ai.software`) and returns the same
report `marshal-ai scan` does, written for someone without a security team:
one entry per thing to upgrade, worst first, and always what was not checked.

Vulnerabilities come from the local OSV copy (`marshal_ai.osv`); nothing about
the machine is sent anywhere. Linux packages are compared only with their own
distribution's advisories, because distributions fix holes without changing
the upstream version number.

End-of-support dates are a small table in this file, taken on `LIFECYCLE_AS_OF`
from the vendors' pages:

- Python: https://peps.python.org/api/release-cycle.json
- Node.js: https://github.com/nodejs/Release/blob/main/schedule.json
- Debian, Ubuntu: https://debian.pages.debian.net/distro-info-data/ (Debian's date is the end of LTS,
  Ubuntu's the end of standard support)
- Alpine: https://alpinelinux.org/releases.json
- Red Hat: https://access.redhat.com/product-life-cycles/ (RHEL 7:
  https://www.redhat.com/en/technologies/linux-platforms/enterprise-linux/rhel-7-end-of-maintenance)
- Rocky Linux: https://docs.rockylinux.org/10/releases/
- AlmaLinux: https://wiki.almalinux.org/release-notes/
"""

from __future__ import annotations

import datetime
import math
import re
import sqlite3
import time
from dataclasses import dataclass, field
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from marshal_ai.osv import ECOSYSTEMS, Database
from marshal_ai.scan import SEVERITIES, ScanFinding, ScanReport
from marshal_ai.software import Inventory, Software
from marshal_ai.versions import comparator

__all__ = ["LIFECYCLE_AS_OF", "MachineReport", "check"]

LIFECYCLE_AS_OF = "2027-01-02"
# release -> the day security fixes stop (YYYY-MM-DD).
_LIFECYCLE: dict[str, dict[str, str]] = {
    "python": {
        "2.6": "2013-10-29", "2.7": "2020-01-01", "3.0": "2009-06-27", "3.1": "2012-04-09", "3.2": "2016-02-20",
        "3.3": "2017-09-29", "3.4": "2019-03-18", "3.5": "2020-09-30", "3.6": "2021-12-23", "3.7": "2023-06-27",
        "3.8": "2024-10-07", "3.9": "2025-10-31", "3.10": "2026-10-01", "3.11": "2027-10-31",
        "3.12": "2028-10-31", "3.13": "2029-10-31", "3.14": "2030-10-31", "3.15": "2031-10-31",
    },
    "node": {
        "4": "2018-04-30", "5": "2016-06-30", "6": "2019-04-30", "7": "2017-06-30", "8": "2019-12-31",
        "9": "2018-06-30", "10": "2021-04-30", "11": "2019-06-01", "12": "2022-04-30", "13": "2020-06-01",
        "14": "2023-04-30", "15": "2021-06-01", "16": "2023-09-11", "17": "2022-06-01", "18": "2025-04-30",
        "19": "2023-06-01", "20": "2026-04-30", "21": "2024-06-01", "22": "2027-04-30", "23": "2025-06-01",
        "24": "2028-04-30", "25": "2026-06-01", "26": "2029-04-30",
    },
    "debian": {
        "7": "2018-05-31", "8": "2020-06-30", "9": "2022-06-30", "10": "2024-06-30", "11": "2026-08-31",
        "12": "2028-06-30", "13": "2030-06-30",
    },
    "ubuntu": {
        "14.04": "2019-04-25", "16.04": "2021-04-30", "18.04": "2023-05-31", "20.04": "2025-05-31",
        "22.04": "2027-06-01", "23.10": "2024-07-11", "24.04": "2029-05-31", "24.10": "2025-07-10",
        "20.10": "2021-07-22", "21.04": "2022-01-20", "21.10": "2022-07-14", "22.10": "2023-07-20",
        "23.04": "2024-01-25", "25.04": "2026-01-15", "25.10": "2026-07-09", "26.04": "2031-05-29", "26.10": "2027-07-15",
    },
    "alpine": {
        "3.7": "2019-11-01", "3.8": "2020-05-01", "3.9": "2020-11-01", "3.10": "2021-05-01", "3.11": "2021-11-01",
        "3.12": "2022-05-01", "3.13": "2022-11-01", "3.14": "2023-05-01", "3.15": "2023-11-01",
        "3.16": "2024-05-23", "3.17": "2024-11-22", "3.18": "2025-05-09", "3.19": "2025-11-01",
        "3.20": "2026-04-01", "3.21": "2026-11-01", "3.22": "2027-05-01", "3.23": "2027-11-01",
        "3.24": "2028-06-01", "3.25": "2028-11-01",
    },
    "rhel": {"7": "2024-06-30", "8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "rocky": {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
    "almalinux": {"8": "2029-05-31", "9": "2032-05-31", "10": "2035-05-31"},
}
_OS_ALIASES = {"redhat": "rhel", "alma": "almalinux"}
_OS_NAMES = {"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine Linux", "rhel": "Red Hat Enterprise Linux",
             "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "python": "Python", "node": "Node.js"}

_LABELS = {"critical": "critical", "high": "high", "important": "high", "medium": "medium", "moderate": "medium",
           "low": "low", "negligible": "low", "unimportant": "low"}
_OS_KINDS = ("Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux", "AlmaLinux", "Wolfi", "Chainguard")
# Names and versions come from files anyone could have written, and end up in commands people paste.
_SAFE_ARGUMENT = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@/._+~:!-]{0,150}")
_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}


def _cvss3(vector: str) -> str:
    """The CVSS 3.1 base score of a vector as a word, or "" if unreadable.
    https://www.first.org/cvss/v3.1/specification-document"""
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    try:
        changed = parts["S"] == "C"
        privileges = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[parts["PR"]]
        value = {name: table[parts[name]] for name, table in _CVSS3.items()}
    except KeyError:
        return ""
    iss = 1 - (1 - value["C"]) * (1 - value["I"]) * (1 - value["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return "low"
    exploit = 8.22 * value["AV"] * value["AC"] * privileges * value["UI"]
    score = math.ceil(min((1.08 if changed else 1) * (impact + exploit), 10) * 10 - 1e-6) / 10
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


@dataclass(frozen=True)
class Problem:
    """One installed package with known vulnerabilities."""

    host: str
    ecosystem: str
    name: str  # what you upgrade: the installed package
    version: str
    location: str
    severity: str
    fixed: str  # lowest version that fixes every fixable one; "" when none is fixed
    ids: tuple[str, ...]  # CVE ids, or the advisory's own id where there is none
    unfixed: int
    malicious: bool = False
    pro: str = ""  # fixes that are only in Ubuntu Pro: "all", "some" or ""
    rated: bool = True


@dataclass(frozen=True)
class MachineReport:
    report: ScanReport
    problems: list[Problem] = field(default_factory=list)
    complete: bool = True  # False when some vulnerabilities could not be looked up at all

    def to_dict(self) -> dict[str, Any]:
        return {**self.report.to_dict(), "vulnerabilities_complete": self.complete,
                "packages": [vars(p) | {"ids": list(p.ids)} for p in self.problems]}


def _applies(installed: str, advisory: str) -> bool:
    """Whether an advisory written for `advisory` covers the release `installed`."""
    if installed.startswith("Ubuntu:"):
        return advisory in (installed, installed.replace("Ubuntu:", "Ubuntu:Pro:"))
    if installed.startswith("Red Hat:enterprise_linux:"):
        version = installed.rsplit(":", 1)[1]
        major = version.split(".")[0]
        # RHEL 8 and 9 advisories name a repository ("::baseos"), RHEL 10 ones a minor release.
        return advisory.startswith(f"Red Hat:enterprise_linux:{major}::") or advisory == installed
    return advisory == installed


def _affected(version: str, record: dict[str, Any], compare: Callable[[str, str], int]) -> tuple[bool, str]:
    """OSV's evaluation (https://ossf.github.io/osv-schema/#evaluation), and
    the first fixed version above `version`. Raises `ValueError`."""
    listed, affected, fixed = version in record.get("versions", ()), False, ""

    def order(a: tuple[str, str], b: tuple[str, str]) -> int:
        if "0" in (a[1], b[1]):  # "0" means before every version, pre-releases included
            return (a[1] != "0") - (b[1] != "0")
        return compare(a[1], b[1])

    for events in record["ranges"]:
        limits = [v for kind, v in events if kind == "limit"]
        if limits and not any(v == "*" or compare(version, v) < 0 for v in limits):
            continue
        inside = False
        for kind, at in sorted((e for e in events if e[0] != "limit"), key=cmp_to_key(order)):
            if kind == "introduced" and (at == "0" or compare(version, at) >= 0):
                inside = True
            elif kind == "fixed" and compare(version, at) >= 0:
                inside = False
            elif kind == "last_affected" and compare(version, at) > 0:
                inside = False
        if inside:
            affected = True
            later = [at for kind, at in events if kind == "fixed" and compare(version, at) < 0]
            for at in later:
                if not fixed or compare(at, fixed) < 0:
                    fixed = at
    return affected or listed, fixed


def _rate(record: dict[str, Any]) -> str:
    return _LABELS.get(record.get("label", "")) or _cvss3(record.get("cvss", ""))


def _worst(severities: Iterable[str]) -> str:
    return min(severities, key=SEVERITIES.index)


def _match(item: Software, database: Database, skipped: dict[str, set[str]]) -> Optional[Problem]:
    compare = comparator(item.ecosystem)
    assert compare is not None
    names = [(item.source_name or item.name, item.source_version or item.version)]
    if item.ecosystem.split(":")[0] in ("Red Hat", "AlmaLinux", "Rocky Linux") and item.name != names[0][0]:
        names.append((item.name, item.version))  # some of these advisories name the binary package

    ratings, ids, fixes = [], {}, []
    unfixed: set[str] = set()
    malicious = False
    normal_fix: set[str] = set()
    pro_fix: dict[str, str] = {}
    for name, version in names:
        for ecosystem, record in database.advisories(name):
            if not _applies(item.ecosystem, ecosystem):
                continue
            if not record["ranges"] and not record.get("versions"):
                skipped["advisories that name no versions"].add(record["id"])
                continue
            try:
                try:
                    affected, fixed = _affected(version, record, compare)
                except ValueError:
                    if version not in record.get("versions", ()):
                        raise
                    affected, fixed = True, ""  # listed by name, though its ranges cannot be read
                # A "module" build and a plain build of one RPM are different packages with similar numbers.
                if fixed and item.ecosystem.split(":")[0] in ("Red Hat", "AlmaLinux", "Rocky Linux") and (
                        (".module" in fixed) != (".module" in version)):
                    continue
            except ValueError:
                skipped["packages with a version (theirs or an advisory's) that could not be compared"].add(f"{item.name} {version}")
                continue
            if not affected:
                continue
            found = record.get("cves") or [record["id"]]
            ids.update(dict.fromkeys(found))
            if record["id"].startswith("MAL-"):
                malicious = True
                ratings.append("critical")
                continue
            if rating := _rate(record):
                ratings.append(rating)
            if not fixed:
                unfixed.update(found)
            elif ecosystem.startswith("Ubuntu:Pro:"):
                pro_fix.update(dict.fromkeys(found, fixed))
            else:
                normal_fix.update(found)
                fixes.append(fixed)
    if not ids:
        return None
    only_pro = {i: v for i, v in pro_fix.items() if i not in normal_fix}
    pro = ("some" if fixes else "all") if only_pro else ""
    if pro == "all":
        fixes = list(only_pro.values())
    best = ""
    for at in fixes:
        if not best or compare(at, best) > 0:
            best = at
    unfixed -= normal_fix | pro_fix.keys()
    severity = _worst(ratings) if ratings else "medium"
    return Problem(item.host, item.ecosystem, item.name, item.version, item.location, severity, best, tuple(ids),
                   len(unfixed), malicious, pro, bool(ratings))


# -- writing it up ------------------------------------------------------------


def _finding(id: str, severity: str, title: str, where: str, why: str, fix: str) -> ScanFinding:
    return ScanFinding(id, severity, title, where, 0, why, fix)


def _some(values: Iterable[str], limit: int = 5) -> str:
    values = list(dict.fromkeys(values))
    return ", ".join(values[:limit]) + (f" and {len(values) - limit} more" if len(values) > limit else "")


def _holes(problems: list[Problem]) -> str:
    ids = _some((i for p in problems for i in p.ids), 4)
    count = len({i for p in problems for i in p.ids})
    return f"{count} known security hole{'s' if count != 1 else ''} ({ids})"


def _upgrade_command(group: list[Problem], target: str) -> str:
    name, ecosystem = group[0].name, group[0].ecosystem
    if not (_SAFE_ARGUMENT.fullmatch(name) and _SAFE_ARGUMENT.fullmatch(target)):
        return f"Upgrade it to version {target} or newer."
    locations = " ".join(p.location for p in group)
    if ecosystem == "PyPI":
        if "uv.lock" in locations:
            how = f"`uv lock --upgrade-package {name}`"
        elif ".txt" in locations:
            how = f"write `{name}=={target}` in the requirements file and reinstall"
        else:
            how = f"`pip install --upgrade '{name}>={target}'` with that Python"
    elif "lib/node_modules/" in locations:
        how = f"`npm install -g {name}@{target}`"
    else:
        how = (f"`npm install {name}@{target}`; if another package pulls it in, add it under `overrides` in "
               "package.json")
    return f"Upgrade {name} to {target} or newer: {how}."


# A package inside a globally installed npm tool: upgrading it on its own would change nothing.
_NPM_TOOL = re.compile(r"lib/node_modules/((?:@[^/]+/)?[^/]+)/node_modules/")


def _tool_findings(problems: list[Problem]) -> tuple[list[ScanFinding], list[Problem]]:
    tools: dict[tuple[str, str], list[Problem]] = {}
    others = []
    for problem in problems:
        inside = _NPM_TOOL.search(problem.location) if problem.ecosystem == "npm" else None
        if inside and not problem.malicious:
            tools.setdefault((problem.host, inside[1]), []).append(problem)
        else:
            others.append(problem)
    findings = []
    for (host, tool), group in tools.items():
        group.sort(key=lambda p: (SEVERITIES.index(p.severity), p.name))
        parts = _some((f"{p.name} {p.version}" for p in group), 6)
        update = (f"Update {tool}: `npm install -g {tool}@latest`" if _SAFE_ARGUMENT.fullmatch(tool)
                  else "Update that tool")
        findings.append(_finding(
            "VUL001", group[0].severity, f"The installed tool {tool} carries vulnerable packages",
            f"{host}: {_some(p.location for p in group)}", f"Inside it: {parts}. Together: {_holes(group)}.",
            f"{update}, then run this check again. If it still lists them, the tool's authors have not updated "
            "them yet; remove the tool if you don't use it."))
    return findings, others


def _language_findings(problems: list[Problem]) -> list[ScanFinding]:
    findings, problems = _tool_findings(problems)
    groups: dict[tuple[str, str, str], list[Problem]] = {}
    for problem in problems:
        groups.setdefault((problem.host, problem.ecosystem, problem.name), []).append(problem)
    for (host, ecosystem, name), group in groups.items():
        where = f"{host}: {_some(p.location for p in group)}" if host else _some(p.location for p in group)
        installed = _some(p.version for p in group)
        if any(p.malicious for p in group):
            findings.append(_finding(
                "VUL002", "critical", f"Malicious package installed: {name} {installed}", where,
                f"{name} is listed as malware ({_some(i for p in group for i in p.ids)}). It may already have run "
                "and stolen passwords or keys from this computer.",
                "Remove it now, then change every password and key that computer or build could read."))
            continue
        compare = comparator(ecosystem)
        assert compare is not None
        target = ""
        for problem in group:
            if problem.fixed and (not target or compare(problem.fixed, target) > 0):
                target = problem.fixed
        why = f"The installed version has {_holes(group)}."
        if unfixed := max(p.unfixed for p in group):
            why += f" No fix has been released yet for {unfixed} of them."
        if not all(p.rated for p in group):
            why += " The database gives no severity rating for at least one, so treat the rating here as a guess."
        fix = _upgrade_command(group, target) if target else (
            "No fixed version has been released. Check the advisory, and remove the package or limit what can "
            "reach it if you can.")
        findings.append(_finding("VUL001", _worst(p.severity for p in group), f"{name} {installed} is vulnerable",
                                 where, why, fix))
    return findings


def _system_findings(problems: list[Problem]) -> list[ScanFinding]:
    """Operating-system packages: one command updates them all, so one entry says so."""
    groups: dict[tuple[str, str, str], list[Problem]] = {}
    for problem in problems:
        kind = "unfixed" if not problem.fixed else "pro" if problem.pro == "all" else "fixable"
        groups.setdefault((problem.host, problem.ecosystem, kind), []).append(problem)
    findings = []
    for (host, ecosystem, kind), group in groups.items():
        group.sort(key=lambda p: (SEVERITIES.index(p.severity), -len(p.ids), p.name))
        family = ecosystem.split(":")[0]
        where = f"{host}: {_some(p.location for p in group)}" if host else _some(p.location for p in group)
        packages = _some((p.name for p in group), 8)
        count = len({p.name for p in group})
        why = f"Worst first: {packages}. Together: {_holes(group)}."
        safe = [p.name for p in group if _SAFE_ARGUMENT.fullmatch(p.name)]
        command = {"Debian": "sudo apt-get update && sudo apt-get install --only-upgrade ",
                   "Ubuntu": "sudo apt-get update && sudo apt-get install --only-upgrade ",
                   "Alpine": "apk update && apk add --upgrade ", "Wolfi": "apk update && apk add --upgrade ",
                   "Chainguard": "apk update && apk add --upgrade "}.get(family, "sudo dnf upgrade ")
        command += " ".join(dict.fromkeys(safe[:40]))
        if any(p.pro == "some" for p in group):
            why += " Some of these are fixed only in Ubuntu Pro (`sudo pro attach`)."
        more = " The JSON output (--json) lists every package." if count > 8 else ""
        if kind == "unfixed":
            severity = "medium" if _worst(p.severity for p in group) in ("critical", "high") else "low"
            findings.append(_finding(
                "VUL003", severity, f"{count} system package(s) have holes your distribution has not fixed yet",
                where, why, "Nothing to install yet. Keep automatic updates on, and check again later." + more))
            continue
        fix = f"Install the updates: `{command}` — then restart the machine or the services that use them."
        if len(set(safe)) > 40:
            fix = "Install all updates (for example `sudo apt-get upgrade` or `sudo dnf upgrade`), then restart."
        if kind == "pro":
            fix = ("These fixes need Ubuntu Pro (free for a few personal machines): run `sudo pro attach`. "
                   + fix)
        if "image" in where or ".json" in where:
            fix += " For a container image, rebuild it from an up-to-date base image."
        findings.append(_finding(
            "VUL001", _worst(p.severity for p in group), f"{count} system package(s) need security updates", where,
            why, fix + more))
    return findings


def _numbers(release: str) -> tuple[float, ...]:
    return tuple(int(p) if p.isdigit() else math.inf for p in release.split("."))


def _lifecycle(items: list[Software], today: datetime.date) -> tuple[list[ScanFinding], list[str]]:
    findings, unknown, done = [], [], set()
    for item in items:
        if item.ecosystem == "os":
            product = _OS_ALIASES.get(item.name.lower(), item.name.lower())
        elif item.ecosystem == "runtime":
            product = item.name
        else:
            continue
        parts = item.version.split(".")
        release = parts[0] if product in ("node", "debian", "rhel", "rocky", "almalinux") else ".".join(parts[:2])
        if (item.host, product, release) in done:
            continue
        done.add((item.host, product, release))
        if product in ("wolfi", "chainguard"):  # rolling releases have no end date
            continue
        table = _LIFECYCLE.get(product, {})
        end = table.get(release)
        if end is None and table and (oldest := min(table, key=_numbers)) and _numbers(release) < _numbers(oldest):
            end = table[oldest]  # older than everything listed, so it ended no later than the oldest one
        label = f"{_OS_NAMES.get(product, product)} {item.version}"
        if end is None:
            unknown.append(f"whether {label} ({item.host}) is still supported: not in the table of "
                           f"{LIFECYCLE_AS_OF}, so unknown")
        elif datetime.date.fromisoformat(end) < today:
            extra = " unless you pay for Ubuntu Pro" if product == "ubuntu" else ""
            findings.append(_finding(
                "EOL001", "high", f"{label} no longer gets security fixes",
                f"{item.host}: {item.location}",
                f"Support ended on {end}. Holes found since then stay open{extra}.",
                f"Move to a supported version of {_OS_NAMES.get(product, product)}."))
    return findings, unknown


def check(inventory: Inventory, db_dir: "str | Path | None" = None,
          today: Optional[datetime.date] = None) -> MachineReport:
    """Known vulnerabilities and end of support for everything in `inventory`.
    Needs no network; run `marshal_ai.osv.update` first."""
    today = today or datetime.date.today()
    checked: list[str] = []
    not_checked = list(dict.fromkeys(inventory.not_checked))
    wanted: dict[str, list[Software]] = {}
    unsupported: dict[str, int] = {}
    for item in dict.fromkeys(inventory.software):
        if item.ecosystem in ("os", "runtime"):
            continue
        family = item.ecosystem.split(":")[0]
        if family in ECOSYSTEMS:
            wanted.setdefault(family, []).append(item)
        else:
            unsupported[family] = unsupported.get(family, 0) + 1

    problems: list[Problem] = []
    skipped: dict[str, set[str]] = {"advisories that name no versions": set(),
                                    "packages with a version (theirs or an advisory's) that could not be compared": set()}
    complete = True
    for family, items in sorted(wanted.items()):
        database = Database.open(family, db_dir)
        if database is None:
            complete = False
            not_checked.insert(0, f"VULNERABILITIES NOT CHECKED for {len(items)} {family} package(s): there is no "
                                  "downloaded database. Run `marshal-ai machine --update-db` with the same options.")
            continue
        try:
            matched = [p for item in items if (p := _match(item, database, skipped))]
        except (sqlite3.Error, ValueError, KeyError, TypeError):
            complete = False
            not_checked.insert(0, f"VULNERABILITIES NOT CHECKED for {family}: the database is damaged; run "
                                  "--update-db again.")
            continue
        finally:
            database.close()
        problems += matched
        if database.unreadable:
            not_checked.append(f"{database.unreadable} {family} advisories in the download could not be read")
        days = max(0, int((time.time() - database.downloaded) // 86400))
        stamp = datetime.date.fromtimestamp(database.downloaded).isoformat()
        stale = " — out of date, run --update-db" if days > 7 else ""
        checked.append(f"{len(items)} {family} package(s) for known vulnerabilities (OSV list downloaded {stamp}, "
                       f"{days} day(s) old{stale})")

    findings = _language_findings([p for p in problems if p.ecosystem.split(":")[0] not in _OS_KINDS])
    findings += _system_findings([p for p in problems if p.ecosystem.split(":")[0] in _OS_KINDS])
    ends, unknown = _lifecycle(inventory.software, today)
    findings += ends
    order = {"VUL002": 0, "VUL001": 1, "EOL001": 2, "VUL003": 3}
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), order[f.id], f.file, f.title))

    if any(i.ecosystem in ("os", "runtime") for i in inventory.software):
        checked.append(f"operating system, Python and Node.js support dates (table of {LIFECYCLE_AS_OF})")
    not_checked += [f"{count} package(s) of a kind or Linux release this check does not support: {kind}"
                    for kind, count in sorted(unsupported.items())]
    not_checked += [f"{len(values)} {what}: {_some(sorted(values))}" for what, values in skipped.items() if values]
    # Operating-system packages that cannot be matched leave the main question open.
    if {"deb", "apk", "rpm"} & unsupported.keys() or (unsupported and not wanted):
        complete = False
    if not inventory.software:
        not_checked.insert(0, "nothing was found to check, so this says nothing about safety")
        complete = False
    not_checked += unknown + [
        "known holes in Python and Node.js themselves, outside the operating system's packages (only support dates)",
        "software installed by hand or compiled, other languages, and packages in folders not listed above",
        "whether a vulnerable part is actually used, or an updated program has been restarted",
    ]
    return MachineReport(ScanReport(findings, checked, not_checked), problems, complete)
