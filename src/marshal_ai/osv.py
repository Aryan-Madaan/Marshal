"""A local copy of the OSV vulnerability database, https://osv.dev.

What is installed is never sent anywhere. Instead OSV's public archive for a
whole ecosystem is downloaded (https://google.github.io/osv.dev/data/#data-dumps),
indexed into a SQLite file by package name, and searched here. The download
reveals only which ecosystems were asked for, such as "PyPI" or "Debian".

The archive is treated as untrusted: HTTPS to one host, no redirect away from
it, sizes capped, and entries are read from the zip into memory, never
extracted, so a file name inside it cannot write anywhere.

Records follow https://ossf.github.io/osv-schema/. Withdrawn ones are left out,
as are Red Hat and AlmaLinux bug-fix and enhancement notices, which are not
security advisories.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import quote, urlsplit

__all__ = ["ECOSYSTEMS", "Database", "cache_dir", "update"]

BASE_URL = "https://storage.googleapis.com/osv-vulnerabilities/"
# The ecosystems Marshal can compare versions for; names as in OSV's ecosystems.txt.
ECOSYSTEMS = ("PyPI", "npm", "Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux", "AlmaLinux", "Wolfi",
              "Chainguard")

MAX_DOWNLOAD_BYTES = 4_000_000_000  # Ubuntu's archive was 1.0 GB and Chainguard's 1.4 GB in January 2027
MAX_ENTRIES = 3_000_000
MAX_RECORD_BYTES = 40_000_000
MAX_TOTAL_BYTES = 80_000_000_000
_FORMAT = "1"
_USER_AGENT = "marshal-ai"
_NOT_SECURITY = ("ALBA-", "ALEA-", "RHBA-", "RHEA-")


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or ""
    return (Path(base) if os.path.isabs(base) else Path.home() / ".cache") / "marshal-ai" / "osv"


def _file(directory: Path, ecosystem: str) -> Path:
    return directory / f"{ecosystem.replace(' ', '_')}.sqlite"


class _SameHostOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        old, new = urlsplit(req.full_url), urlsplit(newurl)
        if new.scheme != "https" or new.netloc != old.netloc:
            raise OSError("the download tried to redirect to another address; refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url: str) -> Any:
    opener = urllib.request.build_opener(_SameHostOnly)
    opener.addheaders = [("User-Agent", _USER_AGENT)]
    return opener.open(url, timeout=60)


def _download(ecosystem: str, into: Any) -> None:
    url = f"{BASE_URL}{quote(ecosystem)}/all.zip"
    with _open(url) as response:
        size = 0
        while chunk := response.read(1 << 20):
            size += len(chunk)
            if size > MAX_DOWNLOAD_BYTES:
                raise OSError("the download is larger than any real database")
            into.write(chunk)
        expected = response.headers.get("Content-Length")
    if expected and int(expected) != size:
        raise OSError("the download was cut short")
    into.flush()


def _records(archive: Path) -> Iterator[Optional[dict[str, Any]]]:
    """Each record in the zip; None for one that cannot be read."""
    with zipfile.ZipFile(archive) as zipped:
        entries = zipped.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ValueError("too many entries in the archive")
        total = 0
        for entry in entries:
            if not entry.filename.endswith(".json"):
                continue
            with zipped.open(entry) as handle:
                data = handle.read(MAX_RECORD_BYTES + 1)
            total += len(data)
            if total > MAX_TOTAL_BYTES:
                raise ValueError("the archive unpacks to more than any real database")
            try:
                record = json.loads(data) if len(data) <= MAX_RECORD_BYTES else None
            except (ValueError, RecursionError):
                record = None
            yield record if isinstance(record, dict) else None


def _rating(record: dict[str, Any], affected: dict[str, Any]) -> tuple[str, str]:
    """(the publisher's own rating word, a CVSS 3 vector) — either may be ""."""
    label, vector = "", ""
    for severity in [*(affected.get("severity") or []), *(record.get("severity") or [])]:
        if severity.get("type") == "Ubuntu":
            label = label or str(severity.get("score", ""))
        elif severity.get("type") == "CVSS_V3":
            vector = vector or str(severity.get("score", ""))
    specific = affected.get("ecosystem_specific") or {}
    for source in (specific, affected.get("database_specific") or {}, record.get("database_specific") or {}):
        label = label or str(source.get("severity") or "")
    if urgency := str(specific.get("urgency") or ""):  # Debian
        label = label or urgency
    if str(record.get("id", "")).startswith(("ALSA-", "RLSA-", "RXSA-")):
        # Red Hat's rating, which these copy into the summary: "Important: openssl security update".
        label = label or str(record.get("summary", "")).partition(":")[0]
    return label.lower()[:20], vector[:200]


def _kept(base: str, ecosystem: str) -> bool:
    """Leaves out product lines no inventory is ever matched with; they are most of Red Hat's and Ubuntu's data."""
    if base == "Red Hat":
        return ecosystem.startswith("Red Hat:enterprise_linux:")
    if base == "Ubuntu":  # not the FIPS, real-time or vendor-hardware variants
        return re.fullmatch(r"Ubuntu:(?:Pro:)?[0-9]{2}\.[0-9]{2}(?::LTS)?", ecosystem) is not None
    return True


def _rows(record: dict[str, Any], base: str) -> Iterator[tuple[str, str, str]]:
    """(package name, affected ecosystem, compact record) for one advisory."""
    id = str(record.get("id", ""))
    if "withdrawn" in record or id.startswith(_NOT_SECURITY) or (
            str(record.get("summary", "")).startswith(("Red Hat Bug Fix", "Red Hat Enhancement"))):
        return
    others = [*(record.get("aliases") or []), *(record.get("upstream") or [])]
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        name, ecosystem = str(package.get("name", "")), str(package.get("ecosystem", ""))
        if not name or ecosystem.split(":")[0] != base or not _kept(base, ecosystem):
            continue
        ranges = [
            [[key, str(value)] for event in r.get("events", []) for key, value in event.items()]
            for r in affected.get("ranges") or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")
        ]
        label, vector = _rating(record, affected)
        compact: dict[str, Any] = {"id": id, "ranges": ranges}
        if cves := [str(v) for v in others if str(v).startswith("CVE-")]:
            compact["cves"] = cves[:500]
        if label:
            compact["label"] = label
        if vector:
            compact["cvss"] = vector
        # Distributions list every old version again, megabytes of it; their ranges already say the same.
        if base in ("PyPI", "npm") or not ranges:
            compact["versions"] = [str(v) for v in affected.get("versions") or []]
        yield name, ecosystem, json.dumps(compact, separators=(",", ":"))


def _index(archive: Path, target: Path, ecosystem: str) -> None:
    fd, temporary = tempfile.mkstemp(dir=target.parent, suffix=".partial")
    os.close(fd)
    try:
        db = sqlite3.connect(temporary)
        try:
            db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;"
                             "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);"
                             "CREATE TABLE advisory(name TEXT, ecosystem TEXT, data TEXT);")
            unreadable = count = 0
            for record in _records(archive):
                try:
                    rows = list(_rows(record, ecosystem)) if record is not None else None
                except (AttributeError, TypeError, ValueError):
                    rows = None  # not shaped like the schema says
                if rows is None:
                    unreadable += 1
                    continue
                count += len(rows)
                db.executemany("INSERT INTO advisory VALUES (?, ?, ?)", rows)
            if not count:
                raise ValueError("the archive holds no usable records")
            db.execute("CREATE INDEX by_name ON advisory(name)")
            db.executemany("INSERT INTO meta VALUES (?, ?)", [
                ("format", _FORMAT), ("downloaded", str(int(time.time()))), ("unreadable", str(unreadable)),
            ])
            db.commit()
        finally:
            db.close()
        os.replace(temporary, target)  # the old copy stays until the new one is complete
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def update(ecosystems: "list[str] | tuple[str, ...]", directory: "str | Path | None" = None) -> dict[str, str]:
    """Download and index `ecosystems` (a release suffix such as ":12" is
    ignored). Returns {ecosystem: ""} for success or the reason it failed."""
    folder = Path(directory) if directory else cache_dir()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    results = {}
    for ecosystem in sorted({e.split(":")[0] for e in ecosystems} & set(ECOSYSTEMS)):
        try:
            with tempfile.NamedTemporaryFile(dir=folder, suffix=".zip", delete_on_close=False) as archive:
                _download(ecosystem, archive)
                archive.close()  # Windows cannot open it a second time while it is open
                _index(Path(archive.name), _file(folder, ecosystem), ecosystem)
            results[ecosystem] = ""
        except (OSError, ValueError, zipfile.BadZipFile, sqlite3.Error, EOFError, NotImplementedError) as exc:
            results[ecosystem] = str(exc) or type(exc).__name__
    return results


class Database:
    """The indexed copy of one ecosystem. Open it with `Database.open`."""

    def __init__(self, connection: sqlite3.Connection, downloaded: int, unreadable: int) -> None:
        self._db, self.downloaded, self.unreadable = connection, downloaded, unreadable

    @classmethod
    def open(cls, ecosystem: str, directory: "str | Path | None" = None) -> Optional["Database"]:
        """None when there is no usable copy: not downloaded, damaged or from an older Marshal."""
        path = _file(Path(directory) if directory else cache_dir(), ecosystem.split(":")[0])
        if not path.is_file():
            return None
        try:
            db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        except sqlite3.Error:
            return None
        try:
            meta = dict(db.execute("SELECT key, value FROM meta"))
            if meta.get("format") != _FORMAT:
                raise ValueError("old format")
            return cls(db, int(meta["downloaded"]), int(meta["unreadable"]))
        except (sqlite3.Error, ValueError, KeyError):
            db.close()
            return None

    def advisories(self, name: str) -> Iterator[tuple[str, dict[str, Any]]]:
        """(affected ecosystem, record) for every advisory naming this package."""
        for ecosystem, data in self._db.execute("SELECT ecosystem, data FROM advisory WHERE name = ?", (name,)):
            yield ecosystem, json.loads(data)

    def close(self) -> None:
        self._db.close()
