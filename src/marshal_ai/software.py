"""What is installed: one `Software` per package, read from files.

The readers here feed `marshal_ai.machine`. Anything else that can list
installed packages (a cloud collector, say) only has to produce the same
`Inventory`.

Every file is untrusted. Nothing found is executed or imported, only regular
files are read, links never lead out of the folder being read, every read is
capped, and whatever could not be read is listed in `not_checked`. The one
program run is the system's own `rpm`, from a fixed path with fixed
arguments, because the RPM database has no stable file format.

SBOM formats: CycloneDX JSON (https://cyclonedx.org/docs/latest/json/) and
SPDX 2.x JSON (https://spdx.github.io/spdx-spec/v2.3/), with packages named
by purl (https://github.com/package-url/purl-spec). Syft records a Linux
package's source package in the purl's `upstream` qualifier; Trivy records it
in `aquasecurity:trivy:Src*` properties.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional
from urllib.parse import unquote

from marshal_ai.versions import MAX_VERSION

__all__ = ["Inventory", "Software", "os_ecosystem", "read_machine", "read_project", "read_sbom"]

MAX_OS_DB_BYTES = 200_000_000
MAX_SBOM_BYTES = 200_000_000
MAX_LOCK_BYTES = 50_000_000
MAX_MANIFEST_BYTES = 5_000_000
MAX_HEADER_BYTES = 200_000
MAX_ITEMS = 500_000
MAX_FILES = 50_000
MAX_DEPTH = 40

_RPM_FORMAT = "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{SOURCERPM}\\n"
_SKIP_DIRS = frozenset({".git", "node_modules", "venv", ".venv", "site-packages", "__pycache__", ".tox", ".nox"})
# Release code names, for SBOMs that write `distro=bookworm`.
_CODENAMES = {
    "buster": ("debian", "10"), "bullseye": ("debian", "11"), "bookworm": ("debian", "12"),
    "trixie": ("debian", "13"), "forky": ("debian", "14"), "bionic": ("ubuntu", "18.04"),
    "focal": ("ubuntu", "20.04"), "jammy": ("ubuntu", "22.04"), "noble": ("ubuntu", "24.04"),
    "resolute": ("ubuntu", "26.04"),
}


@dataclass(frozen=True)
class Software:
    """One installed thing.

    `ecosystem` is the OSV ecosystem name ("PyPI", "npm", "Debian:12", see
    `os_ecosystem`), "os" for the operating system itself (name = its
    os-release ID), "runtime" for a Python or Node interpreter that did not
    come from the operating system, or anything else for packages that cannot
    be checked. Linux distributions publish advisories by *source* package, so
    `source_name`/`source_version` carry that when it differs.
    """

    ecosystem: str
    name: str
    version: str
    location: str = ""  # the file or database it was read from
    host: str = ""  # which machine, image or service
    source_name: str = ""
    source_version: str = ""


@dataclass
class Inventory:
    software: list[Software] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)

    def add(self, item: Software) -> None:
        if len(item.name) > 300 or len(item.version) > MAX_VERSION:
            if (note := "entries with an impossibly long name or version were left out") not in self.not_checked:
                self.not_checked.append(note)
        elif len(self.software) < MAX_ITEMS:
            self.software.append(item)
        elif (note := f"more than {MAX_ITEMS} packages; the rest were left out") not in self.not_checked:
            self.not_checked.append(note)

    def extend(self, other: "Inventory") -> None:
        for item in other.software:
            self.add(item)
        self.not_checked.extend(other.not_checked)


def os_ecosystem(os_id: str, version_id: str) -> str:
    """The OSV ecosystem for a Linux release, or "" if OSV matching is not supported for it."""
    os_id, major = os_id.lower(), version_id.split(".")[0]
    if os_id in ("wolfi", "chainguard"):
        return os_id.capitalize()
    if not re.fullmatch(r"[0-9]{1,4}(\.[0-9]{1,4}){0,3}", version_id):
        return ""
    if os_id == "debian":
        return f"Debian:{major}"
    if os_id == "ubuntu":
        short = ".".join(version_id.split(".")[:2])
        lts = short.endswith(".04") and int(major) % 2 == 0
        return f"Ubuntu:{short}:LTS" if lts else f"Ubuntu:{short}"
    if os_id == "alpine":
        return "Alpine:v" + ".".join(version_id.split(".")[:2])
    if os_id in ("rhel", "redhat"):
        return f"Red Hat:enterprise_linux:{version_id}"
    if os_id == "rocky":
        return f"Rocky Linux:{major}"
    if os_id in ("almalinux", "alma"):
        return f"AlmaLinux:{major}"
    return ""


def _normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _read(path: Path, limit: int, root: Path, head: bool = False) -> bytes:
    """A regular file inside `root`, at most `limit` bytes. With `head`, the
    first `limit` bytes of a longer file; otherwise a longer file is an error."""
    real = Path(os.path.realpath(path))
    if not real.is_relative_to(root):
        raise OSError("a link leads outside the folder")
    fd = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("not a regular file")
        data = handle.read(limit + 1)
    if len(data) > limit and not head:
        raise OSError("too large")
    return data[:limit]


def _text(path: Path, limit: int, root: Path, head: bool = False) -> str:
    return _read(path, limit, root, head).decode("utf-8-sig", errors="replace")


def _json(path: Path, limit: int, root: Path) -> Any:
    try:
        return json.loads(_read(path, limit, root))
    except RecursionError:
        raise ValueError("nested too deeply") from None


def _why(exc: Exception) -> str:
    return (exc.strerror or str(exc)) if isinstance(exc, OSError) else type(exc).__name__


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _string(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _stanzas(text: str) -> Iterator[dict[str, str]]:
    """`Key: value` blocks separated by blank lines, as dpkg and apk write them."""
    block: dict[str, str] = {}
    for line in text.split("\n"):
        if not line:
            if block:
                yield block
            block = {}
        elif not line[0].isspace():  # indented lines continue a description
            key, colon, value = line.partition(":")
            if colon:
                block.setdefault(key, value.strip())
    if block:
        yield block


# -- this machine -------------------------------------------------------------


class _Machine:
    def __init__(self, root: Path, host: str) -> None:
        self.root, self.host = root, host
        self.found = Inventory()

    def add(self, ecosystem: str, name: str, version: str, location: Path, **source: str) -> None:
        if name and version:
            where = "/" + location.relative_to(self.root).as_posix()
            self.found.add(Software(ecosystem, name, version, where, self.host, **source))

    def skip(self, path: "Path | str", why: str) -> None:
        self.found.not_checked.append(f"{path}: {why}")

    def glob(self, pattern: str) -> list[Path]:
        try:
            return sorted(self.root.glob(pattern))
        except OSError as exc:
            self.skip(pattern, _why(exc))
            return []

    def text(self, path: Path, limit: int, head: bool = False) -> Optional[str]:
        if not os.path.lexists(path):
            return None
        try:
            return _text(path, limit, self.root, head)
        except OSError as exc:
            self.skip(path, _why(exc))
            return None

    def os_release(self) -> tuple[str, str]:
        for name in ("etc/os-release", "usr/lib/os-release"):
            path = self.root / name
            if (text := self.text(path, MAX_MANIFEST_BYTES)) is None:
                continue
            values = {}
            for line in text.split("\n"):
                key, equals, value = line.strip().partition("=")
                if equals:
                    values[key] = value.strip("\"'")
            os_id, version = values.get("ID", "linux"), values.get("VERSION_ID", "")
            self.add("os", os_id, version or "unknown", path)
            return os_id, version
        return "", ""

    def dpkg(self, ecosystem: str) -> bool:
        path = self.root / "var/lib/dpkg/status"
        if (text := self.text(path, MAX_OS_DB_BYTES)) is None:
            return False
        for block in _stanzas(text):
            if block.get("Status", "").split()[-1:] != ["installed"]:
                continue
            name, version = block.get("Package", ""), block.get("Version", "")
            source, _, rest = block.get("Source", "").partition(" ")
            self.add(ecosystem or "deb", name, version, path, source_name=source or name,
                     source_version=rest.strip("() ") or version)
            if name == "nodejs" and "nodesource" in version:  # Node's own build, not the distribution's
                self.add("runtime", "node", version.split("-")[0], path)
        return True

    def apk(self, ecosystem: str) -> bool:
        for name in ("lib/apk/db/installed", "usr/lib/apk/db/installed"):
            path = self.root / name
            if (text := self.text(path, MAX_OS_DB_BYTES)) is None:
                continue
            for block in _stanzas(text):
                package, version = block.get("P", ""), block.get("V", "")
                self.add(ecosystem or "apk", package, version, path, source_name=block.get("o") or package,
                         source_version=version)
            return True
        return False

    def rpm(self, ecosystem: str) -> bool:
        databases = [p for name in ("var/lib/rpm", "usr/lib/sysimage/rpm") if (p := self.root / name).is_dir()
                     and any((p / f).is_file() for f in ("rpmdb.sqlite", "Packages", "Packages.db"))]
        if not databases:
            return False
        binary = next((p for p in ("/usr/bin/rpm", "/bin/rpm") if os.path.isfile(p)), "")
        if not binary or self.root != Path(self.root.anchor):
            # `rpm --root` would load settings from the folder being judged.
            self.skip(databases[0], "RPM packages are only listed on the running machine that has `rpm`")
            return True
        try:
            done = subprocess.run(  # noqa: S603 — fixed program and arguments
                [binary, "-qa", "--queryformat", _RPM_FORMAT], capture_output=True, timeout=120, check=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/"}, cwd="/",
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self.skip(databases[0], f"`rpm` failed ({type(exc).__name__})")
            return True
        for line in done.stdout.decode("utf-8", errors="replace").split("\n"):
            parts = line.split("\t")
            if len(parts) != 5 or parts[0] == "gpg-pubkey":
                continue
            name, epoch, version, release, source_rpm = parts
            evr = f"{epoch if epoch.isdigit() else 0}:{version}-{release}"
            source = source_rpm.rsplit("-", 2)[0] if source_rpm.endswith(".src.rpm") else name
            self.add(ecosystem or "rpm", name, evr, databases[0], source_name=source, source_version=evr)
            if name == "nodejs" and "nodesource" in release:
                self.add("runtime", "node", version, databases[0])
        return True

    def python_packages(self, folder: Path) -> None:
        for pattern, name in (("*.dist-info", "METADATA"), ("*.egg-info", "PKG-INFO")):
            for info in sorted(folder.glob(pattern)):
                path = info / name
                if (text := self.text(path, MAX_HEADER_BYTES, head=True)) is None:
                    continue
                headers = next(_stanzas(text.replace("\r", "")), {})
                self.add("PyPI", _normalize_pypi(headers.get("Name", "")), headers.get("Version", ""), path)

    def node_packages(self, folder: Path, depth: int = 0) -> None:
        if depth > MAX_DEPTH or len(self.found.software) >= MAX_ITEMS:
            return self.skip(folder, "nested too deeply or too many packages")
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as exc:
            return self.skip(folder, _why(exc))
        for entry in entries:
            # A linked package is code from somewhere else; it is read where it really lives, or not at all.
            if entry.name.startswith(".") or not entry.is_dir(follow_symlinks=False):
                continue
            if entry.name.startswith("@"):
                self.node_packages(Path(entry.path), depth + 1)
                continue
            path = Path(entry.path) / "package.json"
            if path.is_file():
                try:
                    manifest = _dict(_json(path, MAX_MANIFEST_BYTES, self.root))
                    self.add("npm", _string(manifest.get("name")), _string(manifest.get("version")), path)
                except (OSError, ValueError) as exc:
                    self.skip(path, _why(exc))
            if (Path(entry.path) / "node_modules").is_dir():
                self.node_packages(Path(entry.path) / "node_modules", depth + 1)

    def python_runtime(self, header: Path) -> None:
        if (text := self.text(header, MAX_HEADER_BYTES)) and (
                found := re.search(r'(?m)^#define[ \t]+PY_VERSION[ \t]+"([0-9][0-9A-Za-z.+]{0,30})"', text)):
            self.add("runtime", "python", found[1], header)

    def node_runtime(self, header: Path) -> None:
        if not (text := self.text(header, MAX_HEADER_BYTES)):
            return
        parts = [re.search(rf"(?m)^#define[ \t]+NODE_{name}_VERSION[ \t]+([0-9]{{1,6}})\b", text)
                 for name in ("MAJOR", "MINOR", "PATCH")]
        if all(parts):
            self.add("runtime", "node", ".".join(p[1] for p in parts), header)  # type: ignore[index]


def read_machine(root: "str | Path" = "/", host: str = "this machine", home: "str | Path | None" = None) -> Inventory:
    """What is installed under `root`: the running machine, or a mounted disk
    or unpacked image. Read-only."""
    top = Path(root).resolve()
    machine = _Machine(top, host)
    os_id, version = machine.os_release()
    ecosystem = os_ecosystem(os_id, version)
    # Every reader runs: evaluating the list first keeps `any` from stopping at the first database.
    packaged = any([machine.dpkg(ecosystem), machine.apk(ecosystem), machine.rpm(ecosystem)])

    if os_id and not packaged:
        machine.found.not_checked.append("system packages: no dpkg, apk or RPM package database was found")

    homes = [""] if top != Path(top.anchor) else []
    if home is None and top == Path(top.anchor):
        home = Path.home()
    if home is not None:
        try:
            homes = [Path(home).resolve().relative_to(top).as_posix()]
        except ValueError:
            homes = []
    elif homes:
        homes = [p.relative_to(top).as_posix() for p in [top / "root", *machine.glob("home/*")] if p.is_dir()]

    python = ["usr/local/lib/python3*/site-packages", "usr/local/lib/python3*/dist-packages",
              "usr/local/lib64/python3*/site-packages", "opt/homebrew/lib/python3*/site-packages",
              "Library/Frameworks/Python.framework/Versions/*/lib/python3*/site-packages"]
    node = ["usr/lib/node_modules", "usr/local/lib/node_modules", "opt/homebrew/lib/node_modules"]
    python_headers = ["usr/local/include/python*/patchlevel.h",
                      "Library/Frameworks/Python.framework/Versions/*/include/python*/patchlevel.h",
                      "opt/homebrew/Cellar/python@*/*/Frameworks/Python.framework/Versions/*/include/python*/patchlevel.h"]
    node_headers = ["usr/local/include/node/node_version.h", "opt/homebrew/Cellar/node*/*/include/node/node_version.h"]
    for folder in homes:
        prefix = folder + "/" if folder else ""
        python += [prefix + ".local/lib/python3*/site-packages", prefix + "Library/Python/3*/lib/python/site-packages"]
        python_headers += [prefix + ".local/share/uv/python/*/include/python*/patchlevel.h",
                           prefix + ".pyenv/versions/*/include/python*/patchlevel.h"]
        node += [prefix + ".nvm/versions/node/*/lib/node_modules"]
        node_headers += [prefix + ".nvm/versions/node/*/include/node/node_version.h"]
    if not packaged:  # with a package database these belong to the operating system and are listed there
        python += ["usr/lib/python3*/site-packages", "usr/lib/python3*/dist-packages"]
        python_headers += ["usr/include/python*/patchlevel.h"]
        node_headers += ["usr/include/node/node_version.h"]

    seen: set[str] = set()

    def once(patterns: Iterable[str]) -> Iterator[Path]:
        for pattern in patterns:
            for path in machine.glob(pattern):
                real = os.path.realpath(path)
                if real not in seen and Path(real).is_relative_to(top):
                    seen.add(real)
                    yield path

    for path in once(python):
        machine.python_packages(path)
    for path in once(node):
        machine.node_packages(path)
    for path in once(python_headers):
        machine.python_runtime(path)
    for path in once(node_headers):
        machine.node_runtime(path)
    if not os_id and (top / "System/Library/CoreServices").is_dir():
        machine.found.not_checked.append("macOS itself, its apps and Homebrew packages")
    return machine.found


# -- project lock files -------------------------------------------------------

_PINNED = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]{0,200})[ \t]*+(?:\[[^\]\n]{0,300}\])?[ \t]*+===?[ \t]*+"
                     r"([A-Za-z0-9][A-Za-z0-9.!+_-]{0,100})[ \t]*+(?=$|;|--|#)")


def _requirements(text: str, rel: str, found: Inventory, host: str) -> None:
    unpinned = 0
    for line in text.replace("\\\r\n", " ").replace("\\\n", " ").split("\n"):
        line = line.strip()
        if not line or line.startswith(("#", "--", "-r", "-c", "-i", "-f")):
            continue
        if match := _PINNED.match(line):
            found.add(Software("PyPI", _normalize_pypi(match[1]), match[2], rel, host))
        else:
            unpinned += 1
    if unpinned:
        found.not_checked.append(f"{rel}: {unpinned} line(s) without an exact `name==version`")


def _uv_lock(text: str, rel: str, found: Inventory, host: str) -> None:
    elsewhere = []
    for package in _items(tomllib.loads(text).get("package")):
        package = _dict(package)
        source = _dict(package.get("source"))
        name, version = _string(package.get("name")), _string(package.get("version"))
        if "registry" in source and name and version:
            found.add(Software("PyPI", _normalize_pypi(name), version, rel, host))
        elif not {"editable", "virtual"} & source.keys():  # those are the project itself
            elsewhere.append(name)
    if elsewhere:
        found.not_checked.append(f"{rel}: packages that don't come from a package index: {', '.join(elsewhere[:5])}")


def _package_lock(text: str, rel: str, found: Inventory, host: str) -> None:
    data = _dict(json.loads(text))
    if "packages" in data:  # lockfileVersion 2 and 3
        for key, entry in _dict(data["packages"]).items():
            entry = _dict(entry)
            if "node_modules/" not in key or entry.get("link"):
                continue
            name = _string(entry.get("name")) or key.rsplit("node_modules/", 1)[1]
            if version := _string(entry.get("version")):
                found.add(Software("npm", name, version, rel, host))
        return
    stack = [_dict(data.get("dependencies"))]  # lockfileVersion 1
    while stack:
        for name, entry in stack.pop().items():
            entry = _dict(entry)
            if version := _string(entry.get("version")):
                found.add(Software("npm", name, version, rel, host))
            stack.append(_dict(entry.get("dependencies")))


def read_project(path: "str | Path", host: str = "") -> Inventory:
    """The exact versions a project's lock files pin: uv.lock, requirements
    files and package-lock.json. Raises `FileNotFoundError` for a missing folder."""
    top = Path(path).resolve()
    if not top.is_dir():
        raise FileNotFoundError(f"no project folder at {path}")
    found, host = Inventory(), host or f"project {top.name}"
    seen = read = 0
    for directory, dirs, files in os.walk(top, onerror=lambda e: found.not_checked.append(f"{e.filename}: {_why(e)}")):
        depth = len(Path(directory).relative_to(top).parts)
        dirs[:] = [] if depth >= MAX_DEPTH else sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            seen += 1
            if seen > MAX_FILES:
                found.not_checked.append(f"more than {MAX_FILES} files in the project; the rest were not read")
                return found
            file = Path(directory) / name
            rel = file.relative_to(top).as_posix()
            if name == "uv.lock":
                reader = _uv_lock
            elif name == "package-lock.json":
                reader = _package_lock
            elif name.lower().endswith(".txt") and ("requirements" in name.lower() or "requirements/" in rel.lower()):
                reader = _requirements
            elif name in ("poetry.lock", "Pipfile.lock", "pnpm-lock.yaml", "yarn.lock", "pdm.lock"):
                found.not_checked.append(f"{rel}: this kind of lock file is not read")
                continue
            else:
                continue
            try:
                reader(_text(file, MAX_LOCK_BYTES, top), rel, found, host)
                read += 1
            except (OSError, ValueError, RecursionError) as exc:
                found.not_checked.append(f"{rel}: could not be read ({_why(exc)})")
    if not read:
        found.not_checked.append(f"{path}: no lock file or requirements file was read")
    return found


# -- SBOM files ---------------------------------------------------------------


def _purl(purl: str) -> tuple[str, str, str, str, dict[str, str]]:
    """(type, namespace, name, version, qualifiers)"""
    if not purl.startswith("pkg:") or len(purl) > 2000:
        raise ValueError("not a purl")
    rest = purl[4:].lstrip("/").partition("#")[0]
    rest, _, query = rest.partition("?")
    path, at, version = rest.rpartition("@")
    if not at or "/" in version:
        path, version = rest, ""
    kind, _, path = path.partition("/")
    namespace, _, name = path.rpartition("/")
    qualifiers = {k: unquote(v) for k, _, v in (pair.partition("=") for pair in query.split("&")) if k}
    return kind.lower(), unquote(namespace), unquote(name), unquote(version), qualifiers


def _distro(namespace: str, qualifiers: dict[str, str]) -> tuple[str, str]:
    """(os id, version) from `distro=debian-12`, `distro=3.19.1` (Trivy, Alpine) or `distro=bookworm`."""
    distro = qualifiers.get("distro", "")
    if distro.lower() in _CODENAMES:
        return _CODENAMES[distro.lower()]
    os_id, dash, version = distro.rpartition("-")
    if not dash:
        os_id, version = "", distro
    if not re.match(r"[0-9]", version):
        os_id, version = distro, ""
    return (os_id or namespace).lower(), version


def _from_purl(purl: str, properties: dict[str, str], location: str, host: str) -> Optional[Software]:
    kind, namespace, name, version, qualifiers = _purl(purl)
    if not name or not version:
        return None
    if kind == "pypi":
        return Software("PyPI", _normalize_pypi(name), version, location, host)
    if kind == "npm":
        return Software("npm", f"{namespace}/{name}" if namespace else name, version, location, host)
    if kind == "generic" and name in ("python", "node"):
        return Software("runtime", name, version, location, host)
    if kind not in ("deb", "apk", "rpm"):
        return Software(kind, name, version, location, host)
    os_id, release = _distro(namespace, qualifiers)
    ecosystem = os_ecosystem(os_id, release) or kind
    epoch = qualifiers.get("epoch", "")
    # Trivy moves the epoch out of the version into a qualifier; Syft leaves it in the version of a .deb.
    if ":" not in version and (kind == "rpm" or epoch not in ("", "0")):
        version = f"{epoch if epoch.isdigit() else 0}:{version}"
    source, _, source_version = qualifiers.get("upstream", "").partition("@")
    if source.endswith(".src.rpm"):
        source = source.rsplit("-", 2)[0]
    if trivy := properties.get("SrcName"):
        source, source_version = trivy, properties.get("SrcVersion", "")
        if source_version and properties.get("SrcRelease"):
            source_version += "-" + properties["SrcRelease"]
        if source_version and properties.get("SrcEpoch", "0") not in ("", "0"):
            source_version = f"{properties['SrcEpoch']}:{source_version}"
    if kind == "rpm" or not source_version:
        source_version = version
    return Software(ecosystem, name, version, location, host, source or name, source_version)


def read_sbom(path: "str | Path", host: str = "") -> Inventory:
    """Packages listed in a CycloneDX or SPDX 2.x JSON file. Raises `OSError`
    if it cannot be read and `ValueError` if it is neither."""
    file = Path(path).resolve()
    data = _dict(_json(file, MAX_SBOM_BYTES, file.parent))
    entries: list[tuple[str, str, dict[str, str]]] = []  # (name, purl, trivy properties)
    if data.get("bomFormat") == "CycloneDX":
        subject = _string(_dict(_dict(data.get("metadata")).get("component")).get("name"))
        stack = list(_items(data.get("components")))
        while stack:
            component = _dict(stack.pop())
            stack.extend(_items(component.get("components")))
            properties = {
                _string(p.get("name")).removeprefix("aquasecurity:trivy:"): _string(p.get("value"))
                for p in map(_dict, _items(component.get("properties")))
            }
            if component.get("type") not in ("operating-system", "file"):
                entries.append((_string(component.get("name")), _string(component.get("purl")), properties))
        entries.reverse()
    elif _string(data.get("spdxVersion")).startswith("SPDX-2"):
        subject = _string(data.get("name"))
        for package in map(_dict, _items(data.get("packages"))):
            if package.get("primaryPackagePurpose") in ("OPERATING-SYSTEM", "CONTAINER", "FILE"):
                continue
            purl = next((_string(r.get("referenceLocator")) for r in map(_dict, _items(package.get("externalRefs")))
                         if r.get("referenceType") == "purl"), "")
            entries.append((_string(package.get("name")), purl, {}))
    else:
        raise ValueError(f"{file.name} is not a CycloneDX or SPDX 2.x JSON file")

    found, host = Inventory(), host or subject or file.name
    unnamed, systems = 0, set()
    for name, purl, properties in entries:
        try:
            item = _from_purl(purl, properties, file.name, host) if purl else None
            if item and purl.startswith(("pkg:deb/", "pkg:apk/", "pkg:rpm/")):
                _, namespace, _, _, qualifiers = _purl(purl)
                systems.add(_distro(namespace, qualifiers))
        except ValueError:
            item = None
        if item:
            found.add(item)
        else:
            unnamed += 1
    for os_id, release in sorted(systems):
        if release:
            found.add(Software("os", os_id, release, file.name, host))
    if unnamed:
        found.not_checked.append(f"{file.name}: {unnamed} entries without a usable package URL and version")
    return found
