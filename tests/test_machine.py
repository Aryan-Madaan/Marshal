"""`marshal-ai machine`: readers, version order, OSV matching and the report. No network."""

import datetime
import io
import json
import os
import urllib.request
import zipfile

import pytest

from marshal_ai import osv
from marshal_ai.cli import main
from marshal_ai.machine import _cvss3, check
from marshal_ai.software import Inventory, Software, os_ecosystem, read_machine, read_project, read_sbom
from marshal_ai.versions import comparator

TODAY = datetime.date(2027, 1, 2)


@pytest.mark.parametrize("ecosystem, ascending", [
    ("PyPI", ["1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0+local", "1.0.post1", "1.1", "1!0.1"]),
    ("npm", ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1",
             "1.0.0", "1.9.0", "1.10.0"]),
    ("Debian:12", ["1.0~rc1-1", "1.0-1", "1.0-1+deb12u1", "1.0-1+deb12u10", "1.0a-1", "1.0+1-1", "1:0.1-1"]),
    ("Alpine:v3.19", ["1.0_alpha1", "1.0_rc1", "1.0", "1.0-r1", "1.0-r10", "1.0_p1", "1.0a", "1.0.1", "1.10"]),
    ("Rocky Linux:9", ["1.0~rc1-1.el9", "1.0-1.el9", "1.0^git1-1.el9", "1.0.1-1.el9", "1.0.1-10.el9", "1:0.1-1"]),
])
def test_versions_are_ordered_as_the_ecosystem_orders_them(ecosystem, ascending):
    compare = comparator(ecosystem)
    for i, low in enumerate(ascending):
        assert compare(low, low) == 0
        for high in ascending[i + 1:]:
            assert (compare(low, high), compare(high, low)) == (-1, 1), (low, high)


def test_unreadable_versions_and_ecosystems_are_refused():
    for ecosystem, bad in (("PyPI", "french toast"), ("npm", "1.2"), ("Debian:12", "1 2"), ("Alpine:v3.19", "v1"),
                           ("PyPI", "1." * 200)):
        with pytest.raises(ValueError):
            comparator(ecosystem)(bad, "1.0.0")
    assert comparator("Go") is None
    assert os_ecosystem("ubuntu", "24.04") == "Ubuntu:24.04:LTS"
    assert os_ecosystem("ubuntu", "25.10") == "Ubuntu:25.10"
    assert os_ecosystem("alpine", "3.19.1") == "Alpine:v3.19"
    assert os_ecosystem("linuxmint", "22") == ""


def test_cvss3_base_scores():
    assert _cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == "critical"  # 9.8
    assert _cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H") == "high"  # 7.5
    assert _cvss3("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N") == "low"
    assert _cvss3("nonsense") == ""


def write(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text if isinstance(text, str) else json.dumps(text))
    return file


def record(id, ecosystem, name, events, **extra):
    range_type = "SEMVER" if ecosystem == "npm" else "ECOSYSTEM"
    return {"id": id, "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                                    "ranges": [{"type": range_type, "events": events}]}], **extra}


ZERO = {"introduced": "0"}
RECORDS = {
    "PyPI": [
        record("GHSA-1", "PyPI", "jinja2", [ZERO, {"fixed": "3.1.3"}], aliases=["CVE-2024-1"],
               database_specific={"severity": "MODERATE"}),
        record("PYSEC-1", "PyPI", "jinja2", [ZERO, {"fixed": "3.1.3"}], aliases=["CVE-2024-1"]),
        record("GHSA-2", "PyPI", "jinja2", [{"introduced": "3.0.0"}, {"fixed": "3.1.5"}],
               database_specific={"severity": "HIGH"}),
        record("GHSA-gone", "PyPI", "jinja2", [ZERO], withdrawn="2024-01-01T00:00:00Z"),
        record("MAL-1", "PyPI", "evil-pkg", [ZERO]),
        record("GHSA-3", "PyPI", "nofix", [ZERO, {"last_affected": "2.0"}]),
    ],
    "npm": [record("GHSA-4", "npm", "@scope/lib", [ZERO, {"fixed": "2.0.0"}], database_specific={"severity": "LOW"})],
    "Debian": [
        record("DEBIAN-CVE-1", "Debian:12", "openssl", [ZERO, {"fixed": "3.0.11-1~deb12u2"}],
               upstream=["CVE-2023-1"], severity=[{"type": "CVSS_V3", "score":
                                                   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]),
        record("DEBIAN-CVE-2", "Debian:12", "glibc", [ZERO], upstream=["CVE-2019-2"]),
        record("DEBIAN-CVE-3", "Debian:11", "bash", [ZERO, {"fixed": "99"}]),
    ],
}


def archive(records):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zipped:
        for entry in records:
            zipped.writestr(f"../../{entry['id']}.json", json.dumps(entry))  # a hostile name: nothing is extracted
        zipped.writestr("broken.json", "{" * 100_000)
    return buffer.getvalue()


class Response(io.BytesIO):
    def __init__(self, data, length=None):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data) if length is None else length)}


@pytest.fixture
def db(tmp_path, monkeypatch):
    asked = []

    def fake(url):
        asked.append(url)
        return Response(archive(RECORDS[url.split("/")[-2]]))

    monkeypatch.setattr(osv, "_open", fake)
    folder = tmp_path / "cache" / "marshal-ai" / "osv"
    assert osv.update(["PyPI", "npm", "Debian:12", "golang"], folder) == {"Debian": "", "PyPI": "", "npm": ""}
    assert asked[0] == "https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip"
    assert sorted(p.name for p in folder.iterdir()) == ["Debian.sqlite", "PyPI.sqlite", "npm.sqlite"]
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    return folder


def test_matching_groups_and_ranks_by_package(db):
    inventory = Inventory([
        Software("PyPI", "jinja2", "3.1.0", "uv.lock", "web"),
        Software("PyPI", "evil-pkg", "1.0", "uv.lock", "web"),
        Software("PyPI", "nofix", "2.0", "uv.lock", "web"),
        Software("PyPI", "fine", "1.0", "uv.lock", "web"),
        Software("PyPI", "jinja2", "not-a-version", "uv.lock", "web"),
        Software("npm", "@scope/lib", "1.0.0", "package-lock.json", "web"),
        Software("golang", "x", "1", "", "web"),
    ])
    result = check(inventory, db, TODAY)
    assert result.complete
    assert [f.title for f in result.report.findings] == [
        "Malicious package installed: evil-pkg 1.0", "jinja2 3.1.0 is vulnerable", "nofix 2.0 is vulnerable",
        "@scope/lib 1.0.0 is vulnerable"]
    jinja = next(p for p in result.problems if p.name == "jinja2")
    assert (jinja.severity, jinja.fixed, jinja.ids) == ("high", "3.1.5", ("CVE-2024-1", "GHSA-2"))
    assert "uv lock --upgrade-package jinja2" in result.report.findings[1].fix
    notes = " ".join(result.report.not_checked)
    assert "not-a-version" in notes and "golang" in notes
    assert "OSV list downloaded" in result.report.checked[0]
    assert result.report.failed("critical")


def test_a_distribution_package_is_only_compared_with_its_own_distribution(db):
    def debian(name, version, source=""):
        return Software("Debian:12", name, version, "status", "vm", source or name, version)

    result = check(Inventory([
        debian("libssl3", "3.0.11-1~deb12u1", "openssl"), debian("openssl", "3.0.11-1~deb12u2"),
        debian("libc6", "2.36-9", "glibc"), debian("bash", "5.2-1"),
    ]), db, TODAY)
    fixable, waiting = result.report.findings
    assert fixable.severity == "critical" and "apt-get install --only-upgrade libssl3`" in fixable.fix
    assert waiting.id == "VUL003" and waiting.severity == "low"
    assert {p.name for p in result.problems} == {"libssl3", "libc6"}


def test_no_database_is_never_reported_as_clean(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    write(tmp_path, "project/requirements.txt", "jinja2==3.1.0\n")
    with pytest.raises(SystemExit) as stop:
        main(["machine", "--project", str(tmp_path / "project"), "--fail-on", "high"])
    assert stop.value.code == 2
    out = capsys.readouterr().out
    assert "VULNERABILITIES NOT CHECKED" in out and "No problems found" not in out


def test_cli_exit_codes_and_json(db, tmp_path, capsys):
    write(tmp_path, "project/requirements.txt", "Jinja2==3.1.0\n")
    with pytest.raises(SystemExit) as stop:
        main(["machine", "--project", str(tmp_path / "project"), "--fail-on", "high", "--json"])
    assert stop.value.code == 1
    assert json.loads(capsys.readouterr().out)["packages"][0]["fixed"] == "3.1.5"
    with pytest.raises(SystemExit) as stop:
        main(["machine", "--sbom", str(tmp_path / "missing.json")])
    assert stop.value.code == 2


def test_support_dates(db):
    result = check(Inventory([
        Software("os", "debian", "11", "/etc/os-release", "old"),
        Software("os", "debian", "12", "/etc/os-release", "new"),
        Software("runtime", "python", "3.9.2", "patchlevel.h", "old"),
        Software("runtime", "node", "99.0.0", "node_version.h", "old"),
    ]), db, TODAY)
    assert [f.title for f in result.report.findings] == [
        "Debian 11 no longer gets security fixes", "Python 3.9.2 no longer gets security fixes"]
    assert any("Node.js 99.0.0" in n and "unknown" in n for n in result.report.not_checked)


def test_names_from_files_never_reach_a_command_or_the_terminal(db):
    result = check(Inventory([Software("Debian:12", "x; rm -rf /\x1b[2J", "3.0.0-1", "s", "vm", "openssl",
                                       "3.0.0-1")]), db, TODAY)
    assert "rm -rf" not in result.report.findings[0].fix
    from marshal_ai.scan import render_scan_markdown
    assert "\x1b" not in render_scan_markdown(result.report)


def test_download_refuses_other_hosts_and_keeps_the_old_copy(db, monkeypatch):
    handler = osv._SameHostOnly()
    request = urllib.request.Request(osv.BASE_URL + "PyPI/all.zip")
    for url in ("https://evil.example/all.zip", "http://storage.googleapis.com/all.zip"):
        with pytest.raises(OSError):
            handler.redirect_request(request, None, 302, "", {}, url)
    good = (db / "PyPI.sqlite").read_bytes()
    for response in (Response(b"not a zip"), Response(archive(RECORDS["PyPI"]), length=10**9), Response(archive([]))):
        monkeypatch.setattr(osv, "_open", lambda url, response=response: response)
        assert osv.update(["PyPI"], db)["PyPI"]
    monkeypatch.setattr(osv, "MAX_RECORD_BYTES", 10)
    monkeypatch.setattr(osv, "_open", lambda url: Response(archive(RECORDS["PyPI"])))
    assert osv.update(["PyPI"], db)["PyPI"]
    assert (db / "PyPI.sqlite").read_bytes() == good and len(list(db.iterdir())) == 3


def test_reading_a_linux_root(tmp_path):
    root = tmp_path / "root"
    write(root, "usr/lib/os-release", 'ID=debian\nVERSION_ID="12"\n')
    (root / "etc").mkdir()
    (root / "etc/os-release").symlink_to("../usr/lib/os-release")
    write(root, "var/lib/dpkg/status",
          "Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.1-1)\nVersion: 3.0.1-1+b1\n"
          "Description: x\n more\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n")
    write(root, "usr/local/lib/python3.12/site-packages/Jinja2-3.1.0.dist-info/METADATA",
          "Metadata-Version: 2.1\nName: Jinja2\nVersion: 3.1.0\n\nVersion: 9\n")
    write(root, "usr/lib/python3/dist-packages/distro_owned-1.dist-info/METADATA", "Name: x\nVersion: 1\n")
    write(root, "usr/local/lib/node_modules/@scope/lib/package.json", {"name": "@scope/lib", "version": "1.0.0"})
    write(root, "usr/local/lib/node_modules/@scope/lib/node_modules/dep/package.json",
          {"name": "dep", "version": "2.0.0"})
    write(root, "usr/local/include/python3.12/patchlevel.h", '#define PY_VERSION            "3.12.4"\n')
    write(root, "usr/local/include/node/node_version.h",
          "#define NODE_MAJOR_VERSION 20\n#define NODE_MINOR_VERSION 1\n#define NODE_PATCH_VERSION 0\n")
    secret = write(tmp_path, "outside/package.json", {"name": "outside", "version": "1.0.0"})
    (root / "usr/local/lib/node_modules/linked").mkdir()
    (root / "usr/local/lib/node_modules/linked/package.json").symlink_to(secret)
    (root / "usr/local/lib/node_modules/away").symlink_to(secret.parent)

    found = read_machine(root, "disk")
    assert sorted((s.ecosystem, s.name, s.version) for s in found.software) == [
        ("Debian:12", "libssl3", "3.0.1-1+b1"), ("PyPI", "jinja2", "3.1.0"), ("npm", "@scope/lib", "1.0.0"),
        ("npm", "dep", "2.0.0"), ("os", "debian", "12"), ("runtime", "node", "20.1.0"),
        ("runtime", "python", "3.12.4")]
    openssl = next(s for s in found.software if s.name == "libssl3")
    assert (openssl.source_name, openssl.source_version, openssl.host) == ("openssl", "3.0.1-1", "disk")
    assert any("outside" in note for note in found.not_checked)


def test_reading_apk(tmp_path):
    write(tmp_path, "etc/os-release", "ID=alpine\nVERSION_ID=3.19.1\n")
    write(tmp_path, "lib/apk/db/installed", "P:libcrypto3\nV:3.1.4-r5\no:openssl\nF:lib\n\nP:musl\nV:1.2.4-r2\n")
    found = read_machine(tmp_path)
    assert [(s.ecosystem, s.name, s.source_name) for s in found.software[1:]] == [
        ("Alpine:v3.19", "libcrypto3", "openssl"), ("Alpine:v3.19", "musl", "musl")]


def test_reading_lock_files(tmp_path):
    write(tmp_path, "uv.lock", '[[package]]\nname = "me"\nversion = "1"\nsource = { editable = "." }\n'
                               '[[package]]\nname = "Jinja2"\nversion = "3.1.0"\nsource = { registry = "x" }\n'
                               '[[package]]\nname = "g"\nversion = "1"\nsource = { git = "x" }\n')
    write(tmp_path, "requirements-dev.txt",
          "# c\nflask[async] == 2.0.0 ; python_version > '3' \\\n    --hash=sha256:aa\nloose>=1\nw==1.*\n-r x.txt\n")
    write(tmp_path, "web/package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {"name": "web"}, "node_modules/a": {"version": "1.0.0"},
        "node_modules/a/node_modules/@s/b": {"version": "2.0.0"},
        "node_modules/alias": {"name": "real", "version": "3.0.0"}, "node_modules/l": {"link": True}}})
    write(tmp_path, "old/package-lock.json",
          {"lockfileVersion": 1, "dependencies": {"c": {"version": "1.0.0", "dependencies": {
              "d": {"version": "1.0.1"}}}}})
    write(tmp_path, "yarn.lock", "")
    write(tmp_path, "bad/uv.lock", "[[[")
    write(tmp_path.parent, "elsewhere-requirements.txt", "secret==1\n")
    (tmp_path / "link-requirements.txt").symlink_to(tmp_path.parent / "elsewhere-requirements.txt")
    found = read_project(tmp_path)
    assert sorted(s.name for s in found.software) == ["@s/b", "a", "c", "d", "flask", "jinja2", "real"]
    notes = " ".join(found.not_checked)
    for expected in ("2 line(s)", "yarn.lock", "bad/uv.lock", "link-requirements.txt", "package index: g"):
        assert expected in notes


def test_reading_sboms(tmp_path):
    cyclone = write(tmp_path, "syft.cdx.json", {"bomFormat": "CycloneDX", "metadata": {"component": {"name": "api:1"}},
                                                "components": [
        {"type": "library", "name": "libssl3", "purl":
            "pkg:deb/debian/libssl3@3.0.11-1~deb12u1?arch=arm64&upstream=openssl&distro=debian-12"},
        {"type": "library", "name": "zlib", "purl": "pkg:apk/alpine/zlib@1.3-r0?distro=3.19.1"},
        {"type": "library", "name": "libdb", "purl": "pkg:deb/ubuntu/libdb@5.3-1?distro=ubuntu-22.04",
         "properties": [{"name": "aquasecurity:trivy:SrcName", "value": "db5.3"},
                        {"name": "aquasecurity:trivy:SrcVersion", "value": "5.3.28"},
                        {"name": "aquasecurity:trivy:SrcRelease", "value": "1"}]},
        {"type": "library", "name": "bash", "purl":
            "pkg:rpm/redhat/bash@5.1.8-9.el9?epoch=1&upstream=bash-5.1.8-9.el9.src.rpm&distro=rhel-9.3"},
        {"type": "application", "name": "python", "purl": "pkg:generic/python@3.9.1"},
        {"type": "library", "name": "@s/b", "purl": "pkg:npm/%40s/b@1.0.0"},
        {"type": "library", "name": "nopurl"},
    ]})
    found = read_sbom(cyclone)
    got = {s.name: (s.ecosystem, s.version, s.source_name, s.source_version) for s in found.software
           if s.ecosystem != "os"}
    assert got["libssl3"] == ("Debian:12", "3.0.11-1~deb12u1", "openssl", "3.0.11-1~deb12u1")
    assert got["zlib"][0] == "Alpine:v3.19"
    assert got["libdb"] == ("Ubuntu:22.04:LTS", "5.3-1", "db5.3", "5.3.28-1")
    assert got["bash"] == ("Red Hat:enterprise_linux:9.3", "1:5.1.8-9.el9", "bash", "1:5.1.8-9.el9")
    assert got["python"][0] == "runtime" and "@s/b" in got
    assert {s.host for s in found.software} == {"api:1"}
    assert "1 entries" in found.not_checked[0]

    spdx = write(tmp_path, "spdx.json", {"spdxVersion": "SPDX-2.3", "name": "img", "packages": [
        {"name": "Django", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/Django@4.2"}]}]})
    assert read_sbom(spdx).software == [Software("PyPI", "django", "4.2", "spdx.json", "img")]
    for bad in ('{"a": 1}', "[" * 100_000, "nonsense"):
        with pytest.raises(ValueError):
            read_sbom(write(tmp_path, "bad.json", bad))
    if hasattr(os, "mkfifo"):
        os.mkfifo(tmp_path / "pipe")
        with pytest.raises(OSError):
            read_sbom(tmp_path / "pipe")


def test_packages_inside_a_global_npm_tool_are_one_entry_naming_the_tool(db):
    inside = "/usr/local/lib/node_modules/some-tool/node_modules/@scope/lib/package.json"
    result = check(Inventory([Software("npm", "@scope/lib", "1.0.0", inside, "vm")]), db, TODAY)
    (finding,) = result.report.findings
    assert "npm install -g some-tool@latest" in finding.fix and "@scope/lib 1.0.0" in finding.why


def test_what_cannot_be_matched_is_not_passed_off_as_checked(db):
    result = check(Inventory([Software("rpm", "bash", "0:5-1", "db", "centos"),
                              Software("os", "rhel", "6.10", "/etc/os-release", "old")]), db, TODAY)
    assert not result.complete
    assert [f.title for f in result.report.findings] == ["Red Hat Enterprise Linux 6.10 no longer gets security fixes"]


def test_ubuntu_pro_and_red_hat_release_names(db, monkeypatch):
    rows = [record("UBUNTU-CVE-1", "Ubuntu:Pro:22.04:LTS", "foo", [ZERO, {"fixed": "1.0-1+esm1"}],
                   severity=[{"type": "Ubuntu", "score": "medium"}]),
            record("UBUNTU-CVE-2", "Ubuntu:Pro:FIPS:22.04:LTS", "foo", [ZERO, {"fixed": "9"}])]
    rhel = [record("RHSA-1", "Red Hat:enterprise_linux:9::baseos", "bash", [ZERO, {"fixed": "0:5.1-9.el9"}]),
            record("RHBA-1", "Red Hat:enterprise_linux:9::baseos", "bash", [ZERO, {"fixed": "0:9-1.el9"}])]
    monkeypatch.setattr(osv, "_open", lambda url: Response(archive(rows if "Ubuntu" in url else rhel)))
    assert set(osv.update(["Ubuntu", "Red Hat"], db).values()) == {""}
    result = check(Inventory([
        Software("Ubuntu:22.04:LTS", "foo", "1.0-1", "s", "u"),
        Software("Red Hat:enterprise_linux:9.3", "bash", "0:5.1-8.el9", "s", "r"),
    ]), db, TODAY)
    got = {p.name: (p.fixed, p.pro) for p in result.problems}
    assert got == {"foo": ("1.0-1+esm1", "all"), "bash": ("0:5.1-9.el9", "")}
    assert any("sudo pro attach" in f.fix for f in result.report.findings)
