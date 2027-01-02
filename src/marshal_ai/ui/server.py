"""The local server behind `marshal-ai ui`.

It edits security rules, so it trusts nothing that reaches it:

- It binds to 127.0.0.1 and checks `Host` on every request, so a web page
  that points its own name at this computer (DNS rebinding) is refused.
- The opened address carries a one-time token. It is swapped for an HttpOnly,
  SameSite=Strict cookie plus a second key that only this page's own script
  can read. API calls need both: cookies are shared between every port on
  127.0.0.1, the page's storage is not.
- `POST` needs a matching `Origin`, JSON and both of the above.
- It writes the rules files, the map and exports, inside the project folder,
  never through a symlink. A save also adds one line to the project's audit
  trail, if it has one. Project code is never imported or run.

Connection limits, deadlines and strict JSON parsing are the decision
service's (`marshal_ai.service`).
"""

from __future__ import annotations

import dataclasses
import difflib
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import stat
import tempfile
import threading
import time
import webbrowser
from datetime import date, datetime
from http.cookies import CookieError, SimpleCookie
from pathlib import Path, PurePosixPath
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit

from marshal_ai import service, setup_guide, workflow as wf
from marshal_ai.ui.changes import change_rules
from marshal_ai.audit import AuditSink, JSONLAuditSink, PolicyChangeEntry
from marshal_ai.config import PolicyConfigError, _load_source, load_policies

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_NODES = 2000
MAX_EDGES = 10_000
IDLE_SECONDS = 3600.0
EXPORT_TARGETS = ("rules", "python", "typescript", "go", "ci")
EXPORT_FOLDER = "marshal-export"
_RULES_NAMES = ("policies.yaml", "policies.yml", "policies.json")
_MAP_NAMES = ("marshal-workflow.json", "marshal-workflow.yaml", "marshal-workflow.yml")
_STATIC = Path(__file__).parent / "static"
_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
    "Connection": "close",
}


class _Refused(Exception):
    def __init__(self, status: int, error: str) -> None:
        self.status, self.error = status, error
        super().__init__(error)


def _plain(value: Any) -> Any:
    """`value` as JSON can carry it."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        to_dict = getattr(value, "to_dict", None)
        return _plain(to_dict() if to_dict else
                      {f.name: getattr(value, f.name) for f in dataclasses.fields(value)})
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(_plain(v) for v in value)
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    return value


def _digest(data: Optional[bytes]) -> str:
    return "" if data is None else hashlib.sha256(data).hexdigest()[:16]


def _header_comment(text: str) -> str:
    """The comment lines a file starts with, which a rewrite keeps."""
    kept = []
    for line in text.split("\n"):
        if line.strip() and not line.lstrip().startswith("#"):
            break
        kept.append(line)
    head = "\n".join(kept).rstrip()
    return head + "\n" if head else ""


def _serialize(data: Any, path: str, old: str) -> str:
    if path.endswith(".json"):
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    try:
        import yaml
    except ImportError:
        raise _Refused(400, 'Saving a YAML file needs one extra package: pip install "marshal-ai[config]"') from None
    return _header_comment(old) + yaml.dump(data, Dumper=_dumper(yaml), sort_keys=False, width=110, allow_unicode=True)


def _dumper(yaml: Any) -> type:
    """Writes rules the way the examples do, so a saved file's diff shows only what changed."""

    class Dumper(yaml.SafeDumper):
        def increase_indent(self, flow: bool = False, indentless: bool = False) -> Any:
            return super().increase_indent(flow, False)  # list items sit under their key

    def scalar(value: Any) -> bool:
        return not isinstance(value, (dict, list))

    def flat(value: Any) -> bool:
        return scalar(value) or (isinstance(value, list) and all(map(scalar, value)))

    def mapping(dumper: Any, data: dict[str, Any]) -> Any:
        short = (bool(data) and all(map(flat, data.values())) and len(repr(data)) < 100
                 and "name" not in data and "version" not in data and (len(data) <= 3 or "type" in data))
        return dumper.represent_mapping("tag:yaml.org,2002:map", data, flow_style=short)

    def sequence(dumper: Any, data: list[Any]) -> Any:
        return dumper.represent_sequence("tag:yaml.org,2002:seq", data, flow_style=all(map(scalar, data)))

    Dumper.add_representer(dict, mapping)
    Dumper.add_representer(list, sequence)
    return Dumper


def _has_yaml() -> bool:
    try:
        import yaml  # noqa: F401
    except ImportError:
        return False
    return True


class Project:
    """The files of one project folder: what is there, and how a change is written."""

    def __init__(self, folder: "str | Path", policy: Optional[str] = None) -> None:
        self.folder = Path(folder).resolve()
        if not self.folder.is_dir():
            raise ValueError(f"{folder} is not a folder")
        self._given_policy = policy
        if policy is not None:
            resolved = (self.folder / policy).resolve()
            if not resolved.is_relative_to(self.folder) or Path(policy).suffix.lower() not in (".yaml", ".yml", ".json"):
                raise ValueError("--policy must name a .yaml or .json file inside the project folder")
            self._given_policy = resolved.relative_to(self.folder).as_posix()

    # ---- safe paths --------------------------------------------------------

    def path(self, name: str) -> Path:
        """`name` inside the folder, refusing anything that leaves it or is a link."""
        pure = PurePosixPath(name)
        if not name or pure.is_absolute() or ".." in pure.parts or "\\" in name or not name.isprintable():
            raise _Refused(400, "That file name is not allowed.")
        current = self.folder
        for part in pure.parts:
            current = current / part
            if current.is_symlink():
                raise _Refused(409, f"{name} is a link, so it was left alone. Replace it with a real file.")
        if not setup_guide._inside(name, self.folder):
            raise _Refused(400, "That file is outside the project folder.")
        return current

    def read(self, name: str) -> Optional[bytes]:
        path = self.folder / name
        if not setup_guide._inside(name, self.folder) or not path.is_file():
            return None
        if path.stat().st_size > MAX_BODY_BYTES:
            raise _Refused(400, f"{name} is too large.")
        return path.read_bytes()

    # ---- settings ----------------------------------------------------------

    def settings(self) -> Optional[dict[str, Any]]:
        for name in setup_guide.SETTINGS_NAMES:
            if (self.folder / name).is_file() and setup_guide._inside(name, self.folder):
                return setup_guide.load_settings(str(self.folder / name))
        return None

    def rules_name(self) -> str:
        if self._given_policy:
            return self._given_policy
        try:
            settings = self.settings()
        except PolicyConfigError:
            settings = None
        if settings and settings["policy"]:
            return PurePosixPath(os.path.normpath(settings["policy"])).as_posix()
        for name in _RULES_NAMES:
            if (self.folder / name).exists():
                return name
        return "policies.yaml" if _has_yaml() else "policies.json"

    def map_name(self) -> str:
        return next((n for n in _MAP_NAMES if (self.folder / n).exists()), _MAP_NAMES[0])

    def trail_name(self) -> Optional[str]:
        """The project's audit trail, if it already has one inside the folder."""
        try:
            settings = self.settings()
        except PolicyConfigError:
            settings = None
        names = list((settings or {}).get("trails", {}).values()) + ["audit.db", "audit.jsonl"]
        for name in names:
            path = self.folder / name
            if path.is_file() and not path.is_symlink() and setup_guide._inside(name, self.folder):
                return name
        return None

    # ---- reading -----------------------------------------------------------

    def load_map(self) -> Any:
        name = self.map_name()
        if (self.folder / name).exists():
            if not setup_guide._inside(name, self.folder):
                raise wf.WorkflowError(f"{name} links outside this folder")
            return wf.load_workflow(self.folder / name)
        return wf.discover(self.folder)

    def load_rules(self) -> "tuple[dict[str, Any], dict[str, str], list[str]]":
        """The rules with every layer's file put in place, which layer came
        from which file, and the names of all the rules files."""
        name = self.rules_name()
        if not (self.folder / name).exists():
            return {}, {}, [name]
        if not setup_guide._inside(name, self.folder):
            raise PolicyConfigError(f"{name} links outside this folder")
        path = self.folder / name
        rules = wf.read_rules(path)
        layer_files: dict[str, str] = {}
        for layer, file in wf.layer_files(path).items():
            target = (path.resolve().parent / file).resolve()
            layer_files[layer] = target.relative_to(self.folder).as_posix()
        return rules, layer_files, list(dict.fromkeys([name, *layer_files.values()]))

    def versions(self, names: "list[str]") -> "dict[str, str]":
        return {name: _digest(self.read(name)) for name in names}

    # ---- planning a change ---------------------------------------------------

    def plan(self, workflow: Any, rules: dict[str, Any]) -> "dict[str, str]":
        """New text for each file that would change. Nothing is written."""
        current, layer_files, _ = self.load_rules()
        files: dict[str, str] = {}

        def put(name: str, data: Any) -> None:
            old = self.read(name)
            text = _serialize(data, name, (old or b"").decode("utf-8", "replace"))
            files[name] = text

        top = self.rules_name()
        if rules != current:
            folder = PurePosixPath(top).parent
            new_top: dict[str, Any] = rules
            if isinstance(rules.get("layers"), list):
                old_layers = {x.get("name"): x for x in current.get("layers", []) if isinstance(x, dict)}
                entries, written = [], {}
                for layer in rules["layers"]:
                    name = layer.get("name") if isinstance(layer, dict) else None
                    if name in layer_files and "policy" in layer:
                        file = layer_files[name]
                        if file in written and written[file] != layer["policy"]:
                            raise _Refused(400, f"Two layers share {file} and would now differ. Give one its own file.")
                        written[file] = layer["policy"]
                        if layer["policy"] != old_layers.get(name, {}).get("policy"):
                            put(file, layer["policy"])
                        relative = PurePosixPath(os.path.relpath(file, folder)).as_posix()
                        layer = {("file" if k == "policy" else k): (relative if k == "policy" else v)
                                 for k, v in layer.items()}
                    entries.append(layer)
                new_top = {**rules, "layers": entries}
            old_bytes = self.read(top)
            if old_bytes is None or _plain(_load_source(self.folder / top)) != new_top:
                put(top, new_top)

        new_map = workflow.to_dict()
        if new_map != self.load_map().to_dict():
            name = self.map_name()
            put(name, new_map)
        return files

    def write(self, files: "dict[str, str]") -> "list[str]":
        """Put every file in place, keeping a copy of what it replaces.
        Returns the names of the copies."""
        staged: dict[str, str] = {}
        backups: list[str] = []
        try:
            for name, text in files.items():
                path = self.path(name)
                path.parent.mkdir(parents=True, exist_ok=True)
                staged[str(path)] = setup_guide._stage(text, path.suffix, str(path.parent))
                if path.is_file():
                    os.chmod(staged[str(path)], stat.S_IMODE(path.stat().st_mode))
            for name in files:
                path = self.path(name)
                if path.is_file():
                    backups.append(Path(setup_guide._backup(str(path))).relative_to(self.folder).as_posix())
            setup_guide._commit(staged)
        finally:
            for temporary in staged.values():
                if os.path.exists(temporary):
                    os.unlink(temporary)
        return backups


class UiServer(service._Server):
    def __init__(self, project: Project, port: int = 0, read_only: bool = False, by: Optional[str] = None,
                 idle_seconds: float = IDLE_SECONDS) -> None:
        self.project = project
        self.read_only = read_only
        self.by = by
        self.idle_seconds = idle_seconds
        self.token: Optional[str] = secrets.token_urlsafe(32)
        self.session = secrets.token_urlsafe(32)
        self.key = secrets.token_urlsafe(32)
        self.last_used = time.monotonic()
        self.work = threading.Lock()  # one read-change-write at a time
        self._done = threading.Event()
        super().__init__(None, socket.AF_INET, ("127.0.0.1", port))  # type: ignore[arg-type]
        self.RequestHandlerClass = _UiHandler
        self.port = self.server_address[1]
        self.cookie = f"marshal_ui_{self.port}"

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/?token={self.token}"

    def watch_idle(self) -> None:
        def watch() -> None:
            while not self._done.wait(min(self.idle_seconds, 10.0)):
                if time.monotonic() - self.last_used >= self.idle_seconds:
                    print("Closed after being idle.", flush=True)
                    self.shutdown()
                    return

        threading.Thread(target=watch, daemon=True).start()

    def server_close(self) -> None:
        self._done.set()
        super().server_close()

    # ---- the API -----------------------------------------------------------

    def state(self) -> dict[str, Any]:
        project = self.project
        problems: list[str] = []
        rules: Optional[dict[str, Any]] = None
        layer_files: dict[str, str] = {}
        names = [project.rules_name()]
        try:
            rules, layer_files, names = project.load_rules()
        except (PolicyConfigError, OSError, ValueError) as exc:
            problems.append(f"The rules file could not be read, so nothing can be saved: {exc}. "
                            "Fix it, then reload this page.")
        try:
            loaded = project.load_map()
        except (wf.WorkflowError, OSError, ValueError) as exc:
            problems.append(f"The map could not be read: {exc}. Fix or remove it, then reload this page.")
            loaded = wf.load_workflow({"version": 1, "name": project.folder.name, "nodes": [], "edges": []})
        names = list(dict.fromkeys([*names, project.map_name()]))
        try:
            user = getpass.getuser()
        except (OSError, KeyError):
            user = ""
        from marshal_ai import __version__

        return {
            "workflow": loaded.to_dict(),
            "rules": rules,
            "files": project.versions(names),
            "layer_files": layer_files,
            "rules_file": project.rules_name(),
            "map_file": project.map_name(),
            "map_saved": (project.folder / project.map_name()).exists(),
            "folder": project.folder.name,
            "readonly": self.read_only or rules is None,
            "problems": problems,
            "audit_trail": project.trail_name(),
            "by": self.by or "",
            "user": user,
            "marshal_version": __version__,
        }

    def _inputs(self, data: dict[str, Any], need_rules: bool = True) -> "tuple[Any, dict[str, Any]]":
        raw = data.get("workflow")
        if not isinstance(raw, dict):
            raise _Refused(400, "The map is missing.")
        if len(raw.get("nodes") or ()) > MAX_NODES or len(raw.get("edges") or ()) > MAX_EDGES:
            raise _Refused(413, f"The map is too big. The most is {MAX_NODES} steps and {MAX_EDGES} links.")
        rules = data.get("rules")
        if need_rules and not isinstance(rules, dict):
            raise _Refused(400, "The rules are missing.")
        return wf.load_workflow(raw), rules or {}

    def review(self, data: dict[str, Any]) -> dict[str, Any]:
        workflow, rules = self._inputs(data)
        return {"risks": _plain(wf.review(workflow, rules or None))}

    def answers(self, data: dict[str, Any]) -> dict[str, Any]:
        workflow, rules = self._inputs(data)
        attributes = data.get("attributes") or []
        jurisdiction = data.get("jurisdiction") or None
        if not isinstance(attributes, list) or not all(isinstance(a, str) and len(a) <= 200 for a in attributes):
            raise _Refused(400, "Attributes must be a list of words like region:eu.")
        if jurisdiction is not None and not (isinstance(jurisdiction, str) and len(jurisdiction) <= 100):
            raise _Refused(400, "Country must be a short name like EU.")
        if not rules:
            return {"answers": {}}  # the map says "no rules yet" rather than colouring everything allowed
        return {"answers": _plain(wf.answers(workflow, rules, attributes=attributes, jurisdiction=jurisdiction))}

    def change(self, data: dict[str, Any]) -> dict[str, Any]:
        rules, change = data.get("rules"), data.get("change")
        if not isinstance(rules, dict) or not isinstance(change, dict):
            raise _Refused(400, "Send the rules and the change.")
        return {"rules": _plain(change_rules(rules, change))}

    def export(self, data: dict[str, Any]) -> dict[str, Any]:
        workflow, rules = self._inputs(data)
        target = data.get("target")
        if target not in EXPORT_TARGETS:
            raise _Refused(400, f"Export as one of: {', '.join(EXPORT_TARGETS)}.")
        rules_path = self.project.folder / self.project.rules_name()
        names = wf.layer_files(rules_path) if rules_path.is_file() else {}
        files = wf.export(workflow, rules or None, target, files=names)
        if not data.get("write"):
            return {"files": _plain(files)}
        if self.read_only:
            raise _Refused(403, "This was started with --read-only, so nothing can be written.")
        planned = {}
        for name, text in files.items():
            self.project.path(name)  # the name on its own must stay inside, before it is put under the export folder
            relative = f"{EXPORT_FOLDER}/{target}/{name}"
            self.project.path(relative)
            if self.project.read(relative) != text.encode():
                planned[relative] = text
        backups = self.project.write(planned)
        return {"files": _plain(files), "written": sorted(f"{EXPORT_FOLDER}/{target}/{n}" for n in files),
                "backups": backups}

    def diff(self, data: dict[str, Any]) -> dict[str, Any]:
        workflow, rules = self._inputs(data)
        if rules:
            load_policies(rules)
        files = []
        for name, new in self.project.plan(workflow, rules).items():
            old = (self.project.read(name) or b"").decode("utf-8", "replace")
            lines = difflib.unified_diff(old.splitlines(), new.splitlines(), name, name, lineterm="", n=3)
            comments = [x for x in old[len(_header_comment(old)):].splitlines() if "#" in x]
            files.append({"name": name, "new": not old, "diff": "\n".join(lines),
                          "loses_comments": bool(comments) and not name.endswith(".json") and "#" not in
                          new[len(_header_comment(new)):]})
        return {"files": files}

    def save(self, data: dict[str, Any]) -> dict[str, Any]:
        if self.read_only:
            raise _Refused(403, "This was started with --read-only, so nothing can be written.")
        workflow, rules = self._inputs(data)
        expected = data.get("expected_versions")
        if not isinstance(expected, dict) or not all(isinstance(v, str) for v in expected.values()):
            raise _Refused(400, "Send the file versions you started from.")
        by = self.by or data.get("by")
        trail = self.project.trail_name()
        if trail and not (isinstance(by, str) and by.strip() and len(by) <= 100 and by.isprintable()):
            raise _Refused(400, "Type your name, so the change can be recorded.")
        project = self.project
        current, _, names = project.load_rules()
        if current and not rules:
            raise _Refused(400, "That would remove every rule, so nothing was saved.")
        needed = [*names, project.map_name()]
        changed = [n for n in needed if expected.get(n) != project.versions([n])[n]]
        if changed:
            raise _Refused(409, f"{', '.join(changed)} changed since you opened this page. "
                                "Reload to see the new version, then make your change again.")
        old_version = load_policies(project.load_rules()[0]).version if project.read(names[0]) is not None else None
        new_version = load_policies(rules).version if rules else None
        files = project.plan(workflow, rules)
        if not files:
            return {"files": {}, "written": [], "backups": [], "recorded": None}
        backups = project.write(files)
        response: dict[str, Any] = {"written": sorted(files), "backups": backups, "recorded": None}
        if trail:
            try:
                self._record(trail, str(by).strip(), old_version, new_version)
                response["recorded"] = trail
            except Exception as exc:  # the files are saved; say the record is missing rather than hide it
                response["warning"] = f"Saved, but it could not be recorded in {trail} ({type(exc).__name__})."
        _, _, names = project.load_rules()
        response["files"] = project.versions([*names, project.map_name()])
        return response

    def _record(self, trail: str, by: str, old: Optional[str], new: Optional[str]) -> None:
        path = self.project.path(trail)
        sink: AuditSink
        if trail.lower().endswith((".db", ".sqlite", ".sqlite3")):
            from marshal_ai.sinks import SQLiteAuditSink

            sink = SQLiteAuditSink(path)
        else:
            sink = JSONLAuditSink(path)
        try:
            sink.write(PolicyChangeEntry(time.time(), by, old, new))
        finally:
            getattr(sink, "close", lambda: None)()


_ROUTES = {"/api/review": UiServer.review, "/api/answers": UiServer.answers, "/api/change": UiServer.change,
           "/api/export": UiServer.export, "/api/diff": UiServer.diff, "/api/save": UiServer.save}


class _UiHandler(service._Handler):
    server: UiServer  # type: ignore[assignment]

    def _send(self, status: int, payload: bytes, content_type: str, extra: "dict[str, str] | None" = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for name, value in {**_HEADERS, **(extra or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def _reply(self, status: int, body: dict[str, Any]) -> None:
        self._send(status, json.dumps(body).encode(), "application/json")

    def _page(self, status: int, text: str) -> None:
        page = f"<!doctype html><meta charset=utf-8><title>Marshal</title><p>{text}</p>"  # fixed text only
        self._send(status, page.encode(), _TYPES[".html"])

    def _cookie_ok(self) -> bool:
        jar: SimpleCookie = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except CookieError:
            return False
        morsel = jar.get(self.server.cookie)
        return morsel is not None and hmac.compare_digest(morsel.value.encode(), self.server.session.encode())

    def _check_source(self) -> None:
        port = self.server.port
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].lower() not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            raise _Refused(403, "This address is not allowed.")
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1 or (origins and origins[0] != f"http://{hosts[0].lower()}"):
            raise _Refused(403, "Requests from other websites are refused.")
        if self.command == "POST" and not origins:
            raise _Refused(403, "Requests from other websites are refused.")

    def _read_body(self) -> bytes:
        if self.headers.get_all("Transfer-Encoding"):
            raise _Refused(400, "Transfer-Encoding is not accepted.")
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,18}", lengths[0].strip()):
            raise _Refused(411, "Content-Length is required.")
        if int(lengths[0]) > MAX_BODY_BYTES:
            raise _Refused(413, "That is too big to send.")
        body = self.rfile.read(int(lengths[0]))
        if len(body) != int(lengths[0]):
            raise _Refused(400, "The request was cut off.")
        return body

    def _serve(self) -> None:
        try:
            self._check_source()
            url = urlsplit(self.path)
            if url.path.startswith("/api/"):
                self._api(url.path)
            elif self.command == "GET":
                self._static(url.path, parse_qs(url.query))
            else:
                raise _Refused(405, "Not allowed.")
        except (_Refused, service._Refused) as refused:
            self._reply(refused.status, {"error": refused.error})
            self._discard()
        except (PolicyConfigError, wf.WorkflowError, ValueError) as exc:
            self._reply(400, {"error": " ".join(str(exc).split())[:600]})
        except OSError as exc:
            self._reply(500, {"error": f"A file could not be read or written: {exc.strerror or type(exc).__name__}."})
        except Exception as exc:  # never a traceback: it can quote file contents
            self._reply(500, {"error": f"Something went wrong ({type(exc).__name__}). Nothing was changed."})

    def _api(self, path: str) -> None:
        server = self.server
        key = self.headers.get("X-Marshal-Key", "")
        if not (self._cookie_ok() and hmac.compare_digest(key.encode("utf-8", "replace"), server.key.encode())):
            raise _Refused(401, "This page is no longer connected. Run marshal-ai ui again and use the new address.")
        if not server.authenticate(self.connection):
            raise _Refused(503, "Too many requests at once. Try again.")
        server.last_used = time.monotonic()
        if self.command == "GET" and path == "/api/state":
            self._deadline.cancel()
            with server.work:
                body = server.state()
        elif self.command == "POST" and path in _ROUTES:
            if self.headers.get_content_type() != "application/json":
                raise _Refused(415, "Send JSON.")
            data = service._parse(self._read_body())
            self._deadline.cancel()
            with server.work:
                body = _ROUTES[path](server, data)
        else:
            raise _Refused(404, "There is nothing here.")
        self._reply(200, body)

    def _static(self, path: str, query: "dict[str, list[str]]") -> None:
        server = self.server
        if path == "/" and "token" in query:
            given = query["token"][0].encode("utf-8", "replace")
            with server.work:
                good = server.token is not None and hmac.compare_digest(given, server.token.encode())
                if good:
                    server.token = None
            if not good:
                self._page(401, "This address was already used or is wrong. Run marshal-ai ui again.")
                return
            cookie = f"{server.cookie}={server.session}; Path=/; HttpOnly; SameSite=Strict"
            self._send(303, b"", _TYPES[".html"], {"Location": f"/#key={server.key}", "Set-Cookie": cookie})
            return
        name = "index.html" if path == "/" else path.lstrip("/")
        # Only names that are files of the package: nothing is built from the request.
        found = next((p for p in _STATIC.iterdir() if p.name == name and p.suffix in _TYPES), None)
        if found is None:
            self._page(404, "There is nothing here.")
            return
        self._send(200, found.read_bytes(), _TYPES[found.suffix])


def _open(url: str, folder: str) -> None:
    """Open `url` by way of a file only this user can read. Given to the browser
    directly it would be on a command line, where other users of this computer
    could read the token and use it first."""
    page = Path(folder) / "open.html"
    with open(os.open(page, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
        file.write(f'<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer">'
                   f'<meta http-equiv="refresh" content="0;url={url}"><title>Marshal</title>'
                   f'<a href="{url}">Open Marshal</a>')
    webbrowser.open(page.as_uri())


def run(folder: str = ".", policy: Optional[str] = None, port: int = 0, read_only: bool = False,
        open_browser: bool = True, by: Optional[str] = None) -> None:
    """Serve the builder for `folder` until Ctrl-C or an hour without use."""
    server = UiServer(Project(folder, policy), port=port, read_only=read_only, by=by)
    url = server.url
    print(f"Marshal is showing {server.project.folder}", flush=True)
    print(f"Open this address (it works once):\n\n  {url}\n", flush=True)
    print("It is reachable from this computer only. Press Ctrl-C to stop.", flush=True)
    server.watch_idle()
    with tempfile.TemporaryDirectory(prefix="marshal-ui-") as private:  # readable by this user only
        if open_browser:
            threading.Timer(0.2, _open, (url, private)).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")
        finally:
            server.server_close()
