"""The local server behind `marshal-ai ui`: who may talk to it, and what it may write."""

import http.client
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

from marshal_ai import load_policies
from marshal_ai.audit import JSONLAuditSink, PolicyChangeEntry
from marshal_ai.ui import server as ui
from marshal_ai.ui.changes import change_rules
from marshal_ai.workflow import WorkflowError, answers, load_workflow

STATIC = Path(ui.__file__).parent / "static"
LAYERED = Path(__file__).parent.parent / "examples" / "layered"

MAP = {
    "version": 1, "name": "shop",
    "nodes": [{"id": "bot", "kind": "agent"}, {"id": "send_email", "kind": "tool", "traits": ["sends_out"]},
              {"id": "other", "kind": "tool", "traits": ["none"]}],
    "edges": [{"from": "bot", "to": "send_email", "kind": "uses"}, {"from": "bot", "to": "other", "kind": "uses"}],
}


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    shutil.copytree(LAYERED, folder)
    (folder / "marshal-workflow.json").write_text(json.dumps(MAP))
    return folder


class Client:
    def __init__(self, server):
        self.server = server
        self.host = f"127.0.0.1:{server.port}"
        self.cookie = f"{server.cookie}={server.session}"

    def request(self, method, path, body=None, headers=None, drop=()):
        sent = {"Host": self.host, "Cookie": self.cookie, "X-Marshal-Key": self.server.key}
        if method == "POST":
            sent |= {"Origin": f"http://{self.host}", "Content-Type": "application/json"}
        sent |= headers or {}
        for name in drop:
            sent.pop(name, None)
        connection = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        raw = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in sent.items():
            connection.putheader(name, value)
        if raw is not None and "Content-Length" not in sent:
            connection.putheader("Content-Length", str(len(raw)))
        connection.endheaders(raw)
        response = connection.getresponse()
        data = response.read()
        connection.close()
        if response.headers.get("Content-Type") == "application/json":
            data = json.loads(data)
        return response.status, data, response.headers

    def state(self):
        status, state, _ = self.request("GET", "/api/state")
        assert status == 200, state
        return state

    def post(self, path, body):
        status, data, _ = self.request("POST", path, body)
        return status, data


def start(folder, **kwargs):
    server = ui.UiServer(ui.Project(folder), **kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


@pytest.fixture
def client(project):
    server, thread = start(project)
    yield Client(server)
    server.shutdown()
    server.server_close()


def stricter(client, state, tool="send_email"):
    status, data = client.post("/api/change", {"rules": state["rules"], "change": {"kind": "require_approval", "tool": tool}})
    assert status == 200, data
    return data["rules"]


def save(client, state, rules=None, workflow=None, **extra):
    return client.post("/api/save", {"workflow": workflow or state["workflow"],
                                     "rules": state["rules"] if rules is None else rules,
                                     "expected_versions": state["files"], **extra})


def test_listens_on_this_computer_only(client):
    assert client.server.server_address[0] == "127.0.0.1"


def test_token_works_once_and_sets_a_strict_cookie(client):
    token = client.server.token
    status, _, headers = client.request("GET", f"/?token={token}", drop=("Cookie",))
    assert status == 303
    cookie = headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert headers["Location"] == f"/#key={client.server.key}" and token not in cookie
    assert client.request("GET", f"/?token={token}", drop=("Cookie",))[0] == 401
    assert client.request("GET", "/?token=nope")[0] == 401


@pytest.mark.parametrize("headers, drop", [
    ({}, ("Cookie",)),
    ({}, ("X-Marshal-Key",)),
    ({"Cookie": "marshal_ui_1=x"}, ()),
    ({"X-Marshal-Key": "wrong"}, ()),
])
def test_api_needs_the_cookie_and_the_key(client, headers, drop):
    assert client.request("GET", "/api/state", headers=headers, drop=drop)[0] == 401
    assert client.request("POST", "/api/save", {}, headers=headers, drop=drop)[0] == 401


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1", "127.0.0.1:1", "localhost.evil.example", ""])
def test_another_host_name_is_refused(client, host):
    for path in ("/", "/api/state", "/main.js"):
        assert client.request("GET", path, headers={"Host": host})[0] == 403


def test_other_websites_are_refused(client):
    for origin in ("http://evil.example", "null", f"http://127.0.0.1:{client.server.port + 1}"):
        assert client.request("POST", "/api/review", {}, headers={"Origin": origin})[0] == 403
        assert client.request("GET", "/api/state", headers={"Origin": origin})[0] == 403
    assert client.request("POST", "/api/review", {}, drop=("Origin",))[0] == 403


def test_post_must_be_json_of_a_bounded_size(client):
    assert client.request("POST", "/api/review", b"a=1", headers={"Content-Type": "text/plain"})[0] == 415
    assert client.request("POST", "/api/review", b"[1]")[0] == 400
    assert client.request("POST", "/api/review", b"{" * 50)[0] == 400
    huge = {"Content-Length": str(ui.MAX_BODY_BYTES + 1)}
    assert client.request("POST", "/api/review", b"{}", headers=huge)[0] == 413
    many = {"version": 1, "nodes": [{"id": f"n{i}", "kind": "tool"} for i in range(ui.MAX_NODES + 1)]}
    assert client.post("/api/review", {"workflow": many, "rules": {}})[0] == 413


def test_security_headers_and_no_inline_code(client):
    for path in ("/", "/main.js", "/app.css", "/api/state", "/nothing"):
        _, _, headers = client.request("GET", path)
        policy = headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy and "unsafe" not in policy and "frame-ancestors 'none'" in policy
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert "Access-Control-Allow-Origin" not in headers
    page = (STATIC / "index.html").read_text()
    assert "<script>" not in page and "style=" not in page and " onclick=" not in page


def test_page_asks_nobody_else_and_never_parses_text_as_html():
    for path in STATIC.iterdir():
        text = path.read_text()
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            assert forbidden not in text, (path.name, forbidden)
        addresses = [x for x in text.split() if "://" in x and "www.w3.org" not in x]
        assert not addresses, (path.name, addresses)


@pytest.mark.parametrize("path", ["/../server.py", "/..%2fserver.py", "/static/../../cli.py", "//etc/passwd",
                                  "/%2e%2e/server.py", "/server.py", "/changes.py"])
def test_only_the_pages_own_files_are_served(client, path):
    assert client.request("GET", path)[0] == 404


def test_state_review_and_answers(client):
    state = client.state()
    assert state["rules_file"] == "policies.yaml" and state["layer_files"]["eu"] == "eu.yaml"
    assert set(state["files"]) >= {"policies.yaml", "company.yaml", "marshal-workflow.json"}
    status, data = client.post("/api/review", {"workflow": state["workflow"], "rules": state["rules"]})
    assert status == 200 and data["risks"]
    status, data = client.post("/api/answers", {"workflow": state["workflow"], "rules": state["rules"],
                                                "attributes": ["team:x"], "jurisdiction": "US"})
    assert status == 200
    layers = {x["layer"]: x for x in data["answers"]["bot->send_email"]["layers"]}
    assert layers["eu"]["applies"] is False


def test_save_rewrites_only_what_changed_with_a_copy(client, project):
    state = client.state()
    before = {p.name: p.read_text() for p in project.iterdir()}
    rules = stricter(client, state)
    status, diff = client.post("/api/diff", {"workflow": state["workflow"], "rules": rules})
    assert status == 200 and {f["name"] for f in diff["files"]} == {"company.yaml", "eu.yaml", "payments.yaml"}
    assert all("send_email" in f["diff"] for f in diff["files"])
    status, result = save(client, state, rules)
    assert status == 200, result
    assert (project / "company.yaml.bak").read_text() == before["company.yaml"]
    assert (project / "company.yaml").read_text().startswith(before["company.yaml"].split("\n")[0])
    assert (project / "policies.yaml").read_text() == before["policies.yaml"]
    assert load_policies(project / "policies.yaml").tool_policy is not None
    assert not list(project.glob(".marshal-new-*"))
    assert result["files"]["company.yaml"] != state["files"]["company.yaml"]


def test_a_file_changed_meanwhile_is_not_overwritten(client, project):
    state = client.state()
    rules = stricter(client, state)
    changed = (project / "eu.yaml").read_text() + "# someone else\n"
    (project / "eu.yaml").write_text(changed)
    status, data = save(client, state, rules)
    assert status == 409 and "eu.yaml" in data["error"]
    assert (project / "eu.yaml").read_text() == changed
    assert client.post("/api/save", {"workflow": state["workflow"], "rules": rules, "expected_versions": {}})[0] == 409


def test_rules_that_do_not_load_or_are_empty_are_not_saved(client, project):
    state = client.state()
    before = (project / "company.yaml").read_text()
    assert save(client, state, {"version": 1, "tool_policy": {"base": {"type": "nonsense"}}})[0] == 400
    assert save(client, state, {})[0] == 400
    outside = {"version": 1, "layers": [{"name": "a", "file": "/etc/passwd"}]}
    assert save(client, state, outside)[0] == 400
    assert (project / "company.yaml").read_text() == before


def test_links_are_never_written_through(client, project, tmp_path):
    state = client.state()
    rules = stricter(client, state)
    target = tmp_path / "elsewhere.yaml"
    target.write_text((project / "company.yaml").read_text())
    (project / "company.yaml").unlink()
    (project / "company.yaml").symlink_to(target)
    status, _ = save(client, state, rules)
    assert status >= 400
    assert "send_email" not in target.read_text()


def test_a_link_inside_the_folder_is_refused_too(client, project):
    (project / "real.json").write_text(json.dumps(MAP))
    (project / "marshal-workflow.json").unlink()
    (project / "marshal-workflow.json").symlink_to(project / "real.json")
    state = client.state()
    changed = {**state["workflow"], "name": "other"}
    status, data = save(client, state, workflow=changed)
    assert status == 409 and "link" in data["error"]
    assert json.loads((project / "real.json").read_text())["name"] == "shop"


def test_export_writes_only_inside_the_project(client, project, tmp_path):
    state = client.state()
    body = {"workflow": state["workflow"], "rules": state["rules"], "target": "python"}
    assert client.post("/api/export", body)[0] == 200 and not (project / "marshal-export").exists()
    status, data = client.post("/api/export", body | {"write": True})
    assert status == 200, data
    assert all((project / name).is_file() and name.startswith("marshal-export/python/") for name in data["written"])
    shutil.rmtree(project / "marshal-export")
    (tmp_path / "away").mkdir()
    (project / "marshal-export").symlink_to(tmp_path / "away")
    assert client.post("/api/export", body | {"write": True})[0] == 409
    assert not list((tmp_path / "away").iterdir())
    assert client.post("/api/export", body | {"target": "../x"})[0] == 400


def test_export_refuses_a_name_that_leaves_the_folder(client, monkeypatch):
    state = client.state()
    body = {"workflow": state["workflow"], "rules": state["rules"], "target": "python", "write": True}
    for name in ("../../../escaped", "/tmp/escaped", "a\\..\\b"):
        monkeypatch.setattr(ui.wf, "export", lambda *a, **k: {name: "x"})
        assert client.post("/api/export", body)[0] == 400


def test_read_only_writes_nothing(project):
    server, _ = start(project, read_only=True)
    try:
        client = Client(server)
        state = client.state()
        assert state["readonly"]
        before = sorted(p.name for p in project.iterdir())
        assert save(client, state)[0] == 403
        body = {"workflow": state["workflow"], "rules": state["rules"], "target": "python", "write": True}
        assert client.post("/api/export", body)[0] == 403
        assert sorted(p.name for p in project.iterdir()) == before
    finally:
        server.shutdown()
        server.server_close()


def test_a_save_is_recorded_without_the_rules(client, project):
    (project / "audit.jsonl").write_text("")
    state = client.state()
    assert state["audit_trail"] == "audit.jsonl"
    rules = stricter(client, state)
    assert save(client, state, rules)[0] == 400  # no name given
    status, data = save(client, state, rules, by="Priya")
    assert status == 200 and data["recorded"] == "audit.jsonl"
    [entry] = JSONLAuditSink(project / "audit.jsonl").all_entries()
    assert isinstance(entry, PolicyChangeEntry) and entry.principal_id == "Priya"
    assert entry.old_version and entry.policy_version and entry.old_version != entry.policy_version
    assert "send_email" not in (project / "audit.jsonl").read_text()


def test_no_rules_file_yet(tmp_path):
    (tmp_path / "marshal-workflow.json").write_text(json.dumps(MAP))
    server, _ = start(tmp_path)
    try:
        client = Client(server)
        state = client.state()
        assert state["rules"] == {} and not state["readonly"]
        rules = stricter(client, state)
        status, data = save(client, state, rules)
        assert status == 200 and data["written"] == ["policies.yaml"], data
        assert load_policies(tmp_path / "policies.yaml").tool_policy is not None
    finally:
        server.shutdown()
        server.server_close()


def test_a_broken_rules_file_is_shown_and_protected(project):
    (project / "company.yaml").write_text("version: 7\n")
    server, _ = start(project)
    try:
        state = Client(server).state()
        assert state["readonly"] and state["rules"] is None and state["problems"]
    finally:
        server.shutdown()
        server.server_close()


def test_closes_after_being_idle(tmp_path):
    server, thread = start(tmp_path, idle_seconds=0.1)
    server.watch_idle()
    thread.join(10)
    assert not thread.is_alive()
    server.server_close()


def test_policy_option_stays_inside_the_folder(tmp_path):
    for name in ("../outside.yaml", "/etc/passwd", "rules.txt"):
        with pytest.raises(ValueError):
            ui.Project(tmp_path, name)


# ---- the guardrails the builder adds -------------------------------------------


def outcomes(rules, jurisdiction=None):
    found = answers(load_workflow(MAP), rules, jurisdiction=jurisdiction)
    return {key.split("->")[1]: value["outcome"] for key, value in found.items()}


def test_scoped_guardrail_does_not_refuse_everything_else():
    rules = change_rules(None, {"kind": "add_model_allowlist", "model": "chat"})
    rules = change_rules(rules, {"kind": "block_tool", "tool": "send_email", "scope": {"jurisdictions": ["EU"]}})
    assert outcomes(rules, "EU") == {"send_email": "deny", "other": "require_approval"}
    assert outcomes(rules, "US") == {"send_email": "require_approval", "other": "require_approval"}


def test_scoped_guardrail_only_tightens():
    base = change_rules(None, {"kind": "block_tool", "tool": "send_email"})
    rules = change_rules(base, {"kind": "require_approval", "tool": "send_email", "scope": {"agents": ["bot"]}})
    assert outcomes(rules)["send_email"] == "deny"
    again = change_rules(rules, {"kind": "require_approval", "tool": "other", "scope": {"agents": ["bot"]}})
    assert len(again["layers"]) == len(rules["layers"])


def test_websites_and_secrets_limits_load_and_refuse_bad_input():
    rules = change_rules(None, {"kind": "limit_websites", "hosts": ["api.shop.example"]})
    rules = change_rules(rules, {"kind": "hide_secrets"})
    assert [w["type"] for w in rules["tool_policy"]["wrappers"]] == ["egress", "sensitive_data"]
    for change in ({"kind": "limit_websites", "hosts": ["https://x.example/"]},
                   {"kind": "limit_websites", "hosts": "x.example"},
                   {"kind": "hide_secrets", "extra": 1},
                   {"kind": "require_approval", "tool": "a", "scope": {"planet": ["x"]}},
                   {"kind": "require_approval", "tool": "a", "scope": {}}):
        with pytest.raises(WorkflowError):
            change_rules(None, change)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_javascript_parses_and_the_layout_keeps_boxes_apart(tmp_path):
    for path in STATIC.glob("*.js"):
        subprocess.run(["node", "--check", "--input-type=module"], input=path.read_bytes(), check=True,
                       capture_output=True, timeout=60)
    shutil.copy(STATIC / "layout.js", tmp_path / "layout.mjs")
    (tmp_path / "check.mjs").write_text("""
import { layout } from "./layout.mjs";
const nodes = [], edges = [];
for (let i = 0; i < 60; i++) nodes.push({ id: `n${i}`, lane: `g${i % 4}`, sub: "" });
for (let i = 1; i < 60; i++) edges.push({ from: `n${Math.floor(i / 3)}`, to: `n${i}`, key: `e${i}` });
edges.push({ from: "n59", to: "n0", key: "back" }, { from: "n5", to: "n5", key: "self" });
const { positions, routes } = layout(nodes, edges);
const all = [...positions.values()];
for (let i = 0; i < all.length; i++) for (let j = i + 1; j < all.length; j++) {
  const a = all[i], b = all[j];
  if (a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h) throw new Error("boxes overlap");
}
if (positions.size !== 60 || routes.size !== edges.length) throw new Error("something is missing");
""")
    done = subprocess.run(["node", str(tmp_path / "check.mjs")], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def test_the_browser_is_never_given_the_token_on_its_command_line(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr(ui.webbrowser, "open", opened.append)
    ui._open("http://127.0.0.1:1/?token=abc", str(tmp_path))
    page = tmp_path / "open.html"
    assert opened == [page.as_uri()] and "abc" not in opened[0]
    assert "token=abc" in page.read_text()
    if os.name == "posix":
        assert page.stat().st_mode & 0o077 == 0


@pytest.mark.skipif(not os.environ.get("MARSHAL_BROWSER_TESTS"), reason="set MARSHAL_BROWSER_TESTS=1 to run Chrome")
def test_page_loads_in_a_browser_without_errors(project, tmp_path, monkeypatch):
    chrome = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    if not Path(chrome).exists():
        pytest.skip("Chrome is not installed")
    server, _ = start(project)
    try:
        shot = tmp_path / "page.png"
        opened = []
        monkeypatch.setattr(ui.webbrowser, "open", opened.append)
        ui._open(server.url, str(tmp_path))
        process = subprocess.Popen(
            [chrome, "--headless=new", f"--user-data-dir={tmp_path / 'profile'}", "--no-first-run",
             f"--screenshot={shot}", "--window-size=1280,800", "--virtual-time-budget=8000", opened[0]],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 60
            while not shot.exists() and time.monotonic() < deadline:
                time.sleep(0.2)
        finally:
            process.terminate()
            process.wait(30)
        assert shot.stat().st_size > 20_000 and server.token is None
    finally:
        server.shutdown()
        server.server_close()
