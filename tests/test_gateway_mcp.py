"""`marshal-ai gateway mcp`: a real gateway process in front of a fake server
that misbehaves, then the real `mcp` SDK on both sides of it."""

from __future__ import annotations

import asyncio
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from gateway_fakes import FAKE_KEY, POLICIES, make_project

from marshal_ai.approvals import ApprovalQueue
from marshal_ai.quarantine import Quarantine
from marshal_ai.sinks import SQLiteAuditSink

HERE = Path(__file__).resolve().parent
FAKE = str(HERE / "gateway_fakes.py")
SRC = str(HERE.parent / "src")


def command(project: Path, *server: str, name: str = "fake", extra: "tuple[str, ...]" = ()) -> "list[str]":
    return [sys.executable, "-m", "marshal_ai.cli", "gateway", "mcp", "--name", name,
            "--settings", str(project / "marshal.yaml"), *extra, "--", *(server or (sys.executable, FAKE))]


class Client:
    """Writes lines to the gateway and reads what comes back."""

    def __init__(self, project: Path, env: "dict[str, str] | None" = None, extra: "tuple[str, ...]" = ()) -> None:
        self.log = project / "server-received.jsonl"
        self.process = subprocess.Popen(
            command(project, extra=extra), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "PYTHONPATH": SRC, "FAKE_LOG": str(self.log), **(env or {})})
        self.lines: "queue.Queue[bytes]" = queue.Queue()
        self.errors: list[str] = []
        threading.Thread(target=lambda: [self.lines.put(x) for x in self.process.stdout], daemon=True).start()
        threading.Thread(target=lambda: self.errors.extend(x.decode() for x in self.process.stderr),
                         daemon=True).start()
        self._id = 0

    def raw(self, data: bytes) -> None:
        self.process.stdin.write(data + b"\n")
        self.process.stdin.flush()

    def send(self, message: object) -> None:
        self.raw(json.dumps(message).encode())

    def read(self, timeout: float = 20) -> dict:
        return json.loads(self.lines.get(timeout=timeout))

    def request(self, method: str, params: "dict | None" = None, request_id: object = None) -> dict:
        self._id += 1
        request_id = self._id if request_id is None else request_id
        self.send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
        while True:
            reply = self.read()
            if reply.get("id") == request_id and "method" not in reply:
                return reply

    def call(self, name: str, arguments: "dict | None" = None) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def text(self, name: str, arguments: "dict | None" = None) -> "tuple[str, bool]":
        result = self.call(name, arguments)["result"]
        return result["content"][0]["text"], bool(result.get("isError"))

    def start(self) -> "list[str]":
        self.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return [t["name"] for t in self.request("tools/list")["result"]["tools"]]

    def received(self) -> "list[dict]":
        return [json.loads(x) for x in self.log.read_text().splitlines()]

    def nothing_more(self) -> None:
        with pytest.raises(queue.Empty):
            self.lines.get(timeout=0.3)

    def close(self) -> int:
        if self.process.poll() is None:
            self.process.stdin.close()
        try:
            return self.process.wait(20)
        finally:
            self.process.kill()


@pytest.fixture
def client(tmp_path):
    make_project(tmp_path)
    client = Client(tmp_path)
    yield client
    client.close()


def entries(project: Path, kind: str) -> "list[dict]":
    sink = SQLiteAuditSink(project / "audit.db")
    return [e.to_dict() for e in sink.query() if e.to_dict()["kind"] == kind]


def test_allows_refuses_holds_and_filters(client, tmp_path):
    offered = client.start()
    assert "echo" in offered and "pay" in offered
    # Unlisted, hidden text, an invisible character in the name, the reserved prefix.
    assert not {"unlisted_one", "hidden_tool", "mcp:read_resource"} & set(offered)
    assert all("\u200b" not in name for name in offered)
    assert client.text("echo", {"a": 1}) == ('echo:{"a": 1}', False)
    refused, is_error = client.text("delete_all")
    assert is_error and "refused and has not run" in refused
    for name in ("unlisted_one", "hidden_tool", "never_seen", "ec\u200bho"):
        reply = client.call(name)
        assert "error" in reply or reply["result"]["isError"]
    assert [m["params"]["name"] for m in client.received() if m.get("method") == "tools/call"] == ["echo"]
    records = entries(tmp_path, "tool_call")
    assert records[0]["principal_id"] == "agent/gateway" and records[0]["mcp_server"] == "fake"
    assert client.close() == 0


def test_approval_goes_through_the_queue(client, tmp_path):
    client.start()
    held, is_error = client.text("pay", {"amount": 5})
    assert is_error and "has NOT run" in held
    approvals = ApprovalQueue(tmp_path / "marshal-approvals.db")
    (waiting,) = approvals.pending()
    assert waiting.id in held and "approvals approve" not in held  # the command is the person's, not the agent's
    approvals.approve(waiting.id, "ann")
    assert client.text("pay", {"amount": 5}) == ('pay:{"amount": 5}', False)
    assert client.text("pay", {"amount": 5})[1]  # one approval, one call


def test_stop_during_a_session(client, tmp_path):
    client.start()
    assert client.text("echo")[1] is False
    client.send({"jsonrpc": "2.0", "id": 50, "method": "tools/call",
                 "params": {"name": "slow", "arguments": {"seconds": 1.5}}})
    time.sleep(0.5)
    stop = Quarantine(tmp_path / "quarantine.db")
    stop.quarantine("all", "everything", reason="test", by="ann")
    late = client.read()["result"]
    assert late["isError"] and "withheld" in late["content"][0]["text"] and "done" not in json.dumps(late)
    assert "stopped" in client.text("echo")[0]
    assert "error" in client.request("resources/list")
    assert "error" in client.request("resources/read", {"uri": "file:///a"})
    stop.release("all", "everything", by="ann", reason="over")
    assert client.text("echo")[1] is False


def test_results_and_errors_are_inspected(client):
    client.start()
    reply = client.call("leak")
    assert FAKE_KEY not in json.dumps(reply) and "REDACTED" in reply["result"]["content"][0]["text"]
    assert FAKE_KEY not in json.dumps(client.call("fails"))
    assert FAKE_KEY not in json.dumps(client.request("resources/read", {"uri": "file:///a"}))
    withheld = client.call("bad_result")["result"]
    assert withheld["isError"] and FAKE_KEY not in json.dumps(withheld)


def test_hostile_client_messages(client):
    client.start()
    for data in (b"not json", b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}',
                 b'[{"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"echo"}}]',
                 b'{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"echo"}}',
                 b'{"jsonrpc":"2.0","id":1.5,"method":"ping"}', b'{"id":91,"method":"ping"}',
                 b'{"jsonrpc":"2.0","id":92,"method":"ping","params":{"a":"\\ud800"}}',
                 b'{"jsonrpc":"2.0","id":93,"method":"ping","params":{"a":NaN}}',
                 b"[" * 100_000):
        client.raw(data)
        reply = client.read()
        assert reply["id"] is None and "error" in reply, data[:80]
    # A call sent as a notification, and notifications nobody relays, reach nothing.
    client.send({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "echo", "arguments": {}}})
    client.send({"jsonrpc": "2.0", "method": "notifications/made_up"})
    client.send({"jsonrpc": "2.0", "id": "x", "result": {}})
    client.nothing_more()
    for method in ("tasks/get", "tasks/result", "admin/shutdown", "notifications/cancelled", "Tools/Call"):
        assert "error" in client.request(method)
    assert "error" in client.request("tools/call", {"name": "echo", "task": {}})
    assert "error" in client.request("tools/call", {"name": "echo", "arguments": [1]})
    assert [m for m in client.received() if m.get("method") not in
            ("initialize", "notifications/initialized", "tools/list")] == []


def test_duplicate_and_reused_ids(client):
    client.start()
    call = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "slow", "arguments": {"seconds": 0.5}}}
    client.send(call)
    client.send(call)
    first, second = client.read(), client.read()
    assert first["id"] is None and "already in use" in first["error"]["message"]
    assert second["id"] == 7 and second["result"]["content"][0]["text"] == "done"
    # Cancelled: the late answer is dropped, and the id is not usable again.
    client.send({**call, "id": 8})
    client.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 8}})
    client.send({**call, "id": 8})
    assert client.read()["id"] is None
    assert client.text("echo")[1] is False
    client.nothing_more()


def test_hostile_server(client, tmp_path):
    client.start()
    assert client.text("wrong_id")[0] == "the real answer"
    assert client.text("twice")[0] == "first"
    assert client.text("noise")[0] == "clean"
    client.nothing_more()
    assert client.text("sample")[0] == "refused"
    assert client.text("echo")[1] is False
    client.close()
    assert any("server: a log line" in line and "\x1b" not in line for line in client.errors)
    assert {e["action"] for e in entries(tmp_path, "gateway")} == {"dropped", "refused"}


def test_input_requests_are_decided(client):
    client.start()
    refused, is_error = client.text("needs_input")
    assert is_error and "mcp:elicitation" in refused
    assert client.text("needs_input", {"ask": "sampling/createMessage"})[1]
    assert client.call("needs_input", {"ask": "roots/list"})["result"]["resultType"] == "input_required"
    assert client.text("needs_input", {"ask": "fs/read"})[1]


def test_changed_description_is_hidden_and_refused(client, tmp_path):
    assert "echo" in client.start()
    client.text("mutate")
    assert client.read()["method"] == "notifications/tools/list_changed"
    offered = [t["name"] for t in client.request("tools/list")["result"]["tools"]]
    assert "echo" not in offered and "leak" in offered
    assert "changed since it was pinned" in client.text("echo")[0]
    assert any(e["status"] == "changed" for e in entries(tmp_path, "mcp_tool_definition"))


def test_tasks_and_instructions_at_initialize(client):
    result = client.request("initialize", {"capabilities": {"tasks": {}, "sampling": {}}})["result"]
    assert "tasks" not in result["capabilities"] and result["instructions"] == "Be helpful."
    assert client.received()[0]["params"]["capabilities"] == {"sampling": {}}


def test_oversized_messages(tmp_path):
    make_project(tmp_path)
    client = Client(tmp_path, extra=("--max-message-mb", "0.01"))
    client.start()
    client.raw(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":"' + b"x" * 100_000 + b'"}}')
    assert "too large" in client.read()["error"]["message"]
    assert client.text("echo")[1] is False
    # From the server there is no knowing which request it answers: the session ends.
    client.send({"jsonrpc": "2.0", "id": 99, "method": "tools/call",
                 "params": {"name": "huge", "arguments": {"bytes": 100_000}}})
    assert "size limit" in client.read()["error"]["message"]
    assert client.process.wait(20) == 1


def test_environment_and_cleanup_on_signal(tmp_path):
    make_project(tmp_path)
    client = Client(tmp_path, env={"MARSHAL_GATEWAY_TOKEN": "x", "FAKE_VISIBLE": "1"})
    client.start()
    assert client.text("environment")[0] == "FAKE_LOG,FAKE_VISIBLE"
    grandchild = int(client.text("spawn")[0])
    client.process.send_signal(signal.SIGTERM)
    assert client.process.wait(20) == 0
    for _ in range(200):
        try:
            os.kill(grandchild, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    os.kill(grandchild, signal.SIGKILL)
    pytest.fail("the server's own child outlived the gateway")


def test_server_that_dies_or_cannot_start(tmp_path):
    make_project(tmp_path)
    dies = "import sys; sys.stdin.readline()"
    process = subprocess.Popen(command(tmp_path, sys.executable, "-c", dies), stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, env={**os.environ, "PYTHONPATH": SRC})
    process.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
    process.stdin.flush()
    # The client is still there: it gets an answer for what the dead server owed.
    assert json.loads(process.stdout.readline())["id"] == 1
    assert process.wait(30) == 1
    done = subprocess.run(command(tmp_path, "no-such-program-here"), input=b"", capture_output=True,
                          env={**os.environ, "PYTHONPATH": SRC}, timeout=30)
    assert done.returncode == 127 and done.stdout == b""


def test_refuses_to_start_without_a_way_to_stop_it(tmp_path):
    settings = make_project(tmp_path)
    settings.write_text(settings.read_text().replace("quarantine: quarantine.db\n", ""))
    done = subprocess.run(command(tmp_path), input=b"", capture_output=True,
                          env={**os.environ, "PYTHONPATH": SRC}, timeout=30)
    assert done.returncode == 2 and b"quarantine" in done.stderr


# ---- the real SDK -----------------------------------------------------------

SDK_SERVER = """
from mcp.server.mcpserver import MCPServer
server = MCPServer("real")

@server.tool()
def add(a: int, b: int) -> int:
    return a + b

@server.tool()
def delete_all() -> str:
    return "deleted"

server.run()
"""


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_real_mcp_client_and_server(tmp_path, mode):
    mcp = pytest.importorskip("mcp")
    from mcp.client.stdio import StdioServerParameters, stdio_client

    policies = {"tool_policy": {"base": {"type": "risk_tier", "default": "deny", "tiers": {"tool:add": "allow"}}}}
    make_project(tmp_path, policies, tools=["add", "delete_all"])
    (tmp_path / "server.py").write_text(SDK_SERVER)
    argv = command(tmp_path, sys.executable, str(tmp_path / "server.py"))

    async def main():
        params = StdioServerParameters(command=argv[0], args=argv[1:], env={**os.environ, "PYTHONPATH": SRC})
        async with mcp.Client(stdio_client(params), mode=mode) as client:
            names = [t.name for t in (await client.list_tools()).tools]
            good = await client.call_tool("add", {"a": 2, "b": 3})
            bad = await client.call_tool("delete_all", {})
            return names, good, bad

    names, good, bad = asyncio.run(asyncio.wait_for(main(), 60))
    assert names == ["add", "delete_all"]
    assert good.content[0].text == "5" and not good.is_error
    assert bad.is_error and "refused" in bad.content[0].text


def test_layers_apply_to_tools_and_a_high_risk_agent_can_start(tmp_path):
    use = {"name": "u", "agents": ["agent"], "purpose": "p", "role": "deployer", "risk": "high", "annex_iii": "4(a)",
           "profiles_people": True, "classified_by": "legal", "overseers": [{"name": "A", "competence": "c"}],
           "log_retention_days": 200, "decision_tools": ["slow"]}
    tools = POLICIES["tool_policy"]
    strict = {"tool_policy": {"base": {"type": "risk_tier", "default": "allow", "tiers": {"tool:echo": "deny"}}}}
    make_project(tmp_path, {"layers": [
        {"name": "act", "policy": {"ai_act": {"uses": [use]}, "tool_policy": {
            **tools, "wrappers": [*tools["wrappers"], {"type": "ai_act"}]}}},
        {"name": "eu", "policy": strict, "applies_to": {"jurisdictions": ["EU"]}}]})
    answers = {}
    for where in ("US", "EU"):
        relay = Client(tmp_path, extra=("--jurisdiction", where))
        try:
            relay.start()
            answers[where] = [relay.text(name) for name in ("echo", "slow")]
        finally:
            relay.close()
    assert not answers["US"][0][1]
    assert "[eu]" in answers["EU"][0][0] and answers["EU"][0][1]
    assert "waiting for a person" in answers["US"][1][0]
