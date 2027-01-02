"""The HTTP decision service, against a real server on an ephemeral port."""

from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from marshal_ai import service as service_module
from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
from marshal_ai.config import PolicyConfigError, load_policies
from marshal_ai.runs import agent_run
from marshal_ai.quarantine import Quarantine
from marshal_ai.service import DecisionService, ServiceClient, load_service_config, mint_token
from marshal_ai.sinks import SQLiteAuditSink
from marshal_ai.state import SQLiteState, StateUnavailable
from marshal_ai.tools import CLIApprovalHandler, DeferToHostApprovalHandler, ToolPolicy

SUPPORT, SUPPORT_DIGEST = mint_token()
HR, HR_DIGEST = mint_token()
SECRET = "made-up-value-" + "do-not-echo"

POLICIES = {
    "tool_policy": {
        "base": {"type": "risk_tier", "tiers": {"low": "allow", "medium": "require_approval", "high": "deny"}},
        "wrappers": [{"type": "jurisdictional_risk_tier", "overrides_by_jurisdiction": {"EU": {"low": "deny"}}}],
    },
    "model_policy": {
        "base": {
            "type": "allowlist",
            "routes": {"chat": [{"model": "hr-model", "requires_attribute": "role:hr"}, {"model": "small"}, {"model": "tiny"}]},
        },
        "wrappers": [
            {"type": "budget", "pricing": {"small": [1.0, 1.0]}, "limit_usd": 1.0, "enforce_estimates": True},
        ],
    },
}
CONFIG = {
    "clients": {
        "support": {"token_sha256": SUPPORT_DIGEST, "agent_prefix": "support/", "attributes": ["role:support"]},
        "hr": {"token_sha256": HR_DIGEST, "agents": ["hr-bot"], "attributes": ["role:hr"], "may_delegate": True},
    },
    "default_tier": "high",
    "tool_tiers": {"search": "low", "refund": "medium"},
    "context_keys": ["jurisdiction"],
}


def make(tmp_path, policies=None, approvals=True, state=None):
    sink = SQLiteAuditSink(tmp_path / "audit.db")
    queue = ApprovalQueue(tmp_path / "approvals.db")
    service = DecisionService(
        load_policies(POLICIES if policies is None else policies, state=state),
        audit_sink=sink,
        approval_handler=QueuedApprovalHandler(queue) if approvals else None,
        **load_service_config(CONFIG),
    )
    return service, sink, queue


@contextlib.contextmanager
def running(service):
    server = service.serve(port=0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.fixture
def live(tmp_path):
    service, sink, queue = make(tmp_path)
    with running(service) as port:
        yield port, sink, queue


def send(port, method, path, body=None, token=SUPPORT, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    all_headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    all_headers.update(headers or {})
    if isinstance(body, dict):
        body = json.dumps(body)
    try:
        conn.request(method, path, body=body, headers=all_headers)
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


def post(port, path, body, token=SUPPORT, headers=None):
    return send(port, "POST", path, body, token, headers)


def raw(port, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.sendall(data)
        conn.shutdown(socket.SHUT_WR)
        chunks = []
        with contextlib.suppress(ConnectionError):
            while chunk := conn.recv(65536):
                chunks.append(chunk)
    return b"".join(chunks)


def call(tool="search", principal="support/s1", **extra):
    return {"principal": principal, "tool": tool, "arguments": {"q": "x"}, **extra}


def authorize(port, body, token=SUPPORT):
    return post(port, "/v1/tools/authorize", body, token)


# ---- endpoints -------------------------------------------------------------


def test_healthz_needs_no_token_and_says_nothing(live):
    assert send(live[0], "GET", "/healthz", token=None) == (200, {"status": "ok"})


def test_authorize_allow_and_deny_are_both_200_and_audited(live):
    port, sink, _ = live
    status, body = authorize(port, call())
    assert (status, body["decision"]) == (200, "allow")
    status, body = authorize(port, call("delete_everything"))  # not in tool_tiers: default_tier
    assert (status, body["decision"]) == (200, "deny")
    assert "'high'" in body["reason"]
    assert [(e.tool_name, e.outcome, e.risk_tier) for e in sink.all_entries()] == [
        ("search", "allow", "low"), ("delete_everything", "deny", "high"),
    ]
    assert all(e.policy_version for e in sink.all_entries())


def test_tool_outcome_is_recorded(live):
    port, sink, _ = live
    report = {"principal": "support/s1", "tool": "search", "success": False, "latency_ms": 12.5, "error": "TimeoutError"}
    assert post(port, "/v1/tools/outcome", report) == (200, {"recorded": True})
    entry = sink.all_entries()[-1]
    assert (entry.success, entry.latency_ms, entry.error) == (False, 12.5, "TimeoutError")


def test_model_resolve_usage_outcome_and_budget(live):
    port, sink, _ = live
    request = {"principal": "support/s1", "logical_name": "chat"}
    status, body = post(port, "/v1/models/resolve", request)
    assert (status, body["decision"], body["model"], body["fallbacks"]) == (200, "allow", "small", ["tiny"])
    big = {**request, "context": {"estimated_prompt_tokens": 500, "max_output_tokens": 5000}}
    assert post(port, "/v1/models/resolve", big)[1]["decision"] == "deny"
    usage = {"principal": "support/s1", "model": "small", "prompt_tokens": 1000, "completion_tokens": 1000}
    assert post(port, "/v1/models/usage", usage) == (200, {"recorded": True})
    status, body = post(port, "/v1/models/resolve", request)
    assert (status, body["decision"], body["fallbacks"]) == (200, "deny", [])
    assert "budget exceeded" in body["reason"]
    report = {"principal": "support/s1", "model": "small", "success": True}
    assert post(port, "/v1/models/outcome", report) == (200, {"recorded": True})
    kinds = [e.to_dict()["kind"] for e in sink.all_entries()]
    assert kinds == ["model_call", "model_call", "model_usage", "model_call", "model_outcome"]


def test_attributes_come_from_the_server_config(live):
    body = post(live[0], "/v1/models/resolve", {"principal": "hr-bot", "logical_name": "chat"}, HR)[1]
    assert body["model"] == "hr-model"


def test_unconfigured_surface_denies(tmp_path):
    service, sink, _ = make(tmp_path, policies={})
    with running(service) as port:
        assert authorize(port, call())[1] == {"decision": "deny", "reason": "no tool_policy configured"}
        body = post(port, "/v1/models/resolve", {"principal": "support/s1", "logical_name": "chat"})[1]
        assert body["decision"] == "deny"
    assert len(sink.all_entries()) == 2


def test_run_id_is_recorded_for_that_request_only(tmp_path):
    service, sink, _ = make(tmp_path)
    headers = {"Authorization": f"Bearer {SUPPORT}"}
    with agent_run(run_id="outer"):
        service.handle("POST", "/v1/tools/authorize", headers, json.dumps(call(run_id="ts-run-1")).encode())
        service.handle("POST", "/v1/tools/authorize", headers, json.dumps(call()).encode())
    assert [(e.run_id, e.parent_run_id) for e in sink.all_entries()] == [("ts-run-1", None), (None, None)]
    with running(service) as port:
        for bad in ("a b", "x" * 129, "", 7, "r\n1"):
            assert authorize(port, call(run_id=bad))[0] == 400


# ---- identity --------------------------------------------------------------


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer nope"},
    {"Authorization": f"Basic {SUPPORT}"},
    {"Authorization": SUPPORT},
    {"Authorization": "Bearer "},
    {"Authorization": f"Bearer {SUPPORT_DIGEST}"},  # the stored digest is not a credential
])
def test_bad_credentials_are_401(live, headers):
    port, sink, _ = live
    status, body = post(port, "/v1/tools/authorize", call(), token=None, headers=headers)
    assert (status, body) == (401, {"error": "missing or unknown bearer token"})
    assert sink.all_entries() == []


@pytest.mark.parametrize("token,principal", [
    (SUPPORT, "hr-bot"), (SUPPORT, "support"), (SUPPORT, "support/"), (SUPPORT, "support-admin/x"),
    (SUPPORT, "SUPPORT/s1"), (HR, "support/s1"), (HR, "hr-bot2"),
])
def test_cannot_act_as_another_principal(live, token, principal):
    port, sink, _ = live
    assert authorize(port, call(principal=principal), token)[0] == 403
    assert sink.all_entries() == []


@pytest.mark.parametrize("extra", [
    {"attributes": ["role:hr"]},
    {"principal": {"id": "support/s1", "attributes": ["role:hr"]}},
    {"risk_tier": "low"},
    {"context": {"mcp_annotations": {}}},
    {"context": {"max_retention_days": 9999}},  # not declared in context_keys
    {"context": {"jurisdiction": ["EU"]}},
    {"context": {"jurisdiction": None}},
    {"context": []},
    {"principal": 5},
    {"principal": "support/\x1b[2J"},
    {"tool": ""},
    {"arguments": []},
])
def test_smuggling_is_400_and_decides_nothing(live, extra):
    port, sink, _ = live
    assert authorize(port, {**call("delete"), **extra})[0] == 400
    assert sink.all_entries() == []


def test_declared_context_reaches_the_policy(live):
    assert authorize(live[0], call(context={"jurisdiction": "EU"}))[1]["decision"] == "deny"


def test_delegation_needs_permission_and_grants_no_attributes(live):
    port, sink, _ = live
    assert authorize(port, call(on_behalf_of=["alice"]))[0] == 403
    body = {"principal": "hr-bot", "tool": "search", "arguments": {}, "on_behalf_of": ["alice", "bob"]}
    assert authorize(port, body, HR)[1]["decision"] == "allow"
    assert sink.all_entries()[-1].on_behalf_of == ["alice", "bob"]
    for bad in ("alice", [{"id": "alice", "attributes": ["role:hr"]}], [""], ["a"] * 9):
        assert authorize(port, {**body, "on_behalf_of": bad}, HR)[0] == 400


def test_delegated_subjects_have_no_attributes(tmp_path):
    seen = []

    class Spy(ToolPolicy):
        def evaluate(self, request):
            seen.extend(request.principal.hops())
            raise RuntimeError(SECRET)

    service, _, _ = make(tmp_path)
    service._tool_policy = Spy()
    with running(service) as port:
        body = {"principal": "hr-bot", "tool": "search", "arguments": {}, "on_behalf_of": ["alice"]}
        answer = authorize(port, body, HR)[1]
    assert answer["decision"] == "deny" and SECRET not in answer["reason"]
    assert [(p.id, set(p.attributes)) for p in seen] == [("hr-bot", {"role:hr"}), ("alice", set())]


@pytest.mark.parametrize("field,value", [
    ("prompt_tokens", -100000), ("completion_tokens", -1), ("prompt_tokens", 1.5),
    ("prompt_tokens", True), ("prompt_tokens", 10**12),
])
def test_usage_cannot_pay_the_budget_back(live, field, value):
    port, sink, _ = live
    usage = {"principal": "support/s1", "model": "small", "prompt_tokens": 1, "completion_tokens": 1, field: value}
    assert post(port, "/v1/models/usage", usage)[0] == 400
    assert sink.all_entries() == []


@pytest.mark.parametrize("report", [
    {"success": "yes"}, {"success": True, "latency_ms": -1}, {"success": True, "latency_ms": "1"},
    {"success": False, "error": "could not charge card 4111 1111"}, {"success": False, "error": "x" * 200},
])
def test_outcome_reports_are_validated(live, report):
    port, sink, _ = live
    assert post(port, "/v1/tools/outcome", {"principal": "support/s1", "tool": "search", **report})[0] == 400
    assert sink.all_entries() == []


def test_browser_origin_is_refused(live):
    port, sink, _ = live
    for origin in ("http://evil.example", "null", f"http://127.0.0.1:{port}"):
        assert post(port, "/v1/tools/authorize", call(), headers={"Origin": origin})[0] == 403
    assert send(port, "GET", "/healthz", headers={"origin": "http://evil.example"})[0] == 403
    assert sink.all_entries() == []


def test_routes_and_methods_are_an_allowlist(live):
    port = live[0]
    assert send(port, "GET", "/v1/tools/authorize")[0] == 405
    assert post(port, "/healthz", {})[0] == 405
    for method in ("PUT", "DELETE", "OPTIONS", "PATCH"):
        assert send(port, method, "/v1/tools/authorize")[0] == 405
    for path in ("/", "/v1/tools/authorize/", "/v1/tools/authorize?x=1", "/v1/../healthz"):
        assert post(port, path, call())[0] == 404


# ---- bodies ----------------------------------------------------------------


def request_bytes(body: bytes, *headers: str, length: "str | None" = "auto") -> bytes:
    lines = ["POST /v1/tools/authorize HTTP/1.1", "Host: localhost", f"Authorization: Bearer {SUPPORT}", *headers]
    if length is not None:
        lines.append(f"Content-Length: {len(body) if length == 'auto' else length}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def status_of(response: bytes) -> int:
    return int(response.split()[1])


GOOD = json.dumps(call()).encode()


@pytest.mark.parametrize("data,status", [
    (request_bytes(GOOD, length=None), 411),
    (request_bytes(GOOD, length="-1"), 400),
    (request_bytes(GOOD, length="abc"), 400),
    (request_bytes(GOOD, length="1e3"), 400),
    (request_bytes(GOOD, f"Content-Length: {len(GOOD)}"), 400),  # repeated
    (request_bytes(GOOD, length="999999999"), 413),
    (request_bytes(GOOD, length=str(len(GOOD) + 10)), 400),  # short
    (request_bytes(GOOD, length="10"), 400),  # reads no more than declared
    (request_bytes(b"0\r\n\r\n", "Transfer-Encoding: chunked", length=None), 400),
    (request_bytes(GOOD, "Transfer-Encoding: chunked"), 400),
    (request_bytes(GOOD, f"Authorization: Bearer {HR}"), 400),
])
def test_framing(live, data, status):
    port, sink, _ = live
    assert status_of(raw(port, data)) == status
    assert sink.all_entries() == []


def test_oversized_body_is_413_and_the_client_hears_it(live):
    assert post(live[0], "/v1/tools/authorize", b"x" * (service_module.MAX_BODY_BYTES + 1))[0] == 413
    assert authorize(live[0], call())[0] == 200


@pytest.mark.parametrize("body", [
    b"", b"{", b"[]", b"1", b'"x"', b"null", b"\xff\xfe",
    b'{"principal":"support/s1","principal":"hr-bot"}',
    b'{"principal":"support/s1","tool":"search","arguments":{"a":1,"a":2}}',
    b'{"principal":"support/s1","tool":"search","arguments":{"a":NaN}}',
    b'{"principal":"support/s1","tool":"search","arguments":{"a":-Infinity}}',
    b'{"principal":"support/s1","tool":"search","arguments":{"a":1e999}}',
    b'{"principal":"support/s1","tool":"search","arguments":{"a":"\\ud800"}}',
    b'{"principal":"support/s1","tool":"search","arguments":{"a":' + b"9" * 6000 + b"}}",
    b'{"a":' * 50 + b"1" + b"}" * 50,
    b"[" * 100_000,
])
def test_malformed_json_is_400(live, body):
    port, sink, _ = live
    assert post(port, "/v1/tools/authorize", body)[0] == 400
    assert sink.all_entries() == []


def test_slow_client_is_cut_off_by_a_total_deadline(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "REQUEST_TIMEOUT_SECONDS", 0.5)
    service, _, _ = make(tmp_path)
    with running(service) as port, socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        started = time.monotonic()
        closed = False
        conn.sendall(b"POST /v1/tools/authorize HTTP/1.1\r\n")
        conn.settimeout(0.1)  # drips well inside any per-read timeout
        while not closed and time.monotonic() - started < 4:
            try:
                conn.sendall(b"X")
                closed = conn.recv(1) == b""
            except TimeoutError:
                continue
            except OSError:
                closed = True
        assert closed and time.monotonic() - started < 3


def closed_by_server(conn, within):
    conn.settimeout(within)
    try:
        return conn.recv(1) == b""
    except ConnectionError:
        return True
    except TimeoutError:
        return False


@contextlib.contextmanager
def idle_sockets(port, count):
    held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(count)]
    try:
        yield held
    finally:
        for conn in held:
            conn.close()


def test_idle_connections_without_a_token_shut_nobody_out(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "HEADER_TIMEOUT_SECONDS", 30.0)  # the budget alone has to do it
    service, _, _ = make(tmp_path)
    with running(service) as port, idle_sockets(port, 200) as held:
        for _ in range(5):
            assert send(port, "GET", "/healthz", token=None)[0] == 200
            assert authorize(port, call())[1]["decision"] == "allow"
        # The oldest made way; no more than one address's share is still open.
        assert closed_by_server(held[0], 2) and not closed_by_server(held[-1], 0.2)


def test_the_whole_budget_closes_the_oldest_first(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "MAX_PENDING", 2)
    monkeypatch.setattr(service_module, "HEADER_TIMEOUT_SECONDS", 30.0)
    service, _, _ = make(tmp_path)
    with running(service) as port, idle_sockets(port, 3) as held:
        assert closed_by_server(held[0], 2) and not closed_by_server(held[2], 0.2)


def test_headers_have_a_short_deadline_and_an_authenticated_body_does_not(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "HEADER_TIMEOUT_SECONDS", 0.3)
    service, _, _ = make(tmp_path)
    with running(service) as port:
        with idle_sockets(port, 1) as (idle,):
            assert closed_by_server(idle, 3)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall(request_bytes(GOOD)[: -len(GOOD)])
            time.sleep(0.8)
            conn.sendall(GOOD)
            assert status_of(conn.recv(65536)) == 200


def test_authenticated_requests_are_bounded_and_health_is_not_one(tmp_path, monkeypatch):
    monkeypatch.setattr(service_module, "MAX_CONNECTIONS", 1)
    service, _, _ = make(tmp_path)
    with running(service) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as busy:
            busy.sendall(request_bytes(GOOD)[: -len(GOOD)])  # holds the one slot, body still to come
            time.sleep(0.2)
            assert authorize(port, call())[0] == 503
            assert send(port, "GET", "/healthz")[0] == 200
        time.sleep(0.2)
        assert authorize(port, call())[0] == 200


# ---- errors leak nothing ---------------------------------------------------


def test_internal_errors_and_refusals_echo_nothing(tmp_path, caplog, capfd):
    service, sink, _ = make(tmp_path)
    body = call(arguments={"card": SECRET})
    with running(service) as port:
        answers = [
            post(port, "/v1/tools/authorize", {**body, SECRET: 1}),
            post(port, "/v1/tools/authorize", {**body, "principal": SECRET}),
            post(port, "/v1/tools/authorize", body, token=SECRET),
            post(port, f"/{SECRET}", body),
            post(port, "/v1/tools/authorize", f'{{"{SECRET}"'),
        ]

        def broken(entry):
            raise OSError(f"disk full while writing {SECRET}")

        sink.write = broken
        answers.append(post(port, "/v1/tools/authorize", body))
        assert answers[-1] == (500, {"error": "internal"})
        garbage = raw(port, f"{SECRET} / HTTP/1.1\r\n\r\n".encode()) + raw(port, f"GET /{SECRET}\r\n\r\n".encode())
    assert [status for status, _ in answers] == [400, 403, 401, 404, 400, 500]
    captured = capfd.readouterr()
    for text in (json.dumps(answers), garbage.decode(), captured.out, captured.err, caplog.text):
        assert SECRET not in text and SUPPORT not in text and "Traceback" not in text


def test_state_store_down_is_a_denial(tmp_path):
    class Down(ToolPolicy):
        def evaluate(self, request):
            raise StateUnavailable("OperationalError")

    service, _, _ = make(tmp_path)
    service._tool_policy = Down()
    with running(service) as port:
        assert authorize(port, call())[1]["decision"] == "deny"


# ---- approvals -------------------------------------------------------------


def test_approval_round_trip_releases_exactly_once(live):
    port, sink, queue = live
    body = call("refund", arguments={"order": "42", "amount": 500})
    first = authorize(port, body)[1]
    assert first["decision"] == "pending"
    assert authorize(port, body)[1]["approval_id"] == first["approval_id"]
    queue.approve(first["approval_id"], approver="maria")
    other = call("refund", arguments={"order": "42", "amount": 5000})
    assert authorize(port, other)[1]["decision"] == "pending"
    assert authorize(port, call("refund", "support/s2", arguments=body["arguments"]))[1]["decision"] == "pending"
    assert authorize(port, body)[1]["decision"] == "allow"
    assert authorize(port, body)[1]["decision"] == "pending"
    approved = [e for e in sink.all_entries() if e.outcome == "approved"]
    assert [e.approved_by for e in approved] == ["maria"]


def test_declined_approval_is_a_denial(live):
    port, _, queue = live
    pending = authorize(port, call("refund"))[1]
    queue.decline(pending["approval_id"], approver="maria")
    assert authorize(port, call("refund"))[1]["decision"] == "deny"


def test_without_a_queue_approval_is_denied(tmp_path):
    service, sink, _ = make(tmp_path, approvals=False)
    with running(service) as port:
        assert authorize(port, call("refund"))[1] == {"decision": "deny", "reason": "approval declined"}
    assert sink.all_entries()[-1].outcome == "declined"


@pytest.mark.parametrize("handler", [CLIApprovalHandler(), DeferToHostApprovalHandler()])
def test_interactive_handlers_are_refused(tmp_path, handler):
    with pytest.raises(ValueError):
        DecisionService(load_policies(POLICIES), {}, None, handler, default_tier="high")


# ---- limits ----------------------------------------------------------------

LIMITED = {
    "tool_policy": {
        "base": {"type": "allow_all"},
        "wrappers": [{"type": "rate_limit", "max_calls": 7, "window_seconds": 3600}],
    }
}


def test_concurrent_requests_get_exactly_n_allows(tmp_path):
    service, sink, _ = make(tmp_path, policies=LIMITED, state=SQLiteState(tmp_path / "state.db"))
    with running(service) as port, concurrent.futures.ThreadPoolExecutor(30) as pool:
        answers = list(pool.map(lambda _: authorize(port, call()), range(30)))
    assert [status for status, _ in answers] == [200] * 30
    assert sum(body["decision"] == "allow" for _, body in answers) == 7
    assert len(sink.all_entries()) == 30
    assert sink.verify().ok


def test_limits_and_audit_survive_a_restart(tmp_path):
    for expected in (["allow"] * 7, ["deny"]):
        state = SQLiteState(tmp_path / "state.db")
        service, sink, _ = make(tmp_path, policies=LIMITED, state=state)
        with running(service) as port:
            assert [authorize(port, call())[1]["decision"] for _ in expected] == expected
    assert len(sink.all_entries()) == 8 and sink.verify().ok


# ---- configuration and binding ---------------------------------------------


@pytest.mark.parametrize("change,path", [
    ({"surprise": 1}, "service config"),
    ({"clients": {}}, "at least one client"),
    ({"default_tier": None}, "default_tier"),
    ({"tool_tiers": {"x": 1}}, "tool_tiers.x"),
    ({"context_keys": "jurisdiction"}, "context_keys"),
    ({"clients": {"a": {"token_sha256": SUPPORT_DIGEST, "agents": ["x"], "admin": True}}}, "clients.a"),
    ({"clients": {"a": {"token_sha256": SUPPORT, "agents": ["x"]}}}, "clients.a"),
    ({"clients": {"a": {"token_sha256": SUPPORT_DIGEST}}}, "clients.a"),
    ({"clients": {"a": {"token_sha256": SUPPORT_DIGEST, "agents": ["x"], "agent_prefix": "p/"}}}, "clients.a"),
    ({"clients": {"a": {"token_sha256": SUPPORT_DIGEST, "agent_prefix": "p"}}}, "clients.a"),
    ({"clients": {"a": {"token_sha256": SUPPORT_DIGEST, "agents": "hr-bot"}}}, "clients.a.agents"),
    ({"clients": {"a": {"token_sha256": SUPPORT_DIGEST, "agents": ["x"], "may_delegate": "no"}}}, "clients.a"),
    ({"clients": {n: {"token_sha256": SUPPORT_DIGEST, "agents": [n]} for n in "ab"}}, "share a token"),
])
def test_config_errors_name_the_path(change, path):
    with pytest.raises(PolicyConfigError, match=path):
        load_service_config({**CONFIG, **change})


def test_mint_token_digest():
    token, digest = mint_token()
    assert digest == hashlib.sha256(token.encode()).hexdigest() and len(token) >= 40


@pytest.mark.parametrize("host", ["0.0.0.0", "", "::", "192.0.2.1"])
def test_non_loopback_needs_allow_remote(tmp_path, host):
    service, _, _ = make(tmp_path)
    with pytest.raises(ValueError, match="allow_remote"):
        service.serve(host, 0)


def test_allow_remote_binds(tmp_path):
    service, _, _ = make(tmp_path)
    service.serve("0.0.0.0", 0, allow_remote=True).server_close()


# ---- CLI -------------------------------------------------------------------

SRC = str(Path(__file__).resolve().parents[1] / "src")
ENV = {**os.environ, "PYTHONPATH": SRC}
CLI = [sys.executable, "-m", "marshal_ai.cli"]


def write_configs(tmp_path):
    (tmp_path / "policies.json").write_text(json.dumps(POLICIES))
    (tmp_path / "service.json").write_text(json.dumps(CONFIG))
    return [str(tmp_path / "policies.json"), "--clients", str(tmp_path / "service.json"),
            "--audit", str(tmp_path / "audit.db"), "--port", "0"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_cli_serves_and_shuts_down_cleanly(tmp_path, signum):
    args = [*write_configs(tmp_path), "--state", str(tmp_path / "state.db"), "--approvals", str(tmp_path / "apr.db"),
            "--quarantine", str(tmp_path / "q.db")]
    process = subprocess.Popen([*CLI, "serve", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ENV)
    try:
        line = process.stdout.readline()
        assert line.startswith("marshal decision service listening on http://127.0.0.1:")
        port = int(line.rsplit(":", 1)[1])
        assert authorize(port, call())[1]["decision"] == "allow"
        assert authorize(port, call("refund"))[1]["decision"] == "pending"
        quarantine = Quarantine(tmp_path / "q.db")  # as `defend --contain` does, from its own process
        quarantine.quarantine("agent", call()["principal"], reason="INC-1", by="oncall")
        assert authorize(port, call())[1] == {"decision": "deny", "reason": "agent is quarantined: INC-1"}
        quarantine.close()
        process.send_signal(signum)
        out, err = process.communicate(timeout=20)
    finally:
        process.kill()
    assert (process.returncode, out, err) == (0, "", "")


def test_cli_refuses_remote_bind_and_bad_config(tmp_path):
    args = write_configs(tmp_path)
    result = subprocess.run([*CLI, "serve", *args, "--host", "0.0.0.0"], capture_output=True, text=True, env=ENV, timeout=30)
    assert result.returncode == 1 and "allow_remote" in result.stderr and "Traceback" not in result.stderr
    (tmp_path / "service.json").write_text("{}")
    result = subprocess.run([*CLI, "serve", *args], capture_output=True, text=True, env=ENV, timeout=30)
    assert result.returncode == 1 and "clients" in result.stderr and "Traceback" not in result.stderr


def test_cli_serve_token():
    result = subprocess.run([*CLI, "serve-token"], capture_output=True, text=True, env=ENV, timeout=30)
    token, digest = (line.rsplit(" ", 1)[1] for line in result.stdout.splitlines())
    assert hashlib.sha256(token.encode()).hexdigest() == digest
    ServiceClient(token_sha256=digest, agents={"a"})
