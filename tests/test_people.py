"""Who may approve what, and the request limit per connected app, over real HTTP."""

from __future__ import annotations

import sys

import pytest

from marshal_ai import cli
from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
from marshal_ai.config import PolicyConfigError, load_policies
from marshal_ai.people import ApprovalsClient
from marshal_ai.service import DecisionService, load_service_config, mint_token
from marshal_ai.sinks import SQLiteAuditSink
from test_service import post, running

AGENT, AGENT_SHA = mint_token()
MARIA, MARIA_SHA = mint_token()
AUDITOR, AUDITOR_SHA = mint_token()
RULES = {"tool_policy": {"base": {"type": "risk_tier", "tiers": {"medium": "require_approval", "low": "allow"}}}}


def config(**changes):
    return {
        "clients": {"app": {"token_sha256": AGENT_SHA, "agent_prefix": "app/", "may_delegate": True}},
        "default_tier": "medium", "tool_tiers": {"search": "low"},
        "roles": {"payments": {"approve": ["refund"]}, "auditor": {"view": ["*"]}},
        "people": {"maria": {"token_sha256": MARIA_SHA, "roles": ["payments"]},
                   "omar": {"token_sha256": AUDITOR_SHA, "roles": ["auditor"]}},
        **changes,
    }


def build(tmp_path, **changes):
    queue = ApprovalQueue(tmp_path / "approvals.db")
    return DecisionService(load_policies(RULES), audit_sink=SQLiteAuditSink(tmp_path / "audit.db"),
                           approval_handler=QueuedApprovalHandler(queue), **load_service_config(config(**changes)))


@pytest.fixture
def port(tmp_path):
    with running(build(tmp_path)) as port:
        yield port


def ask(port, tool, **extra):
    return post(port, "/v1/tools/authorize",
                {"principal": "app/1", "tool": tool, "arguments": {"id": 1}, **extra}, AGENT)


def decide(port, approval_id, token, decision="approve"):
    return post(port, "/v1/approvals/decide", {"approval_id": approval_id, "decision": decision}, token)


def test_a_role_decides_its_own_tools_and_sees_no_others(port):
    refund, delete = ask(port, "refund")[1]["approval_id"], ask(port, "delete")[1]["approval_id"]
    status, listed = post(port, "/v1/approvals/list", {}, MARIA)
    assert status == 200 and [x["tool"] for x in listed["approvals"]] == ["refund"]
    assert decide(port, delete, MARIA)[0] == 404
    assert decide(port, refund, MARIA) == (200, {"approval_id": refund, "status": "approved"})
    assert ask(port, "refund")[1]["decision"] == "allow"
    assert ask(port, "delete")[1]["decision"] == "pending"
    assert decide(port, refund, MARIA)[0] == 409


def test_a_viewer_sees_everything_and_decides_nothing(port):
    refund = ask(port, "refund")[1]["approval_id"]
    listed = post(port, "/v1/approvals/list", {}, AUDITOR)[1]["approvals"]
    assert [x["may_decide"] for x in listed] == [False]
    for decision in ("approve", "decline"):
        assert decide(port, refund, AUDITOR, decision)[0] == 403
    assert ask(port, "refund")[1]["decision"] == "pending"


def test_agents_cannot_approve_and_people_cannot_act_as_agents(port):
    refund = ask(port, "refund")[1]["approval_id"]
    assert decide(port, refund, AGENT)[0] == 403
    assert post(port, "/v1/approvals/list", {}, AGENT)[0] == 403
    assert post(port, "/v1/approvals/list", {}, "nonsense")[0] == 401
    assert post(port, "/v1/tools/authorize", {"principal": "app/1", "tool": "search", "arguments": {}}, MARIA)[0] == 403


def test_nobody_approves_a_call_made_for_them(port):
    asked = ask(port, "refund", on_behalf_of=["maria"])[1]["approval_id"]
    assert decide(port, asked, MARIA)[0] == 403
    assert ask(port, "refund", on_behalf_of=["maria"])[1]["decision"] == "pending"


@pytest.mark.parametrize("changes, message", [
    ({"people": {"maria": {"token_sha256": MARIA_SHA, "roles": ["boss"]}}}, "no role 'boss'"),
    ({"people": {"maria": {"token_sha256": MARIA_SHA, "roles": []}}}, "at least one"),
    ({"people": {"maria": {"token_sha256": "x", "roles": ["payments"]}}}, "SHA-256"),
    ({"roles": {"payments": {"approve": "*"}}}, "list of names"),
    ({"roles": {"payments": {"aprove": ["*"]}}}, "takes approve and view"),
    ({"roles": {"payments": {}}}, "needs approve or view"),
])
def test_a_wrong_roster_is_refused(changes, message):
    with pytest.raises(PolicyConfigError, match=message):
        load_service_config(config(**changes))


def test_a_shared_token_or_a_missing_queue_is_refused(tmp_path):
    with pytest.raises(ValueError, match="token of their own"):
        build(tmp_path, people={"maria": {"token_sha256": AGENT_SHA, "roles": ["payments"]}})
    with pytest.raises(ValueError, match="approval queue"):
        DecisionService(load_policies(RULES), audit_sink=SQLiteAuditSink(tmp_path / "a.db"),
                        **load_service_config(config()))


def test_a_busy_app_is_slowed_but_its_reports_are_kept(tmp_path):
    busy = {"app": {"token_sha256": AGENT_SHA, "agent_prefix": "app/", "requests_per_minute": 12}}
    with running(build(tmp_path, clients=busy)) as port:
        codes = [ask(port, "search")[0] for _ in range(5)]
        assert codes[:2] == [200, 200] and codes[-1] == 429
        report = {"principal": "app/1", "tool": "search", "success": True}
        assert post(port, "/v1/tools/outcome", report, AGENT)[0] == 200
        assert post(port, "/v1/approvals/list", {}, MARIA)[0] == 200  # others are not affected


@pytest.mark.parametrize("rate", [0, -1, 1.5, True, "9"])
def test_the_limit_must_be_a_whole_number(rate):
    with pytest.raises(PolicyConfigError, match="requests_per_minute"):
        load_service_config(config(clients={
            "app": {"token_sha256": AGENT_SHA, "agents": ["a"], "requests_per_minute": rate}}))


def test_approving_from_the_command_line(port, monkeypatch, capsys):
    refund = ask(port, "refund")[1]["approval_id"]
    url = f"http://127.0.0.1:{port}"

    def run(*args):
        monkeypatch.setattr(sys, "argv", ["marshal-ai", "approvals", *args])
        cli.main()
        return capsys.readouterr().out

    monkeypatch.setenv("MARSHAL_APPROVER_TOKEN", AUDITOR)
    assert "view only" in run("list", url)
    with pytest.raises(SystemExit, match="none of your roles"):
        run("approve", url, refund)
    monkeypatch.setenv("MARSHAL_APPROVER_TOKEN", MARIA)
    with pytest.raises(SystemExit, match="knows you by your token"):
        run("approve", url, refund, "--as", "someone-else")
    assert f"{refund} approved" in run("approve", url, refund)


@pytest.mark.parametrize("url", ["http://marshal.example", "ftp://127.0.0.1", "https://a:b@marshal.example", "https://x/?q=1"])
def test_the_token_is_never_sent_somewhere_unsafe(url):
    with pytest.raises(ValueError):
        ApprovalsClient(url, "token")
