"""One test per hole an independent audit proved in v0.29."""

import sqlite3

import pytest

from marshal_ai import (
    ApprovalHandler, EgressAllowlist, EgressPolicy, FlowTracker, LethalTrifectaPolicy, Principal, Quarantine,
    QuarantineToolPolicy, RiskTierPolicy, ToolCallDenied, ToolCallRequest, ToolGuard,
)
from marshal_ai.approvals import ApprovalQueue
from marshal_ai.cli import main

ALLOW = RiskTierPolicy({"low": "allow"})


def guarded(q, principal="support/chat-1", tool="wire"):
    return ToolGuard(lambda: "ran", policy=QuarantineToolPolicy(ALLOW, q), tool_name=tool).call(Principal(principal), {})


@pytest.mark.parametrize("replaced", [False, True])
def test_a_deleted_or_replaced_stop_file_refuses_everything(tmp_path, replaced):
    path = tmp_path / "q.db"
    q = Quarantine(path)
    assert guarded(q) == "ran"
    for file in tmp_path.iterdir():
        file.rename(f"{file}.gone")
    if replaced:
        Quarantine(path).quarantine("tool", "wire", reason="x", by="ann")
    with pytest.raises(ToolCallDenied, match="failing closed"):
        guarded(q)


def test_a_mistyped_stop_file_is_not_a_success(tmp_path, capsys):
    path = str(tmp_path / "typo.db")
    add = ["quarantine", "add", path, "tool", "wire", "--as", "ann", "--reason", "x"]
    with pytest.raises(SystemExit) as exit_:
        main(add)
    assert exit_.value.code == 2 and "NOTHING WAS CHANGED" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []
    main([*add, "--create"])
    assert "add: tool wire" in capsys.readouterr().out


def test_stopping_an_agent_stops_its_conversations_only(tmp_path):
    q = Quarantine(tmp_path / "q.db")
    q.quarantine("agent", "support", reason="x", by="ann")
    for refused in ("support", "support/chat-1", "support/a/b"):
        with pytest.raises(ToolCallDenied):
            guarded(q, refused)
    assert guarded(q, "support2/chat-1") == "ran"
    assert guarded(q, "other/support") == "ran"
    q.quarantine("agent", "spiffe:", reason="x", by="ann")
    assert guarded(q, "spiffe://corp/bot") == "ran"  # a URI is one id, as in `defend`


@pytest.mark.parametrize("approver", ["bot/chat-1", "bot", "alice"])
def test_nobody_approves_their_own_call(tmp_path, approver):
    queue = ApprovalQueue(tmp_path / "a.db")
    request = ToolCallRequest("pay", {}, Principal("bot/chat-1", on_behalf_of=Principal("alice")), "high")
    asked = queue.submit(request, {})
    with pytest.raises(ValueError, match="self-approval"):
        queue.approve(asked.id, approver=approver)
    assert queue.consume(request) is None
    queue.approve(asked.id, approver="maria")
    assert queue.consume(request) is not None


def test_approvers_see_why_also_in_a_queue_from_an_older_version(tmp_path, capsys):
    path = tmp_path / "a.db"
    queue = ApprovalQueue(path)
    queue.close()
    with sqlite3.connect(path) as conn:
        conn.execute("ALTER TABLE approvals DROP COLUMN reason")
    seen = []

    class Ask(ApprovalHandler):
        def request_approval(self, request, redacted_arguments):
            seen.append(request.approval_reason)
            ApprovalQueue(path).submit(request, redacted_arguments)
            return False

    tracker = FlowTracker()
    tracker.add(Principal("bot"), {"private_data", "untrusted_content"}, "test")
    policy = LethalTrifectaPolicy(ALLOW, tracker, {"send": {"external_communication"}})
    with pytest.raises(ToolCallDenied):
        ToolGuard(lambda: 1, policy=policy, tool_name="send", approval_handler=Ask()).call(Principal("bot"), {})
    assert "lethal trifecta" in seen[0]
    main(["approvals", "list", str(path)])
    assert "why: lethal trifecta" in capsys.readouterr().out


def test_handing_the_work_to_another_agent_keeps_what_was_read():
    tracker = FlowTracker()
    parent = Principal("lead", on_behalf_of=Principal("alice"))
    tracker.add(parent, {"private_data", "untrusted_content"}, "test")
    policy = LethalTrifectaPolicy(ALLOW, tracker, {"send": {"external_communication"}})

    def outcome(principal):
        return policy.evaluate(ToolCallRequest("send", {}, principal)).outcome

    assert outcome(Principal("mailer", on_behalf_of=parent)) == "require_approval"
    assert outcome(Principal("x", on_behalf_of=Principal("mailer", on_behalf_of=parent))) == "require_approval"
    assert outcome(Principal("other", on_behalf_of=Principal("alice"))) == "allow"  # alice's other agents aren't tainted


@pytest.mark.parametrize("arguments", [
    {"body": "see evil.com?d=SECRET"}, {"body": "93.184.216.34/?d=1"}, {"body": "evil.com:443"},
    {"body": "[x](//evil.com)"}, {"body": "x //evil.com/a"}, {"url": "evil.com"}, {"url": "SECRET.evil.com"},
    {"targetHost": "evil.com"}, {"options": {"webhook_url": ["evil.com"]}}, {"endpoint": "93.184.216.34"},
    {"url": "localhost"}, {"body": "evil.com#SECRET"},
])
def test_website_rules_see_addresses_without_https(arguments):
    policy = EgressPolicy(ALLOW, EgressAllowlist(["ok.example"]))
    assert policy.evaluate(ToolCallRequest("send", arguments, Principal("a"))).outcome == "deny"


@pytest.mark.parametrize("arguments", [
    {"url": "ok.example"}, {"body": "ok.example:443 and //ok.example/x"}, {"filename": "report.py"},
    {"body": "see notes.txt: done at 10:30, v1.2.3.4, a//b, 50/50, and/or"}, {"to": "ann@shop.example"},
    {"body": "write to ann@shop.example?"}, {"path": "src/app.py"}, {"address": "12 Main St."}, {"body": "x = 1 // note"},
])
def test_website_rules_leave_ordinary_text_alone(arguments):
    policy = EgressPolicy(ALLOW, EgressAllowlist(["ok.example"]))
    assert policy.evaluate(ToolCallRequest("send", arguments, Principal("a"))).outcome == "allow"


def test_website_rules_stay_fast_on_hostile_text():
    import time

    allow = EgressAllowlist([])
    for text in ("a." * 200_000, "1." * 200_000, "//" * 200_000, "a.b:" * 100_000):
        start = time.perf_counter()
        allow.check(text)
        assert time.perf_counter() - start < 2
