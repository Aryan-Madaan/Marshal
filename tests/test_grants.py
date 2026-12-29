import asyncio
import json
import multiprocessing
import os
import threading

import pytest

from marshal_ai import (
    AllowAllTools,
    AutoApprove,
    FlowTracker,
    InMemoryAuditSink,
    JSONLAuditSink,
    LethalTrifectaPolicy,
    Principal,
    RiskTierPolicy,
    ToolCallDenied,
    ToolCallRequest,
    ToolDecision,
    ToolGuard,
    ToolPolicy,
)
from marshal_ai.alerts import AlertEntry
from marshal_ai.cli import main
from marshal_ai.grants import GrantApprovalHandler, GrantEntry, Grants
from marshal_ai.privacy import PseudonymizingAuditSink
from marshal_ai.quarantine import Quarantine
from marshal_ai.tools import ApprovalHandler, ApprovalPending, ToolCallEntry

AGENT = Principal("support-agent")


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


class Fallback(ApprovalHandler):
    identity = "human"

    def __init__(self, answer=False):
        self.answer = answer
        self.calls = 0

    def request_approval(self, request, redacted_arguments):
        self.calls += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def approved_by(self, request):
        return "maria"


def issue(grants, **overrides):
    kwargs = dict(agent="support-agent", tool="refund", by="oncall@co", reason="backlog",
                  expires_in_seconds=7200, max_uses=20, constraints={"amount": {"max": 50}})
    kwargs.update(overrides)
    return grants.issue(**kwargs)


def request(arguments=None, principal=AGENT, tool="refund"):
    return ToolCallRequest(tool, {"amount": 10} if arguments is None else arguments, principal)


@pytest.fixture
def grants(tmp_path):
    store = Grants(tmp_path / "grants.db")
    yield store
    store.close()


# --- issuing -----------------------------------------------------------------


@pytest.mark.parametrize("bad", [
    {"agent": ""}, {"tool": " "}, {"by": ""}, {"reason": ""}, {"agent": "*"}, {"tool": "refund*"},
    {"expires_in_seconds": 0}, {"expires_in_seconds": 86401}, {"expires_in_seconds": float("nan")},
    {"expires_in_seconds": float("inf")}, {"expires_in_seconds": None},
    {"max_uses": 0}, {"max_uses": -1}, {"max_uses": None}, {"max_uses": True}, {"max_uses": 1.5},
    {"constraints": None}, {"constraints": {}}, {"any_arguments": True},
    {"constraints": {"amount": {}}}, {"constraints": {"amount": {"lt": 5}}},
    {"constraints": {"amount": {"max": "50"}}}, {"constraints": {"amount": {"max": float("nan")}}},
    {"constraints": {"amount": {"max": True}}}, {"constraints": {"amount": {"any": False}}},
    {"constraints": {"amount": {"one_of": []}}}, {"constraints": {"amount": {"equals": [1]}}},
    {"mcp_server": ""}, {"mcp_server": "*"}, {"on_behalf_of": "alice"}, {"on_behalf_of": ["alice"], "any_subject": True},
])
def test_issue_rejects_unbounded_or_malformed_grants(grants, bad):
    with pytest.raises(ValueError):
        issue(grants, **bad)
    assert grants.active() == [] and grants.history() == []


@pytest.mark.parametrize("bad", [
    {"by": "support-agent"}, {"by": " Support-Agent "}, {"by": "alice", "on_behalf_of": ["bot", "alice"]},
])
def test_no_self_approval_at_issue(grants, bad):
    with pytest.raises(ValueError, match="self-approval"):
        issue(grants, **bad)


def test_hard_maximum_expiry_is_configurable(tmp_path):
    store = Grants(tmp_path / "g.db", max_expires_in_seconds=60)
    with pytest.raises(ValueError):
        issue(store, expires_in_seconds=61)
    issue(store, expires_in_seconds=60)


def test_callers_dict_cannot_widen_an_issued_grant(grants):
    constraints = {"amount": {"max": 50}}
    grant = issue(grants, constraints=constraints)
    constraints["amount"]["max"] = 10**9
    assert grant.constraints == {"amount": {"max": 50}}
    assert grants.claim(request({"amount": 51})) is None


# --- what a grant covers -----------------------------------------------------


@pytest.mark.parametrize("rule, value, covered", [
    ({"max": 50}, 50, True), ({"max": 50}, -5, True), ({"max": 50}, 50.01, False), ({"max": 50}, "10", False),
    ({"max": 50}, True, False), ({"max": 50}, None, False), ({"max": 50}, float("nan"), False),
    ({"max": 50}, float("-inf"), False), ({"max": 50}, 10**400, False), ({"min": 0}, -1, False),
    ({"min": 0, "max": 50}, 25, True), ({"min": 0, "max": 50}, 51, False),
    ({"equals": "usd"}, "usd", True), ({"equals": "usd"}, "eur", False), ({"equals": 1}, True, False),
    ({"equals": True}, 1, False), ({"equals": 50}, 50.0, True), ({"equals": "50"}, 50, False),
    ({"one_of": ["a", "b"]}, "b", True), ({"one_of": ["a", "b"]}, "c", False), ({"one_of": [1]}, True, False),
    ({"one_of": ["a"]}, ["a"], False), ({"any": True}, {"nested": 1}, True),
])
def test_rules(grants, rule, value, covered):
    issue(grants, constraints={"amount": rule})
    assert (grants.claim(request({"amount": value})) is not None) is covered


def test_missing_and_unmentioned_arguments_are_not_covered(grants):
    issue(grants, constraints={"amount": {"max": 50}, "order": {"any": True}})
    assert grants.claim(request({"amount": 1})) is None
    assert grants.claim(request({"amount": 1, "order": "x", "note": "y"})) is None
    assert grants.claim(request({"amount": 1, "order": "x"})) is not None


def test_any_arguments_must_be_explicit_and_scope_is_exact(grants):
    issue(grants, constraints=None, any_arguments=True)
    assert grants.claim(request({"whatever": object()})) is not None
    assert grants.claim(request(tool="delete")) is None
    assert grants.claim(request(principal=Principal("other-agent"))) is None


def test_unknown_stored_operator_or_corrupt_row_is_not_covered(grants):
    issue(grants)
    for stored in ('{"amount": {"regex": ".*"}}', '{"amount": {}}', "not json"):
        grants._conn.execute("UPDATE grants SET constraints = ?", (stored,))
        assert grants.claim(request()) is None


def test_delegation_must_match_exactly_unless_any_subject(grants):
    via_alice = AGENT.acting_for(Principal("alice"))
    via_two = AGENT.acting_for(Principal("planner", on_behalf_of=Principal("alice")))
    issue(grants)
    assert grants.claim(request(principal=via_alice)) is None
    issue(grants, on_behalf_of=["alice"], tool="a")
    assert grants.claim(request(tool="a", principal=via_alice)) is not None
    for other in (AGENT, via_two, AGENT.acting_for(Principal("bob"))):
        assert grants.claim(request(tool="a", principal=other)) is None
    issue(grants, any_subject=True, tool="b")
    for who in (AGENT, via_alice, via_two):
        assert grants.claim(request(tool="b", principal=who)) is not None


def test_no_self_approval_at_claim(grants):
    issue(grants, by="alice", any_subject=True)
    assert grants.claim(request(principal=AGENT.acting_for(Principal("Alice")))) is None
    assert grants.claim(request(principal=AGENT.acting_for(Principal("bob")))) is not None


def test_mcp_server_must_match_exactly(grants):
    def via(server):
        return ToolCallRequest("refund", {"amount": 1}, AGENT, context={"mcp_server": server} if server else {})

    issue(grants)
    assert grants.claim(via("billing")) is None
    assert grants.claim(via(None)) is not None
    grant = issue(grants, mcp_server="billing")
    assert grants.claim(via("billing")).id == grant.id
    assert grants.claim(via("evil")) is None
    assert grants.claim(via("Billing")) is None


def test_mcp_scope_through_a_real_session(grants):
    pytest.importorskip("mcp")
    from mcp import Client
    from mcp.server.mcpserver import MCPServer

    from marshal_ai.mcp import GovernedMCPSession

    ran = []
    server = MCPServer("test-server")

    @server.tool()
    def refund(amount: int) -> str:
        ran.append(amount)
        return "ok"

    issue(grants)  # no mcp_server: must not reach an MCP tool of the same name
    grant = issue(grants, mcp_server="billing")
    audit = InMemoryAuditSink()

    async def run(server_id, allowed):
        async with Client(server) as session:
            governed = GovernedMCPSession(
                session=session, principal=AGENT, server_id=server_id, audit_sink=audit,
                policy=RiskTierPolicy({"low": "require_approval"}),
                approval_handler=GrantApprovalHandler(grants, Fallback(answer=False), flow=None),
            )
            if allowed:
                await governed.call_tool("refund", {"amount": 5})
            else:
                with pytest.raises(ToolCallDenied):
                    await governed.call_tool("refund", {"amount": 5})

    asyncio.run(run("impostor", False))
    assert ran == []
    asyncio.run(run("billing", True))
    assert ran == [5]
    assert audit.tail(1)[0].approved_by == f"oncall@co via grant {grant.id}"


# --- lifetime ----------------------------------------------------------------


def test_uses_and_expiry(tmp_path):
    clock = Clock()
    store = Grants(tmp_path / "g.db", clock=clock)
    issue(store, max_uses=2)
    assert store.claim(request()).uses == 1
    assert store.claim(request()).uses == 2
    assert store.claim(request()) is None and store.active() == []
    issue(store, expires_in_seconds=10)
    clock.now += 10
    assert store.claim(request()) is None and store.active() == []


def test_the_soonest_expiring_covering_grant_is_spent_first(grants):
    late = issue(grants, expires_in_seconds=500)
    soon = issue(grants, expires_in_seconds=100)
    assert grants.claim(request()).id == soon.id
    assert grants.claim(request({"amount": 99})) is None
    assert {g.id: g.uses for g in grants.active()} == {late.id: 0, soon.id: 1}


def test_revocation(grants):
    grant = issue(grants)
    with pytest.raises(ValueError):
        grants.revoke(grant.id, by="", reason="x")
    with pytest.raises(ValueError):
        grants.revoke(grant.id, by="oncall@co", reason="")
    grants.revoke(grant.id, by="oncall@co", reason="done")
    assert grants.claim(request()) is None
    with pytest.raises(KeyError):
        grants.revoke(grant.id, by="oncall@co", reason="again")
    with pytest.raises(KeyError):
        grants.revoke("g-nope", by="oncall@co", reason="x")
    assert [h["action"] for h in grants.history()] == ["issued", "revoked"]


def test_revocation_takes_effect_immediately_in_another_process(tmp_path):
    path = tmp_path / "g.db"
    store = Grants(path)
    grant = issue(store)
    assert store.claim(request()) is not None
    process = multiprocessing.get_context("spawn").Process(target=_revoke, args=(str(path), grant.id))
    process.start()
    process.join(60)
    assert process.exitcode == 0
    assert store.claim(request()) is None


def _revoke(path, grant_id):
    Grants(path).revoke(grant_id, by="oncall@co", reason="incident")


def _race(path, barrier, results):
    store = Grants(path)
    barrier.wait(60)
    results.put(store.claim(request()) is not None)


def test_many_processes_cannot_overspend_a_grant(tmp_path):
    path = str(tmp_path / "g.db")
    store = Grants(path)
    issue(store, max_uses=5)
    context = multiprocessing.get_context("spawn")
    barrier, results = context.Barrier(16), context.Queue()
    processes = [context.Process(target=_race, args=(path, barrier, results)) for _ in range(16)]
    for p in processes:
        p.start()
    outcomes = [results.get(timeout=60) for _ in processes]
    for p in processes:
        p.join(60)
    assert sum(outcomes) == 5
    assert [h["action"] for h in store.history()].count("used") == 5


# --- the approval handler ----------------------------------------------------


def guard(grants, fallback, policy=None, audit=None, flow=None, tool="refund"):
    return ToolGuard(
        tool=lambda **kw: "ran",
        tool_name=tool,
        policy=policy or RiskTierPolicy(tiers={"low": "require_approval"}),
        audit_sink=audit if audit is not None else InMemoryAuditSink(),
        approval_handler=GrantApprovalHandler(grants, fallback, flow=flow),
    )


def test_grant_approves_else_fallback_decides(grants):
    grant = issue(grants)
    fallback, audit = Fallback(answer=True), InMemoryAuditSink()
    g = guard(grants, fallback, audit=audit)
    g.call(AGENT, {"amount": 10})
    g.call(AGENT, {"amount": 500})
    assert fallback.calls == 1
    assert [e.approved_by for e in audit.all_entries()] == [f"oncall@co via grant {grant.id}", "maria"]
    fallback.answer = False
    with pytest.raises(ToolCallDenied):
        g.call(AGENT, {"amount": 500})


def test_fallback_pending_propagates(grants):
    g = guard(grants, Fallback(answer=ApprovalPending("refund", "apr-1")))
    with pytest.raises(ApprovalPending):
        g.call(AGENT, {"amount": 10})


def test_a_deny_is_never_overridden(grants):
    class Deny(ToolPolicy):
        def evaluate(self, request):
            return ToolDecision("deny", "no")

    issue(grants)
    fallback = Fallback(answer=True)
    with pytest.raises(ToolCallDenied):
        guard(grants, fallback, policy=Deny()).call(AGENT, {"amount": 1})
    assert fallback.calls == 0 and grants.active()[0].uses == 0


def test_unreadable_store_uses_the_fallback(tmp_path):
    store = Grants(tmp_path / "g.db")
    issue(store)
    store.close()
    fallback = Fallback(answer=False)
    with pytest.raises(ToolCallDenied):
        guard(store, fallback).call(AGENT, {"amount": 1})
    assert fallback.calls == 1


def test_concurrent_calls_name_the_right_approver(grants):
    issue(grants, max_uses=10)
    audit = InMemoryAuditSink()
    g = guard(grants, Fallback(answer=True), audit=audit)
    barrier = threading.Barrier(20)

    def call():
        barrier.wait()
        g.call(AGENT, {"amount": 10})

    threads = [threading.Thread(target=call) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    approvers = [e.approved_by for e in audit.all_entries()]
    assert len(approvers) == 20 and approvers.count("maria") == 10


@pytest.mark.parametrize("base", [AllowAllTools(), RiskTierPolicy(tiers={"low": "require_approval"})])
def test_a_grant_does_not_satisfy_the_lethal_trifecta(grants, base):
    # The second base already requires approval, so the trifecta leaves no mark on the decision.
    tracker = FlowTracker()
    policy = LethalTrifectaPolicy(base, tracker, tool_capabilities={"refund": ["external_communication"]})
    issue(grants)
    fallback = Fallback(answer=False)
    g = guard(grants, fallback, policy=policy, flow=tracker)
    tracker.add(AGENT, ["untrusted_content", "private_data"], "test")
    with pytest.raises(ToolCallDenied):
        g.call(AGENT, {"amount": 1})
    assert fallback.calls == 1 and grants.active()[0].uses == 0


def test_unreadable_flow_state_leaves_it_to_the_fallback(grants):
    class Broken(FlowTracker):
        def labels(self, principal):
            raise RuntimeError("store down")

    issue(grants)
    fallback = Fallback(answer=False)
    with pytest.raises(ToolCallDenied):
        guard(grants, fallback, flow=Broken()).call(AGENT, {"amount": 1})
    assert fallback.calls == 1 and grants.active()[0].uses == 0


# --- audit and CLI -----------------------------------------------------------


def test_audit_has_names_not_values_and_round_trips(tmp_path):
    sink = JSONLAuditSink(tmp_path / "a.jsonl")
    store = Grants(tmp_path / "g.db", audit_sink=sink)
    grant = issue(store, constraints={"account": {"equals": "SECRET-123"}})
    store.claim(request({"account": "SECRET-123"}))
    store.revoke(grant.id, by="oncall@co", reason="done")
    assert "SECRET-123" not in (tmp_path / "a.jsonl").read_text()
    entries = sink.all_entries()
    assert [(e.action, e.principal_id) for e in entries] == [
        ("issued", "oncall@co"), ("used", "support-agent"), ("revoked", "oncall@co")
    ]
    assert all(isinstance(e, GrantEntry) and e.constrained_arguments == ["account"] for e in entries)


def test_grant_entries_are_pseudonymized(tmp_path):
    inner = InMemoryAuditSink()
    store = Grants(tmp_path / "g.db", audit_sink=PseudonymizingAuditSink(inner, os.urandom(32)))
    issue(store, on_behalf_of=["alice@co"])
    store.claim(request(principal=AGENT.acting_for(Principal("alice@co"))))
    stored = json.dumps([e.to_dict() for e in inner.all_entries()])
    for raw in ("alice@co", "support-agent", "oncall@co"):
        assert raw not in stored


def test_approved_by_is_pseudonymized_with_the_grant_id_readable(grants):
    inner = InMemoryAuditSink()
    sink = PseudonymizingAuditSink(inner, os.urandom(32))
    grant = issue(grants)
    g = guard(grants, Fallback(answer=True), audit=sink)
    g.call(AGENT, {"amount": 10})
    g.call(AGENT, {"amount": 500})  # a named human from the fallback
    assert [e.approved_by for e in inner.all_entries()] == [
        f"{sink.pseudonym_for('oncall@co')} via grant {grant.id}", sink.pseudonym_for("maria")
    ]
    assert len(sink.query_principal("support-agent")) == 2


@pytest.mark.parametrize("handler", [
    AutoApprove(), ApprovalHandler, "approval-queue", "host", "litellm-no-interactive-approval",
])
def test_handler_identities_stay_readable(handler):
    identity = handler if isinstance(handler, str) else handler.identity
    inner = InMemoryAuditSink()
    PseudonymizingAuditSink(inner, os.urandom(32)).write(ToolCallEntry(1.0, "a", "t", {}, "low", "approved", "r", identity))
    assert inner.all_entries()[0].approved_by == identity


def test_agent_names_inside_other_entries_are_pseudonymized(tmp_path):
    inner = InMemoryAuditSink()
    sink = PseudonymizingAuditSink(inner, os.urandom(32))
    q = Quarantine(tmp_path / "q.db", audit_sink=sink)
    q.quarantine("agent", "bot@co", reason="r", by="op@co")
    q.quarantine("tool", "wire", reason="r", by="op@co")
    sink.write(AlertEntry(1.0, "marshal", "opened", "health:agent:bot@co", "critical"))
    sink.write(AlertEntry(1.0, "marshal", "opened", "health:tool:wire", "critical"))
    sink.write(AlertEntry(1.0, "marshal", "opened", "defend:agent:tool_probing:bot@co", "critical"))
    FlowTracker(audit_sink=sink).add(Principal("bot@co", on_behalf_of=Principal("alice@co")), ["x"], "test")
    FlowTracker(audit_sink=sink, session_key=lambda p: "chat-of-alice@co").add(Principal("bot@co"), ["y"], "test")

    stored = json.dumps([e.to_dict() for e in inner.all_entries()])
    assert "bot@co" not in stored and "alice@co" not in stored and "op@co" not in stored
    bot, alice = sink.pseudonym_for("bot@co"), sink.pseudonym_for("alice@co")
    entries = inner.all_entries()
    assert [e.subject for e in entries[:2]] == [bot, "wire"]
    assert [e.alert_key for e in entries[2:5]] == [
        f"health:agent:{bot}", "health:tool:wire", f"defend:agent:tool_probing:{bot}"]
    assert entries[5].session == f"{bot}/{alice}"
    assert entries[6].session == sink.pseudonym_for("chat-of-alice@co")


def test_cli(tmp_path, capsys):
    db, audit = str(tmp_path / "g.db"), str(tmp_path / "a.jsonl")
    base = ["grants", "issue", db, "support-agent", "refund", "--as", "oncall@co", "--reason", "x\x1b[31m",
            "--minutes", "60", "--uses", "3"]
    main([*base, "--min", "amount=0", "--max", "amount=50", "--equals", "currency=usd", "--any", "order",
          "--audit", audit])
    grant_id = capsys.readouterr().out.split()[1]
    main(["grants", "list", db])
    listed = capsys.readouterr().out
    assert grant_id in listed and "used 0/3" in listed and "\x1b" not in listed
    store = Grants(db)
    assert store.claim(request({"amount": 50, "currency": "usd", "order": "A"})) is not None
    main(["grants", "revoke", db, grant_id, "--as", "oncall@co", "--reason", "done", "--audit", audit])
    capsys.readouterr()
    main(["grants", "list", db])
    assert "no active grants" in capsys.readouterr().out
    assert len(JSONLAuditSink(audit).all_entries()) == 2
    for bad in (base, [*base, "--max", "amount"], [*base, "--max", "a=1", "--max", "a=2"],
                [*base, "--max", "a=NaN"], ["grants", "revoke", db, "g-no", "--as", "o", "--reason", "r"]):
        with pytest.raises(SystemExit):
            main(bad)
    main([*base, "--any-arguments", "--mcp-server", "billing"])
    main(["grants", "list", db])
    assert "may call refund on MCP server billing" in capsys.readouterr().out
