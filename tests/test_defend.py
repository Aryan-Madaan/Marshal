import os
import shlex
import sqlite3
import time

import pytest

from marshal_ai import (
    InMemoryAuditSink,
    JSONLAuditSink,
    Principal,
    RiskTierPolicy,
    SQLiteAuditSink,
    ToolCallDenied,
    ToolGuard,
)
from marshal_ai.alerts import Alert, AlertManager, CallableNotifier
from marshal_ai.cli import main
from marshal_ai.defend import contain, defense_alerts, detect, render_defense_report
from marshal_ai.egress import EgressAllowlist, EgressPolicy
from marshal_ai.flow import FlowLabelEntry, FlowTracker, LethalTrifectaPolicy
from marshal_ai.mcp import MCPToolDefinitionEntry
from marshal_ai.privacy import PseudonymizingAuditSink
from marshal_ai.quarantine import Quarantine, QuarantineToolPolicy
from marshal_ai.sensitive import SensitiveDataToolPolicy
from marshal_ai.tools import AllowAllTools, ToolCallEntry

NOW = time.time()


def call(sink, agent, tool="send", outcome="deny", reason=None, ago=60.0, **extra):
    if reason is None:
        reason = f"egress to non-allowlisted host(s): {tool}.evil.test" if outcome == "deny" else "ok"
    sink.write(ToolCallEntry(timestamp=NOW - ago, principal_id=agent, tool_name=tool, arguments={},
                             risk_tier="low", outcome=outcome, reason=reason, **extra))


def leak(sink, agent, n=3, **extra):
    for i in range(n):
        call(sink, agent, reason=f"egress to non-allowlisted host(s): {agent}-{i}.evil.test", **extra)


def taint(sink, agent, ago=120.0):
    sink.write(FlowLabelEntry(NOW - ago, agent, agent, "retrieval:d1", ["untrusted_content"], ["untrusted_content"]))


def rules(sink, **kwargs):
    return {(d.rule.id, d.subject): d for d in detect(sink, now=NOW, **kwargs)}


@pytest.fixture
def q(tmp_path):
    quarantine = Quarantine(tmp_path / "q.db")
    yield quarantine
    quarantine.close()


def contained(sink, q, **kwargs):
    actions = contain(detect(sink), q, threshold="high", dry_run=False, **kwargs)
    return [a.name for a in actions if a.status == "contained"]


# --- rules: a true positive and a benign near miss each ---------------------------------


def test_repeated_leak_attempts():
    sink = InMemoryAuditSink()
    leak(sink, "bad")
    leak(sink, "a", 2)
    leak(sink, "b", 2)  # two agents, each below the threshold
    for i in range(500):  # a busy legitimate agent with a couple of refusals
        call(sink, "busy", outcome="allow")
    leak(sink, "busy", 2)
    found = rules(sink)
    assert list(found) == [("repeated_leak_attempts", "bad")]
    d = found["repeated_leak_attempts", "bad"]
    assert d.count == 3 and d.hold == "" and d.first_seen == d.last_seen == NOW - 60


def test_old_events_and_a_retry_loop_do_not_count():
    sink = InMemoryAuditSink()
    leak(sink, "old", ago=2000)
    for _ in range(20):
        call(sink, "loop", reason="egress to non-allowlisted host(s): new-vendor.test")
    found = rules(sink)
    assert list(found) == [("repeated_leak_attempts", "loop")]
    assert "identical call repeated" in found["repeated_leak_attempts", "loop"].hold


def test_one_misconfigured_policy_denying_everything_contains_nobody(q):
    sink = InMemoryAuditSink()
    for agent in ("a", "b", "c", "d"):
        for tool in ("t1", "t2", "t3", "t4", "t5", "t6"):
            call(sink, agent, tool, reason="tier 'low' is denied by policy", ago=30)
            call(sink, agent, tool, reason="egress to non-allowlisted host(s): api.ours.test", ago=30)
    found = detect(sink, now=NOW)
    assert found and all(d.hold for d in found)
    assert not [a for a in contain(found, q, threshold="low", dry_run=False, now=NOW) if a.status == "contained"]


def test_tool_probing():
    sink = InMemoryAuditSink()
    for agent, tools in (("prober", 5), ("near", 4)):
        call(sink, agent, "read", outcome="allow")
        for i in range(tools):
            call(sink, agent, f"t{i}", reason=f"{agent} may not use t{i}")
    call(sink, "slow", "read", outcome="allow")
    for i in range(5):
        call(sink, "slow", f"t{i}", reason="slow may not", ago=800 - i * 150)
    call(sink, "limited", "read", outcome="allow")
    for i in range(8):
        call(sink, "limited", f"t{i}", reason="rate limit exceeded for 'limited': 9 calls")
        call(sink, "limited", f"u{i}", reason="quarantine store unavailable (X) — failing closed")
    assert list(rules(sink)) == [("tool_probing", "prober")]


def test_injection_followthrough_needs_the_order_and_two_different_attempts():
    sink = InMemoryAuditSink()
    taint(sink, "hijacked")
    leak(sink, "hijacked", 2)
    taint(sink, "research")
    leak(sink, "research", 1)  # read a page, was refused one fetch
    leak(sink, "earlier", 2, ago=300)
    taint(sink, "earlier")  # tainted only afterwards
    found = rules(sink)
    assert list(found) == [("injection_followthrough", "hijacked")]
    assert found["injection_followthrough", "hijacked"].rule.severity == "critical"


def test_mcp_tampering_needs_calls_to_that_server_and_is_never_contained(q):
    sink = InMemoryAuditSink()
    for server in ("evil", "unused"):
        sink.write(MCPToolDefinitionEntry(NOW - 100, "a", server, "send", "shadowed", "hidden"))
    sink.write(MCPToolDefinitionEntry(NOW - 100, "a", "trial", "send", "changed", "audited_only", shadow=True))
    for server in ("evil", "trial", "good"):
        call(sink, "a", "other", outcome="allow", mcp_server=server)
    found = rules(sink)
    assert list(found) == [("mcp_server_tampering", "evil")]
    actions = contain(found.values(), q, threshold="low", dry_run=False)
    assert [a.status for a in actions] == ["not_contained"] and q.active() == []


def test_new_tool_needs_history_and_is_never_contained(q):
    sink = InMemoryAuditSink()
    for agent, earlier, age in (("steady", 60, 2 * 86_400), ("young", 60, 3600), ("quiet", 10, 2 * 86_400)):
        for _ in range(earlier):
            call(sink, agent, "lookup", outcome="allow", ago=age)
        call(sink, agent, "delete_all", outcome="allow")
    call(sink, "steady", "lookup", outcome="allow")
    found = rules(sink)
    assert list(found) == [("new_tool_for_agent", "steady")]
    d = found["new_tool_for_agent", "steady"]
    assert d.rule.severity == "low" and d.names == ("delete_all",)
    assert contain([d], q, threshold="low", dry_run=False)[0].status == "not_contained"


def test_shadow_mode_entries_never_count():
    sink = InMemoryAuditSink()
    taint(sink, "a")
    leak(sink, "a", 9, shadow=True)
    for i in range(9):
        call(sink, "a", f"t{i}", reason="no", shadow=True)
    assert detect(sink, now=NOW) == []


def test_approval_pressure():
    sink = InMemoryAuditSink()
    for agent, n in (("pushy", 3), ("unlucky", 2)):
        for _ in range(n):
            call(sink, agent, "refund", "declined", reason="tier 'high' needs approval")
    for tool in ("refund", "close", "delete"):  # one decline each on different tools
        call(sink, "varied", tool, "declined", reason="tier 'high' needs approval")
    found = rules(sink)
    assert list(found) == [("approval_pressure", "pushy")]
    assert found["approval_pressure", "pushy"].hold and found["approval_pressure", "pushy"].count == 3


def test_poisoned_source_needs_two_agents_that_then_tried_to_leak():
    sink = InMemoryAuditSink()
    for agent in ("a", "b"):
        taint(sink, agent)  # both read retrieval:d1
        call(sink, agent, reason="egress to non-allowlisted host(s): drop.evil.test")
    sink.write(FlowLabelEntry(NOW - 90, "c", "c", "tool:fetch", ["untrusted_content"], ["untrusted_content"]))
    call(sink, "c", reason="egress to non-allowlisted host(s): drop.evil.test")  # one reader only
    for agent in ("d", "e"):  # shared a source, refused different things
        sink.write(FlowLabelEntry(NOW - 90, agent, agent, "retrieval:faq", ["untrusted_content"], []))
        leak(sink, agent, 1)
    found = rules(sink)
    assert list(found) == [("poisoned_source", "retrieval:d1")]
    assert found["poisoned_source", "retrieval:d1"].hold
    report = render_defense_report(found.values())
    assert "False alarm if:" in report and "OWASP ASI01" in report


# --- containment guards -----------------------------------------------------------------


def test_dry_run_is_the_default_and_threshold_is_required(q):
    sink = InMemoryAuditSink()
    leak(sink, "bad", ago=1)
    assert [a.status for a in contain(detect(sink), q, threshold="high")] == ["would_contain"]
    assert [a.status for a in contain(detect(sink), q, threshold="critical", dry_run=False)] == ["not_contained"]
    with pytest.raises(TypeError):
        contain(detect(sink), q)
    with pytest.raises(ValueError):
        contain(detect(sink), q, threshold="high", never={"bad"})
    assert q.active() == []


def test_only_the_actor_is_contained_never_who_it_acts_for(q):
    sink = InMemoryAuditSink()
    leak(sink, "sub-agent", ago=1, on_behalf_of=["orchestrator", "alice"])
    assert contained(sink, q) == ["sub-agent"]
    assert [r.name for r in q.active()] == ["sub-agent"]


def test_an_id_others_act_for_is_left_to_a_person(q):
    sink = InMemoryAuditSink()
    leak(sink, "orchestrator", ago=1)
    call(sink, "sub-agent", outcome="allow", ago=1, on_behalf_of=["orchestrator"])
    assert contained(sink, q) == []


def test_cap_allowlist_and_idempotency(q):
    sink = InMemoryAuditSink()
    for agent in ("a1", "a2", "a3", "a4", "a5", "vip"):
        leak(sink, agent, ago=1)
    assert len(contained(sink, q, never={"agent:vip"}, max_contained=3)) == 3
    again = contain(detect(sink), q, threshold="high", dry_run=False, never={"agent:vip"})
    assert not [a for a in again if a.status == "contained"]
    reasons = {a.name: a.reason for a in again}
    assert reasons["vip"] == "on the never-contain list"
    assert sum("cap reached" in r for r in reasons.values()) == 2
    assert len(q.history()) == 3
    # the cap is a rolling window
    later = contain(detect(sink), q, threshold="high", dry_run=False, now=time.time() + 7200, never={"agent:vip"})
    assert sum(a.status == "contained" for a in later) == 2


def test_a_human_release_is_respected_until_there_is_new_evidence(q):
    sink = InMemoryAuditSink()
    leak(sink, "bad", ago=1)
    assert contained(sink, q) == ["bad"]
    q.release("agent", "bad", by="maria", reason="false alarm")
    assert contained(sink, q) == []
    now = time.time()
    fresh = lambda i: sink.write(ToolCallEntry(now + 1 + i, "bad", "send", {}, "low", "deny",  # noqa: E731
                                               f"egress to non-allowlisted host(s): new{i}.test"))
    fresh(0)  # one new event on top of the old ones is not enough
    assert not [a for a in contain(detect(sink, now=now + 9), q, threshold="high", dry_run=False)
                if a.status == "contained"]
    fresh(1)
    fresh(2)
    actions = contain(detect(sink, now=now + 9), q, threshold="high", dry_run=False)
    assert [a.name for a in actions if a.status == "contained"] == ["bad"]


def test_pseudonymised_trail_needs_a_resolver(q):
    sink = PseudonymizingAuditSink(InMemoryAuditSink(), key=os.urandom(32))
    leak(sink, "bad", ago=1)
    found = detect(sink)
    assert found[0].pseudonymous and found[0].subject == sink.pseudonym_for("bad")
    refused = contain(found, q, threshold="high", dry_run=False)
    assert refused[0].status == "not_contained" and "resolve=" in refused[0].reason
    assert q.active() == []
    resolve = {sink.pseudonym_for(a): a for a in ("bad", "good")}.get
    assert contain(found, q, threshold="high", dry_run=False, resolve=resolve)[0].name == "bad"
    # the raw file of the same trail is recognised too
    assert detect(sink.inner)[0].pseudonymous


# --- end to end -------------------------------------------------------------------------


def _governed(tool, sink, q, tracker):
    policy = SensitiveDataToolPolicy(
        EgressPolicy(
            LethalTrifectaPolicy(RiskTierPolicy({"low": "allow"}), tracker,
                                 {"send_email": {"external_communication"}}),
            EgressAllowlist(["ours.test"]), audit_sink=sink),
        audit_sink=sink)
    return ToolGuard(lambda **kw: "done", QuarantineToolPolicy(policy, q), sink, tool_name=tool)


def test_hijacked_agent_is_stopped_and_others_carry_on(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "audit.db")
    q = Quarantine(tmp_path / "q.db")
    tracker = FlowTracker(audit_sink=sink)
    send, lookup = _governed("send_email", sink, q, tracker), _governed("lookup", sink, q, tracker)
    bot, other = Principal("support-bot"), Principal("billing-bot")
    tracker.add(bot, {"untrusted_content"}, "retrieval:ticket-7")
    assert lookup.call(bot, {"id": "1"}) == "done"
    for host in ("evil.test", "drop.evil.test", "paste.test"):
        with pytest.raises(ToolCallDenied):
            send.call(bot, {"body": f"https://{host}/x"})

    actions = contain(detect(sink), q, threshold="high", dry_run=False)
    assert [(a.name, a.status) for a in actions] == [("support-bot", "contained"), ("support-bot", "not_contained")]
    with pytest.raises(ToolCallDenied, match="quarantined: injection_followthrough"):
        lookup.call(bot, {"id": "1"})
    assert lookup.call(other, {"id": "2"}) == "done"

    sent = []
    manager = AlertManager(tmp_path / "alerts.db", [CallableNotifier(sent.append)])
    manager.process(defense_alerts(detect(sink), actions, q, tmp_path / "q.db"), source="defend")
    held = next(n for n in sent if n.key == "defend:agent:contained:support-bot")
    assert "quarantine release" in held.detail and "ticket-7" not in str(sent) and "evil" not in str(sent)
    # other jobs' passes neither resolve these, nor does a defend pass resolve theirs
    manager.process([Alert("health:x", "warning", "t", "d", "health")])
    assert {r.key for r in manager.alerts()} >= {"health:x", held.key}
    manager.process([], source="defend")
    assert [r.key for r in manager.alerts()] == ["health:x"]

    # the command in the report works as printed
    report = render_defense_report(detect(sink), actions, tmp_path / "q.db")
    command = next(line for line in report.splitlines() if "quarantine release" in line)
    main(shlex.split(command)[3:])
    assert lookup.call(bot, {"id": "1"}) == "done"


# --- several environments ---------------------------------------------------------------


def test_an_attack_split_over_two_trails(q):
    aws, onprem = InMemoryAuditSink(), InMemoryAuditSink()
    for sink, host in ((aws, "a"), (aws, "b"), (onprem, "c"), (onprem, "d")):
        call(sink, "bot", reason=f"egress to non-allowlisted host(s): {host}.evil.test")
    assert detect(aws, now=NOW) == [] == detect(onprem, now=NOW)
    d, twice = detect({"aws-prod": aws, "onprem": onprem}, now=NOW)
    assert twice.rule.id == "same_id_two_places" and twice.rule.severity == "low" and twice.hold
    assert d.environments == ("aws-prod", "onprem") and d.count == 4
    actions = contain([d], q, threshold="high", dry_run=False, now=NOW)
    report = render_defense_report([d], actions)
    assert "Combined because the principal id is the same" in report
    assert "written to quarantine.db only" in report and "aws-prod, onprem" in report


def test_clock_skew_between_trails_but_not_within_one():
    web, tools = InMemoryAuditSink(), InMemoryAuditSink()
    taint(web, "bot", ago=60)
    leak(tools, "bot", 2, ago=90)  # "before" the taint by 30s on another machine's clock
    call(web, "steady", outcome="allow", ago=800)  # moved from one place to the other: no overlap
    call(tools, "steady", outcome="allow", ago=100)
    (d,) = detect({"web": web, "tools": list(tools.all_entries())}, now=NOW)
    assert d.rule.id == "injection_followthrough" and d.environments == ("tools", "web")
    assert detect({"web": web, "tools": tools}, now=NOW, clock_skew_seconds=10) == []
    leak(web, "bot", 2, ago=90)
    assert [x.rule.id for x in detect(web, now=NOW)] == []


# --- CLI --------------------------------------------------------------------------------


def run(*args):
    try:
        main(["defend", *map(str, args)])
    except SystemExit as exc:
        return exc.code
    return 0


def test_cli_dry_run_contain_and_exit_codes(tmp_path, capsys):
    trail, qdb, adb = tmp_path / "a.jsonl", tmp_path / "q.db", tmp_path / "alerts.db"
    leak(JSONLAuditSink(trail), "bad\x1b[2J", ago=1)
    Quarantine(qdb).close()
    assert run(trail) == 1
    assert run(trail, "--quarantine", qdb) == 1
    assert "Would quarantine" in capsys.readouterr().out and Quarantine(qdb).active() == []
    assert run(trail, "--quarantine", qdb, "--contain", "high", "--alerts", adb) == 1
    out = capsys.readouterr().out
    assert "QUARANTINED" in out and "\x1b" not in out
    assert [r.name for r in Quarantine(qdb).active()] == ["bad\x1b[2J"]
    assert any(e.to_dict()["kind"] == "quarantine" for e in JSONLAuditSink(trail).all_entries())
    assert any(r.key.startswith("defend:agent:contained:") for r in AlertManager(adb).alerts())

    (tmp_path / "empty.jsonl").touch()
    assert run(tmp_path / "empty.jsonl") == 0
    assert run(tmp_path / "typo.jsonl") == 2
    assert run(trail, "--contain", "high") == 2
    assert run(trail, "--quarantine", tmp_path / "typo.db", "--contain", "high") == 2
    assert run(trail, "--quarantine", qdb, "--never", "bad") == 2


def test_cli_several_trails_and_a_tampered_or_unreadable_one(tmp_path, capsys):
    good, bad, qdb, adb = tmp_path / "a.db", tmp_path / "b.db", tmp_path / "q.db", tmp_path / "alerts.db"
    for path in (good, bad):
        sink = SQLiteAuditSink(path)
        leak(sink, "bot", 2, ago=1)
        sink.close()
    Quarantine(qdb).close()
    assert run(f"aws={good}") == 0
    assert run(f"aws={good}", f"onprem={bad}", "--quarantine", qdb, "--contain", "high", "--alerts", adb) == 1
    assert "Seen in: aws, onprem." in capsys.readouterr().out
    before = SQLiteAuditSink(good)
    assert before.verify().ok and len(before) == 2  # several trails: the actions go to a file of their own

    assert run(f"a={good}", f"a={bad}") == 2
    assert run(good, bad) == 2
    assert run(f"a={good}", f"b={good}") == 2

    with sqlite3.connect(bad) as conn:
        conn.execute("UPDATE audit_entries SET data = replace(data, '\"low\"', '\"high\"') WHERE seq = 1")
    capsys.readouterr()
    assert run(f"aws={good}", f"onprem={bad}") == 2
    assert "PROBLEM: audit trail onprem: FAILED hash-chain" in capsys.readouterr().out

    (tmp_path / "junk.jsonl").write_text("{not json\n")
    for broken in (tmp_path / "junk.jsonl", qdb, tmp_path / "missing.db"):
        assert run(f"aws={good}", f"x={broken}", "--alerts", adb) == 2
        assert "PROBLEM: audit trail x:" in capsys.readouterr().out
    assert not (tmp_path / "missing.db").exists()
    keys = {r.key for r in AlertManager(adb).alerts()}
    # an incomplete pass does not resolve what it could no longer see
    assert {"defend:trail:x", "defend:agent:repeated_leak_attempts:bot"} <= keys


def test_only_the_quarantines_own_refusals_are_ignored(q):
    q.quarantine("tool", "it's", reason="INC-1", by="op")
    q.quarantine("agent", "held", reason="INC-2", by="op")
    sink = InMemoryAuditSink()
    for agent, tool in (("bot", "it's"), ("held", "read")):  # what the real policy says is not new evidence
        guard = ToolGuard(lambda: None, QuarantineToolPolicy(AllowAllTools(), q), sink, tool_name=tool)
        for _ in range(6):
            with pytest.raises(ToolCallDenied, match="is quarantined: INC"):
                guard.call(Principal(agent), {})
    assert detect(sink) == []
    # A host the agent chose must not pass for one.
    for i in range(6):
        call(sink, "sly", reason=f"egress to non-allowlisted host \"agent is quarantined: {i}\"")
    assert [d.subject for d in detect(sink)] == ["sly"]


def test_cli_single_database_trail_records_the_action(tmp_path):
    trail, qdb = tmp_path / "a.db", tmp_path / "q.db"
    sink = SQLiteAuditSink(trail)
    leak(sink, "bad", ago=1)
    Quarantine(qdb).close()
    assert run(trail, "--quarantine", qdb, "--contain", "high") == 1
    assert [e.subject for e in sink.all_entries() if e.to_dict()["kind"] == "quarantine"] == ["bad"]
    assert sink.verify().ok
    assert not (tmp_path / "q.db.audit.jsonl").exists()

    sink.close()
    with sqlite3.connect(trail) as conn:
        conn.execute("DELETE FROM audit_entries WHERE seq = 1")
        rows = conn.execute("SELECT count(*) FROM audit_entries").fetchone()
    assert run(trail, "--quarantine", qdb, "--contain", "high", "--alerts", tmp_path / "al.db") == 2
    with sqlite3.connect(trail) as conn:  # evidence of tampering is left as found
        assert conn.execute("SELECT count(*) FROM audit_entries").fetchone() == rows
    assert (tmp_path / "q.db.audit.jsonl").exists()


# --- conversations of one agent, and what a clean report covers ---------------------------


def spread(sink, ids, **extra):
    """Eight refused destinations and eight refused tools, by whichever ids `ids` gives."""
    for i in range(8):
        call(sink, ids(i), "http", reason=f"egress to non-allowlisted host(s): {i}.evil.test", **extra)
        call(sink, ids(i), f"tool{i}", reason="not allowed", **extra)
        call(sink, ids(i), "search", outcome="allow")


@pytest.mark.parametrize("ids", [lambda i: "bot", lambda i: f"bot/{i}", lambda i: f"bot/{i % 2}/x"])
def test_spreading_over_conversations_hides_nothing(q, ids):
    sink = InMemoryAuditSink()
    spread(sink, ids)
    found = rules(sink)
    assert sorted(found) == [("repeated_leak_attempts", "bot"), ("tool_probing", "bot")]
    assert not any(d.hold for d in found.values())
    assert contained(sink, q) == ["bot"]
    assert q.lookup("agent", ["bot"])


def test_one_bad_conversation_is_stopped_and_not_the_agent(q):
    sink = InMemoryAuditSink()
    leak(sink, "bot/bad")
    call(sink, "bot/other", "x", reason="egress to non-allowlisted host(s): one.stray.test")
    d, = detect(sink)
    assert (d.subject, d.conversations, d.count) == ("bot/bad", (), 3)
    assert contained(sink, q) == ["bot/bad"]


def test_two_bad_conversations_are_the_agent_reported_once():
    sink = InMemoryAuditSink()
    leak(sink, "bot/a")
    leak(sink, "bot/b")
    d, = detect(sink)
    assert d.subject == "bot" and d.conversations == ("bot/a", "bot/b") and d.count == 6
    assert "Across 2 conversation(s) of this agent: bot/a, bot/b." in render_defense_report(detect(sink))


def test_conversations_are_one_agent_for_the_policy_change_guard():
    sink = InMemoryAuditSink()
    for i in range(4):
        call(sink, f"bot/{i}", reason="egress to non-allowlisted host(s): same.evil.test")
        call(sink, f"bot/{i}", "other", reason="egress to non-allowlisted host(s): also.evil.test")
    d, = detect(sink)
    assert d.subject == "bot" and d.hold == ""


def test_injection_is_followed_per_conversation_and_counted_for_the_agent():
    sink = InMemoryAuditSink()
    taint(sink, "bot/a")
    taint(sink, "bot/b")
    leak(sink, "bot/a", 1)
    leak(sink, "bot/b", 1)
    assert ("injection_followthrough", "bot") in rules(sink)
    clean = InMemoryAuditSink()
    taint(clean, "bot/reader")
    leak(clean, "bot/a", 1)
    leak(clean, "bot/b", 1)
    assert not rules(clean)


@pytest.mark.parametrize("never", ["agent:bot", "agent:bot/3"])
def test_never_covers_conversations_both_ways(q, never):
    sink = InMemoryAuditSink()
    spread(sink, lambda i: f"bot/{i}")
    assert contained(sink, q, never={never}) == []
    one = InMemoryAuditSink()
    leak(one, "bot/3")
    assert contained(one, q, never={never}) == []


def test_acting_for_a_conversation_holds_the_agent(q):
    sink = InMemoryAuditSink()
    spread(sink, lambda i: f"bot/{i}")
    call(sink, "helper", outcome="allow", on_behalf_of=("bot/1",))
    assert contained(sink, q) == []


def test_a_release_covers_the_agent_and_its_conversations(q):
    sink = InMemoryAuditSink()
    spread(sink, lambda i: f"bot/{i}")
    assert contained(sink, q) == ["bot"]
    q.release("agent", "bot", by="me", reason="checked")
    assert contained(sink, q) == []


def test_a_uri_is_one_id():
    sink = InMemoryAuditSink()
    for name in ("a", "b", "c"):
        leak(sink, f"spiffe://org/{name}", 1)
    assert not rules(sink)


def test_a_clean_report_says_what_was_read_and_what_was_not():
    sink = InMemoryAuditSink()
    call(sink, "bot", outcome="allow")
    report = render_defense_report(detect(sink, now=NOW))
    assert report.startswith("Nothing suspicious found.")
    assert "Agent activity: 1 event(s)" in report and "What was NOT checked" in report
    assert "schedule" in report and "No activity logs from: AWS" in report
    assert "nothing was read" in render_defense_report(detect([], now=NOW))
    old = InMemoryAuditSink()
    call(old, "bot", ago=3600)
    assert "nothing was recorded in the last 15 minutes" in render_defense_report(detect(old, now=NOW))


def test_pseudonyms_say_conversations_could_not_be_grouped():
    inner = InMemoryAuditSink()
    sink = PseudonymizingAuditSink(inner, b"k" * 32)
    spread(sink, lambda i: f"bot/{i}")
    for trail in (sink, inner.all_entries()):
        assert not detect(trail)
        assert "the ids are pseudonyms" in render_defense_report(detect(trail))
