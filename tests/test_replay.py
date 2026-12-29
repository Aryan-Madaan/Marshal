import json
import time
from pathlib import Path

import pytest

from marshal_ai.cli import main
from marshal_ai.config import load_policies
from marshal_ai.flow import FlowTracker
from marshal_ai.models import ModelCallDenied, ModelGuard
from marshal_ai.policy import Principal
from marshal_ai.replay import render_replay_markdown, replay
from marshal_ai.retrieval import Document, RetrievalGuard
from marshal_ai.sinks import SQLiteAuditSink
from marshal_ai.audit import InMemoryAuditSink, JSONLAuditSink
from marshal_ai.tools import (
    ApprovalPending,
    ArgumentRedaction,
    AutoApprove,
    RedactingToolPolicy,
    RiskTierPolicy,
    ToolCallDenied,
    ToolGuard,
)

ALICE = Principal("alice")
TIERS = {"low": "allow", "medium": "require_approval", "high": "deny"}


def _config(tiers=None, tool=(), model=None):
    config = {"tool_policy": {"base": {"type": "risk_tier", "tiers": tiers or TIERS}, "wrappers": list(tool)}}
    if model is not None:
        config["model_policy"] = model
    return config


def _factory(config):
    return lambda clock: load_policies(config, clock=clock)


@pytest.fixture
def clock(monkeypatch):
    """Simulated time for both the policies and the audit entries."""

    class Clock:
        now = 1_700_000_000.0

        def __call__(self):
            return self.now

    fake = Clock()
    monkeypatch.setattr(time, "time", fake)
    return fake


def _call(sink, config_policies, name, tier="low", arguments=None, who=ALICE, approve=True, success=True, **kw):
    def tool(**_):
        if not success:
            raise TimeoutError("boom")

    guard = ToolGuard(
        tool=tool, policy=config_policies.tool_policy, audit_sink=sink, tool_name=name,
        approval_handler=kw.pop("handler", None) or AutoApprove(approve), **kw,
    )
    try:
        guard.call(who, arguments or {}, risk_tier=tier)
    except (ToolCallDenied, ApprovalPending, TimeoutError):
        pass


STATEFUL = _config(
    tool=[
        {"type": "rate_limit", "max_calls": 2, "window_seconds": 60},
        {"type": "runaway_agent", "identical_call_threshold": 5, "window_seconds": 60},
        {"type": "circuit_breaker", "failure_threshold": 2, "window_seconds": 600},
    ],
    model={
        "base": {"type": "allowlist", "routes": {"chat": [{"model": "fast"}]}},
        "wrappers": [
            {"type": "budget", "pricing": {"fast": [1.0, 1.0]}, "limit_usd": 1.0, "period": "day"},
            {"type": "rate_limit", "max_calls": 2, "window_seconds": 60},
        ],
    },
)


def _record_stateful(sink, clock):
    live = load_policies(STATEFUL, clock=clock)
    models = ModelGuard(policy=live.model_policy, audit_sink=sink)
    # Hours apart and in bursts: replayed on the wall clock these would all
    # land in one window and one budget day.
    for hour in range(0, 72, 6):
        clock.now = 1_700_000_000.0 + hour * 3600
        for i in range(3):
            clock.now += 1
            _call(sink, live, "search", arguments={"q": f"{hour}-{i}"}, success=hour != 6, audit_outcomes=True)
            try:
                models.resolve(ALICE, "chat")
                models.record_usage(ALICE, "fast", 400, 0)
            except ModelCallDenied:
                pass


@pytest.mark.parametrize("make_sink", [JSONLAuditSink, SQLiteAuditSink])
def test_identical_policy_changes_nothing_for_stateful_traffic(tmp_path, clock, make_sink):
    sink = make_sink(tmp_path / ("a.db" if make_sink is SQLiteAuditSink else "a.jsonl"))
    _record_stateful(sink, clock)
    denied = [e for e in sink.all_entries() if getattr(e, "outcome", None) == "deny"]
    reasons = " ".join(e.reason for e in denied)
    assert "rate limit" in reasons and "budget" in reasons and "circuit breaker" in reasons

    clock.now += 10**6  # replay happens much later
    report = replay(sink, _factory(STATEFUL))
    assert report.groups == [] and sum(report.changes.values()) == 0
    assert report.surfaces == {"tool": 36, "model": 36} and report.total == 72

    # `since` narrows what is compared, not what warms the state.
    recent = replay(sink, _factory(STATEFUL), since=1_700_000_000.0 + 48 * 3600)
    assert recent.total == 24 and recent.groups == []


def test_rate_limit_change(clock):
    sink = InMemoryAuditSink()
    _record_stateful(sink, clock)
    looser = json.loads(json.dumps(STATEFUL))
    looser["tool_policy"]["wrappers"][0]["max_calls"] = 100
    assert replay(sink, _factory(looser)).changes["newly_allowed"] > 0
    tighter = json.loads(json.dumps(STATEFUL))
    tighter["tool_policy"]["wrappers"][0]["max_calls"] = 1
    report = replay(sink, _factory(tighter))
    assert report.changes["newly_denied"] > 0 and report.changes["newly_allowed"] == 0
    # Counts and ids are blanked so one rule is one group.
    assert len(report.groups) == 1 and "exceeded: N calls" in report.groups[0].reason


def test_tightened_and_loosened_tiers_and_approval_outcomes():
    sink = InMemoryAuditSink()
    live = load_policies(_config())

    class Pending(AutoApprove):
        def request_approval(self, request, redacted_arguments):
            raise ApprovalPending(request.tool_name, "apr-1")

    _call(sink, live, "read", "low")
    _call(sink, live, "email", "medium")
    _call(sink, live, "email", "medium", approve=False)
    _call(sink, live, "email", "medium", handler=Pending())
    _call(sink, live, "delete", "high")
    assert [e.outcome for e in sink.all_entries()] == ["allow", "approved", "declined", "pending_approval", "deny"]
    assert sum(replay(sink, _factory(_config())).changes.values()) == 0

    report = replay(sink, _factory(_config({"low": "require_approval", "medium": "allow", "high": "allow"})))
    assert report.changes == {
        "newly_allowed": 1, "approval_dropped": 3, "newly_denied": 0, "newly_needs_approval": 1, "rerouted": 0,
    }
    assert [g.change for g in report.groups] == ["newly_allowed", "approval_dropped", "newly_needs_approval"]
    assert report.groups[0].name == "delete" and report.groups[0].old == "deny"
    assert report.to_dict()["groups"][1]["count"] == 3
    assert "newly_allowed" in render_replay_markdown(report)


def test_trifecta_added_uses_recorded_retrieval_labels():
    sink = InMemoryAuditSink()
    live = load_policies(_config())
    bot = Principal("bot", on_behalf_of=ALICE)
    FlowTracker(audit_sink=sink).add(bot, ["private_data"], "retrieval:doc-1")
    _call(sink, live, "fetch_url", who=bot)
    _call(sink, live, "send_email", who=bot)

    new = _config(tool=[{
        "type": "lethal_trifecta", "on_violation": "deny",
        "tool_capabilities": {"fetch_url": ["untrusted_content"], "send_email": ["external_communication"]},
    }])
    report = replay(sink, _factory(new))
    assert [(g.change, g.name) for g in report.groups] == [("newly_denied", "send_email")]


def test_breaker_driven_by_recorded_outcomes():
    sink = InMemoryAuditSink()
    live = load_policies(_config())
    for _ in range(3):
        _call(sink, live, "flaky", success=False, audit_outcomes=True)
    new = _config(tool=[{"type": "circuit_breaker", "failure_threshold": 2, "window_seconds": 600}])
    report = replay(sink, _factory(new))
    assert report.changes["newly_denied"] == 1 and "circuit breaker open" in report.groups[0].reason


def test_redacted_fields_counted_and_values_never_reported():
    sink = InMemoryAuditSink()
    policy = RedactingToolPolicy(RiskTierPolicy(TIERS), [ArgumentRedaction("ssn", "role:hr")])
    ToolGuard(policy=policy, audit_sink=sink, tool_name="lookup").authorize(ALICE, {"ssn": "123-45-6789"})
    report = replay(sink, _factory(_config({"low": "deny"})))
    assert report.redacted == 1 and report.groups[0].redacted == 1
    assert "1 decision(s) were judged on redacted arguments" in render_replay_markdown(report)
    assert "123-45-6789" not in json.dumps(report.to_dict()) + render_replay_markdown(report)


def test_hostile_names_are_escaped():
    sink = InMemoryAuditSink()
    _call(sink, load_policies(_config()), "x | y\n\x1b[2J<img> [a](http://e)")
    text = render_replay_markdown(replay(sink, _factory(_config({"low": "deny"}))))
    row = text.splitlines()[-1]
    assert "x \\| y" in row and "&lt;img&gt;" in row and "\\[a\\]" in row and "\x1b" not in text


def test_model_attributes_rerouting_and_missing_context():
    sink = InMemoryAuditSink()
    routes = {"chat": [{"model": "eu", "requires_attribute": "region:eu"}, {"model": "us"}]}
    config = _config(model={"base": {"type": "allowlist", "routes": routes}})
    eu = Principal("eve", {"region:eu"})
    assert ModelGuard(policy=load_policies(config).model_policy, audit_sink=sink).resolve(eu, "chat") == "eu"

    without = replay(sink, _factory(config))
    assert without.changes["rerouted"] == 1
    assert (without.groups[0].old_model, without.groups[0].new_model) == ("eu", "us")
    assert replay(sink, _factory(config), principals={"eve": eu}).groups == []

    residency = _config(model={
        "base": {"type": "allowlist", "routes": routes},
        "wrappers": [{"type": "residency", "allowed_by_jurisdiction": {"EU": {"eu": "adequacy"}}}],
    })
    report = replay(sink, _factory(residency))
    assert report.needs_context == 1 and report.total == 0 and report.groups == []


def test_policy_that_raises_is_a_deny():
    sink = InMemoryAuditSink()
    _call(sink, load_policies(_config()), "read")

    class Broken(RiskTierPolicy):
        def evaluate(self, request):
            raise KeyError("secret")

    def factory(clock):
        loaded = load_policies(_config())
        return type(loaded)(tool_policy=Broken({}))

    report = replay(sink, factory)
    assert report.changes["newly_denied"] == 1 and report.groups[0].reason.startswith("policy error (KeyError)")
    assert "secret" not in render_replay_markdown(report)


def test_denials_made_outside_the_policy_are_skipped():
    sink = InMemoryAuditSink()

    class Gate(RiskTierPolicy):
        def evaluate(self, request):
            decision = super().evaluate(request)
            return type(decision)("deny", "tool definition is not pinned and this session only allows pre-approved tools")

    try:
        ToolGuard(policy=Gate({}), audit_sink=sink, tool_name="t").authorize(ALICE, {})
    except ToolCallDenied:
        pass
    report = replay(sink, _factory(_config()))
    assert report.not_policy == 1 and report.groups == []


@pytest.mark.parametrize("filename", ["audit.jsonl", "audit.db"])
def test_cli_exit_codes(tmp_path, capsys, filename):
    path = tmp_path / filename
    sink = SQLiteAuditSink(path) if filename.endswith(".db") else JSONLAuditSink(path)
    _call(sink, load_policies(_config()), "delete", "high")
    same, loose = tmp_path / "same.json", tmp_path / "loose.json"
    same.write_text(json.dumps(_config()))
    loose.write_text(json.dumps(_config({"high": "allow"})))

    main(["replay", str(path), str(same), "--fail-on", "newly_allowed,newly_denied"])
    main(["replay", str(path), str(loose)])  # reporting alone never fails
    main(["replay", str(path), str(loose), "--fail-on", "newly_denied"])
    assert "newly_allowed" in capsys.readouterr().out
    for argv in (
        [str(path), str(loose), "--fail-on", "newly_allowed"],
        [str(path), str(same), "--fail-on", "newly_alowed"],
        [str(tmp_path / "missing.jsonl"), str(same)],
        [str(path), str(tmp_path / "missing.json")],
    ):
        with pytest.raises(SystemExit) as exit_info:
            main(["replay", *argv])
        assert exit_info.value.code not in (0, None)

    main(["replay", str(path), str(same), "--since-hours", "1", "--fail-on", "newly_allowed"])
    with pytest.raises(SystemExit):  # a gate that compared nothing didn't pass
        main(["replay", str(path), str(same), "--since-hours", "0", "--fail-on", "newly_allowed"])


EXAMPLE_POLICIES = Path(__file__).parent.parent / "examples" / "policies.yaml"


def test_cli_principals_with_example_policies(tmp_path, capsys):
    pytest.importorskip("yaml")
    path = tmp_path / "audit.jsonl"
    sink = JSONLAuditSink(path)
    live = load_policies(EXAMPLE_POLICIES)
    eve = Principal("eve", {"region:eu"})
    _call(sink, live, "search", who=eve)
    guard = ModelGuard(policy=live.model_policy, audit_sink=sink)
    assert guard.resolve(eve, "default-chat-model", context={"jurisdiction": "EU"}) == "eu-hosted"
    who = tmp_path / "who.yaml"
    who.write_text("eve: ['region:eu']\n")
    main(["replay", str(path), str(EXAMPLE_POLICIES), "--principals", str(who), "--fail-on",
          "newly_allowed,approval_dropped,newly_denied,newly_needs_approval,rerouted"])
    out = capsys.readouterr().out
    assert "0 of 1 decisions" in out and "1 call(s) not comparable" in out  # jurisdiction isn't recorded


def test_cli_principals_decide_attribute_routes(tmp_path):
    path = tmp_path / "audit.jsonl"
    config = _config(model={"base": {"type": "allowlist", "routes": {
        "chat": [{"model": "eu", "requires_attribute": "region:eu"}, {"model": "us"}]}}})
    policy_file, who = tmp_path / "p.json", tmp_path / "who.json"
    policy_file.write_text(json.dumps(config))
    who.write_text(json.dumps({"eve": ["region:eu"]}))
    ModelGuard(policy=load_policies(config).model_policy, audit_sink=JSONLAuditSink(path)).resolve(
        Principal("eve", {"region:eu"}), "chat"
    )
    gate = ["replay", str(path), str(policy_file), "--fail-on", "rerouted"]
    main([*gate, "--principals", str(who)])
    with pytest.raises(SystemExit):
        main(gate)


@pytest.mark.parametrize("content", ['["eve"]', '{"eve": "region:eu"}', '{"eve": [1]}', '{"": []}', "{nope"])
def test_cli_rejects_bad_principals_file(tmp_path, content):
    path, policy_file, who = tmp_path / "audit.jsonl", tmp_path / "p.json", tmp_path / "who.json"
    path.write_text("")
    policy_file.write_text(json.dumps(_config()))
    who.write_text(content)
    with pytest.raises(SystemExit) as exit_info:
        main(["replay", str(path), str(policy_file), "--principals", str(who)])
    assert str(who) in str(exit_info.value.code)


def test_load_policies_audit_sink_records_and_replay_never_writes(tmp_path):
    path = tmp_path / "audit.jsonl"
    sink = JSONLAuditSink(path)
    config = _config(tool=[{"type": "egress", "allowed_hosts": ["ok.example"]}, {"type": "sensitive_data"}])
    config["retrieval_policy"] = {
        "base": {"type": "allow_all"},
        "wrappers": [{"type": "sensitive_data"}, {"type": "flow_labels", "default_labels": ["private_data"]}],
    }
    live = load_policies(config, audit_sink=sink)
    RetrievalGuard(
        retriever=lambda q, k: [Document(id="1", content="mail bob@corp.example")],
        policy=live.retrieval_policy, audit_sink=sink,
    ).retrieve("q", principal=ALICE, k=1)
    _call(sink, live, "fetch_url")
    _call(sink, live, "send_email", arguments={"url": "https://evil.example"})
    _call(sink, live, "send_email", arguments={"note": "AKIA" + "Q7RBTXMZ4K2PLW9N"})
    _call(sink, live, "send_email")
    kinds = [e.to_dict()["kind"] for e in sink.all_entries()]
    assert {"flow_label", "egress", "sensitive_data"} <= set(kinds)
    surfaces = {e.to_dict().get("surface") for e in sink.all_entries()}
    assert {"retrieval", "tool_call"} <= surfaces

    new = json.loads(json.dumps(config))
    new["tool_policy"]["wrappers"].append({
        "type": "lethal_trifecta", "on_violation": "deny",
        "tool_capabilities": {"fetch_url": ["untrusted_content"], "send_email": ["external_communication"]},
    })
    new_file = tmp_path / "new.json"
    new_file.write_text(json.dumps(new))
    before = path.read_bytes()
    report = replay(sink, _factory(new))
    main(["replay", str(path), str(new_file)])
    assert path.read_bytes() == before
    # Only the last send_email was allowed before; the others were already refused.
    assert [(g.change, g.name, g.count) for g in report.groups] == [("newly_denied", "send_email", 1)]
