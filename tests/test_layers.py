"""Several sets of rules at once: which apply, which wins, what may loosen one."""

from __future__ import annotations

import copy
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from marshal_ai import (
    Document, InMemoryAuditSink, InMemoryState, ModelCallDenied, ModelGuard, PolicyConfigError, Principal,
    ToolCallDenied, ToolGuard, load_policies, load_project,
)
from marshal_ai.cli import main
from marshal_ai.layers import LayeredToolPolicy, Scope
from marshal_ai.tools import ToolCallRequest

EXAMPLE = Path(__file__).parent.parent / "examples" / "layered" / "policies.yaml"


def tiers(default="allow", wrappers=(), **table):
    return {"tool_policy": {"base": {"type": "risk_tier", "tiers": table, "default": default}, "wrappers": list(wrappers)}}


def day(offset: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=offset)).strftime("%Y-%m-%d")


def exception(**changes):
    return {"id": "x1", "layer": "team", "agent": "bot", "tool": "pay", "outcome": "allow", "approved_by": "ann",
            "reason": "backlog", "expires": day(3), **changes}


def rules(*layers, exceptions=()):
    return {"version": 1, "layers": list(layers), "exceptions": list(exceptions)}


def ask(source, principal="bot/1", tool="pay", tier="t", arguments=None, **context):
    who = principal if isinstance(principal, Principal) else Principal(principal)
    policy = load_policies(source).tool_policy if isinstance(source, dict) else source
    return policy.evaluate(ToolCallRequest(tool, arguments or {}, who, tier, context))


ALLOW, ASK, DENY = tiers("allow"), tiers("require_approval"), tiers("deny")


@pytest.mark.parametrize("answers, expected", [
    ((ALLOW, ALLOW), "allow"), ((ALLOW, ASK), "require_approval"), ((ASK, ALLOW), "require_approval"),
    ((DENY, ALLOW), "deny"), ((ALLOW, DENY), "deny"), ((ASK, DENY), "deny"),
])
def test_strictest_layer_wins_in_any_order(answers, expected):
    decision = ask(rules(*({"name": f"l{i}", "policy": p} for i, p in enumerate(answers))))
    assert decision.outcome == expected
    assert decision.reason.startswith("[l")


def test_no_applicable_layer_refuses():
    source = rules({"name": "other", "policy": ALLOW, "applies_to": {"agents": ["someone"]}})
    assert ask(source).outcome == "deny"
    assert ask(source, "someone/2").outcome == "allow"
    assert ask(source, "someone-else").outcome == "deny"  # a prefix isn't the agent


@pytest.mark.parametrize("scope, principal, jurisdiction, applies", [
    (Scope(attributes=frozenset({"region:eu"})), Principal("a", {"region:eu"}), None, True),
    (Scope(attributes=frozenset({"region:eu"})), Principal("a", {"region:us"}), None, False),
    (Scope(attributes=frozenset({"region:eu"})), Principal("a", {"team:x"}), None, True),  # region unknown
    (Scope(attributes=frozenset({"vip"})), Principal("a"), None, False),
    (Scope(attributes=frozenset({"region:eu"})), Principal("a", (), Principal("u", {"region:us"})), None, False),
    (Scope(attributes=frozenset({"region:eu"})), Principal("a", {"region:us"}, Principal("u", {"region:eu"})), None, True),
    (Scope(agents=frozenset({"b"})), Principal("a", (), Principal("b/7")), None, True),
    (Scope(jurisdictions=frozenset({"EU"})), Principal("a"), None, True),
    (Scope(jurisdictions=frozenset({"EU"})), Principal("a"), " eu ", True),
    (Scope(jurisdictions=frozenset({"EU"})), Principal("a"), ["US"], True),  # not a name: unknown
    (Scope(jurisdictions=frozenset({"EU"})), Principal("a"), "US", False),
    (Scope(agents=frozenset({"a"}), jurisdictions=frozenset({"EU"})), Principal("a"), "US", False),
])
def test_scope(scope, principal, jurisdiction, applies):
    assert scope.check(principal, "pay", jurisdiction)[0] is applies


def team(policy=DENY, **extra):
    return {"name": "team", "policy": policy, "exceptions_allowed": True, **extra}


def test_exception_covers_exactly_one_agent_and_tool():
    source = rules(team(), exceptions=[exception()])
    decision = ask(source)
    assert decision.outcome == "allow" and "'x1'" in decision.reason and "'ann'" in decision.reason
    assert ask(source, "bot2").outcome == "deny"
    assert ask(source, tool="wire").outcome == "deny"
    assert ask(source, Principal("other", (), Principal("bot"))).outcome == "deny"  # only the one acting


def test_exception_cannot_loosen_another_layer_or_a_limit_or_tighten():
    assert ask(rules({"name": "company", "policy": DENY}, team(), exceptions=[exception()])).outcome == "deny"
    limited = tiers("deny", [{"type": "rate_limit", "max_calls": 1, "window_seconds": 60}, {"type": "sensitive_data"}])
    policy = load_policies(rules(team(limited), exceptions=[exception()])).tool_policy
    assert ask(policy, arguments={"k": "AKIA" + "Z7" * 8}).outcome == "deny"
    fresh = load_policies(rules(team(limited), exceptions=[exception()])).tool_policy
    assert [ask(fresh).outcome, ask(fresh).outcome] == ["allow", "deny"]
    assert ask(rules(team(ALLOW), exceptions=[exception(outcome="require_approval")])).outcome == "allow"


def test_exception_runs_out_while_the_program_runs():
    now = [time.time()]
    policy = load_policies(rules(team(), exceptions=[exception(expires=day(1))]), clock=lambda: now[0]).tool_policy
    assert ask(policy).outcome == "allow"
    now[0] += 3 * 86400
    assert ask(policy).outcome == "deny"


@pytest.mark.parametrize("change, message", [
    ({"expires": day(800)}, "within"), ({"expires": "soon"}, "must be a day"),
    ({"expires": "2027-01-31T10:00:00"}, "offset"), ({"approved_by": "bot"}, "own exception"),
    ({"approved_by": "bot/9"}, "own exception"), ({"outcome": "deny"}, "outcome"), ({"layer": "nope"}, "no layer"),
    ({"reason": " "}, "line of text"), ({"tool": ["pay"]}, "line of text"),
])
def test_bad_exceptions_do_not_load(change, message):
    with pytest.raises(PolicyConfigError, match=message):
        load_policies(rules(team(), exceptions=[exception(**change)]))


def test_layer_must_permit_exceptions():
    with pytest.raises(PolicyConfigError, match="doesn't allow exceptions"):
        load_policies(rules({"name": "team", "policy": DENY}, exceptions=[exception()]))


@pytest.mark.parametrize("source, message", [
    ({"layers": []}, "expected a list"),
    ({"layers": [{"name": "a", "policy": {}}]}, "no rules"),
    ({"layers": [{"name": "a", "policy": ALLOW}] * 2}, "used twice"),
    ({"layers": [{"name": "a", "policy": ALLOW}], **DENY}, "holds no rules of its own"),
    ({"layers": [{"name": "a", "policy": ALLOW, "applies_to": {}}]}, "empty"),
    ({"layers": [{"name": "a", "policy": ALLOW, "applies_to": {"agent": ["b"]}}]}, "unknown key"),
    ({"layers": [{"name": "a", "policy": ALLOW, "applies_to": {"agents": "b"}}]}, "list of names"),
    ({"layers": [{"name": "a", "policy": {"layers": []}}]}, "unknown key"),
    ({"layers": [{"name": "a", "file": "x.json"}]}, "loaded from a file"),
    ({"layers": [{"name": "a", "policy": ALLOW, "exceptions_allowed": "yes"}]}, "true or false"),
    ({"exceptions": [], **ALLOW}, "unknown top-level"),
])
def test_bad_layers_do_not_load(source, message):
    with pytest.raises(PolicyConfigError, match=message):
        load_policies(source)


def test_layer_files_stay_in_the_folder(tmp_path):
    (tmp_path / "secret.json").write_text(json.dumps(ALLOW))
    folder = tmp_path / "project"
    folder.mkdir()
    (folder / "link.json").symlink_to(tmp_path / "secret.json")
    for name in ("../secret.json", str(tmp_path / "secret.json"), "link.json", "missing.json", 3):
        (folder / "p.json").write_text(json.dumps(rules({"name": "a", "file": name})))
        with pytest.raises(PolicyConfigError, match="not a file in this folder"):
            load_policies(folder / "p.json")


def test_version_follows_every_layer_file(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(ALLOW))
    (tmp_path / "p.json").write_text(json.dumps(rules({"name": "a", "file": "a.json"})))
    before = load_policies(tmp_path / "p.json").version
    (tmp_path / "a.json").write_text(json.dumps(DENY))
    assert load_policies(tmp_path / "p.json").version != before


def test_same_limit_in_two_layers_counts_separately_in_a_shared_store():
    limit = [{"type": "rate_limit", "max_calls": 2, "window_seconds": 60}]
    source = rules({"name": "a", "policy": tiers(wrappers=limit)}, {"name": "b", "policy": tiers(wrappers=limit)})
    policy = load_policies(source, state=InMemoryState()).tool_policy
    assert [ask(policy).outcome for _ in range(3)] == ["allow", "allow", "deny"]


def test_redaction_and_results_go_through_every_layer():
    hide = tiers(wrappers=[{"type": "redacting", "rules": [{"name": "iban", "requires_attribute": "x"}]}])
    small = tiers(wrappers=[{"type": "result_size", "max_chars": 5}])
    source = rules({"name": "a", "policy": hide, "applies_to": {"agents": ["bot"]}}, {"name": "b", "policy": small})
    sink = InMemoryAuditSink()
    guard = ToolGuard(lambda iban: "x" * 50, policy=load_policies(source).tool_policy, tool_name="pay", audit_sink=sink)
    with pytest.raises(ToolCallDenied, match="withheld"):
        guard.call(Principal("bot"), {"iban": "DE1"})
    assert "DE1" not in json.dumps([e.to_dict() for e in sink.all_entries()])


def test_refused_by_all_still_hides_arguments():
    hide = tiers(wrappers=[{"type": "redacting", "rules": [{"name": "iban", "requires_attribute": "x"}]}])
    policy = load_policies(rules({"name": "a", "policy": hide, "applies_to": {"agents": ["other"]}})).tool_policy
    assert policy.redact_arguments(ToolCallRequest("pay", {"iban": "DE1"}, Principal("bot"))) == {"iban": "[REDACTED]"}


def models(*names, wrappers=(), **routes):
    base = {"type": "allowlist", "routes": {"chat": [{"model": n} for n in names]}} if names else {"type": "allow_all"}
    return {"model_policy": {"base": base, "wrappers": list(wrappers)}}


def resolve(source, **context):
    return ModelGuard(policy=load_policies(source).model_policy).resolve(Principal("bot"), "chat", context)


def test_model_must_suit_every_layer():
    both = rules({"name": "co", "policy": models("us", "eu")},
                 {"name": "eu", "policy": models("eu"), "applies_to": {"jurisdictions": ["EU"]}})
    assert resolve(both, jurisdiction="US") == "us"
    assert resolve(both, jurisdiction="EU") == resolve(both) == "eu"
    with pytest.raises(ModelCallDenied, match="none of the models"):
        resolve(rules({"name": "a", "policy": models("us")}, {"name": "b", "policy": models("eu")}))


def test_limiting_model_layer_judges_the_real_model_and_counts_once():
    keep = [{"type": "residency", "allowed_by_jurisdiction": {"EU": {"eu": "hosted_in_eea"}}}]
    source = rules({"name": "co", "policy": models("us", "eu")}, {"name": "where", "policy": models(wrappers=keep)})
    assert resolve(source, jurisdiction="EU") == "eu"
    limit = [{"type": "rate_limit", "max_calls": 2, "window_seconds": 60}]
    policy = load_policies(rules({"name": "co", "policy": models("us", "eu")},
                                 {"name": "cap", "policy": models(wrappers=limit)})).model_policy
    guard = ModelGuard(policy=policy)
    assert guard.fallback_chain(Principal("bot"), "chat") == ["eu"]
    assert [guard.resolve(Principal("bot"), "chat") for _ in range(2)] == ["us", "us"]
    with pytest.raises(ModelCallDenied):
        guard.resolve(Principal("bot"), "chat")


def test_budget_in_a_layer_fills_from_reported_usage():
    budget = [{"type": "budget", "pricing": {"us": [1, 1]}, "limit_usd": 1}]
    guard = ModelGuard(policy=load_policies(rules(
        {"name": "co", "policy": models("us")}, {"name": "money", "policy": models(wrappers=budget)})).model_policy)
    assert guard.resolve(Principal("bot"), "chat") == "us"
    guard.record_usage(Principal("bot"), "us", 2000, 0)
    with pytest.raises(ModelCallDenied):
        guard.resolve(Principal("bot"), "chat")


def test_documents_need_every_layer():
    acl = {"retrieval_policy": {"base": {"type": "attribute", "default": "deny"}}}
    group = {"retrieval_policy": {"base": {"type": "group", "default": "allow"}}}
    policy = load_policies(rules({"name": "a", "policy": acl}, {"name": "b", "policy": group})).retrieval_policy
    who = Principal("u", {"role:hr"})
    assert policy.evaluate(who, {"acl": ["role:hr"]}).allowed
    assert not policy.evaluate(who, {"acl": ["role:hr"], "group": "x"}).allowed
    assert not policy.evaluate(who, {}).allowed
    assert policy.to_filter(who) is None
    assert policy.redact(who, Document("d1", "hi", {})).content == "hi"


def test_ai_act_ban_cannot_be_avoided_through_another_layer():
    use = {"name": "u", "agents": ["bot"], "purpose": "p", "role": "deployer", "risk": "not_high", "classified_by": "l"}
    act = {**tiers(wrappers=[{"type": "ai_act"}]), "ai_act": {"uses": [use]}}
    assert load_policies(rules({"name": "act", "policy": copy.deepcopy(act)})).ai_act is not None
    with pytest.raises(PolicyConfigError, match="another layer does"):
        load_policies(rules({"name": "act", "policy": copy.deepcopy(act)}, {"name": "m", "policy": models("us")}))


def test_explain_shows_every_layer():
    policy = load_policies(rules({"name": "co", "policy": DENY}, team(ALLOW, applies_to={"agents": ["x"]}))).tool_policy
    assert isinstance(policy, LayeredToolPolicy)
    first, second = policy.explain(ToolCallRequest("pay", {}, Principal("bot")))
    assert (first.applies, first.outcome) == (True, "deny")
    assert (second.applies, second.outcome, second.why) == (False, None, "only for x")


def run(capsys, *argv):
    main(["explain", *argv])
    return capsys.readouterr().out


def test_explain_command(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    where = ["--policy", str(EXAMPLE)]
    assert run(capsys, "issue_refund", "--agent", "support", "--tier", "low", *where).startswith("Allowed: support")
    assert "which means fast-eu" in run(capsys, "chat", "--model", "--jurisdiction", "EU", *where)
    flat = tmp_path / "flat.json"
    flat.write_text(json.dumps(DENY))
    assert run(capsys, "pay", "--policy", str(flat)).startswith("Refused")
    with pytest.raises(SystemExit, match="no rules about models"):
        main(["explain", "chat", "--model", "--policy", str(flat)])
    with pytest.raises(SystemExit, match="no rules file"):
        main(["explain", "pay"])


def test_project_passes_who_and_where(tmp_path):
    (tmp_path / "p.json").write_text(json.dumps(rules(
        {"name": "co", "policy": ALLOW},
        {"name": "eu", "policy": DENY, "applies_to": {"attributes": ["region:eu"]}},
        {"name": "de", "policy": DENY, "applies_to": {"jurisdictions": ["DE"]}})))
    (tmp_path / "marshal.json").write_text(json.dumps(
        {"policy": "p.json", "tools": {"pay": ["none"]}, "trails": {"app": "audit.jsonl"}}))
    project = load_project(tmp_path / "marshal.json", attributes=["region:us"])
    assert project.run_tool("1", lambda: "ok", "pay", {}, context={"jurisdiction": "FR"}) == "ok"
    with pytest.raises(ToolCallDenied, match=r"\[de\]"):
        project.run_tool("1", lambda: "ok", "pay", {})
    with pytest.raises(ToolCallDenied, match=r"\[eu\]"):
        project.run_tool("1", lambda: "ok", "pay", {}, context={"jurisdiction": "FR"},
                         on_behalf_of=Principal("ann", {"region:eu"}))
