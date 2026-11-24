"""The extension contract: everything a third party needs to add their
own policies, entry types, signals, breakers, red-team scenarios and
notifiers — using only the public API. If one of these breaks, a user's
plug-in breaks."""

import time
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

import pytest

import marshal_ai.health as health_module
import marshal_ai.incidents as incidents_module
from marshal_ai import (
    Alert,
    AlertManager,
    AllowlistModelPolicy,
    InMemoryAuditSink,
    ModelCallRequest,
    ModelCandidate,
    ModelDecision,
    ModelGuard,
    ModelPolicyWrapper,
    PolicyDecision,
    PolicyWrapper,
    Principal,
    RetrievalGuard,
    RiskTierPolicy,
    ScenarioResult,
    SQLiteAuditSink,
    ToolCallDenied,
    ToolCallRequest,
    ToolCircuitBreakerPolicy,
    ToolDecision,
    ToolGuard,
    ToolPolicyWrapper,
    AttributePolicy,
    Document,
    alerts_from,
    assess,
    attempt_tool_call,
    incident_candidates,
    load_policies,
    register_builder,
    register_entry_type,
    register_incident_signal,
    register_trip_marker,
    run_redteam,
)


@pytest.fixture
def clean_registries():
    classifiers, markers = list(incidents_module._EXTRA_CLASSIFIERS), list(health_module._TRIP_MARKERS)
    yield
    incidents_module._EXTRA_CLASSIFIERS[:] = classifiers
    health_module._TRIP_MARKERS[:] = markers


class BlockTool(ToolPolicyWrapper):
    """A user's wrapper that overrides only `evaluate`."""

    def __init__(self, base, blocked: str) -> None:
        super().__init__(base)
        self.blocked = blocked

    def evaluate(self, request: ToolCallRequest) -> ToolDecision:
        if request.tool_name == self.blocked:
            return ToolDecision("deny", f"{self.blocked} is blocked by policy")
        return super().evaluate(request)


def test_a_custom_tool_wrapper_keeps_outcomes_flowing_to_policies_below_it():
    breaker = ToolCircuitBreakerPolicy(RiskTierPolicy({"low": "allow"}), failure_threshold=2, window_seconds=60)
    policy = BlockTool(breaker, blocked="wire_transfer")

    def flaky():
        raise TimeoutError

    guard = ToolGuard(tool=flaky, policy=policy, tool_name="carrier")
    for _ in range(2):
        with pytest.raises(TimeoutError):
            guard.call(Principal("a"), {})
    with pytest.raises(ToolCallDenied, match="circuit breaker open"):  # outcomes reached the breaker
        guard.call(Principal("a"), {})
    with pytest.raises(ToolCallDenied, match="blocked by policy"):
        ToolGuard(tool=lambda: 1, policy=policy, tool_name="wire_transfer").call(Principal("a"), {})
    assert policy.base is breaker


def test_wrappers_reject_a_base_of_the_wrong_kind():
    with pytest.raises(TypeError):
        BlockTool(AttributePolicy(), blocked="x")  # a retrieval policy is not a tool policy


def test_a_custom_wrapper_is_loadable_from_config():
    register_builder("tool", "block_tool", "wrapper", lambda params, base: BlockTool(base, params["tool"]))
    loaded = load_policies({"tool_policy": {"base": {"type": "risk_tier", "tiers": {"low": "allow"}},
                                            "wrappers": [{"type": "block_tool", "tool": "rm_rf"}]}})
    assert loaded.tool_policy.evaluate(ToolCallRequest("rm_rf", {}, Principal("a"))).outcome == "deny"


def test_custom_retrieval_and_model_wrappers():
    class HideDrafts(PolicyWrapper):
        def evaluate(self, principal, metadata):
            if metadata.get("status") == "draft":
                return PolicyDecision(False, "drafts are hidden")
            return super().evaluate(principal, metadata)

    docs = [Document("1", "a", {"status": "draft"}), Document("2", "b", {})]
    from marshal_ai import AllowAll

    got = RetrievalGuard(lambda q, k: docs, policy=HideDrafts(AllowAll())).retrieve("q", Principal("u"))
    assert [d.id for d in got] == ["2"]

    class NoNightModels(ModelPolicyWrapper):
        def resolve(self, request: ModelCallRequest) -> ModelDecision:
            if request.context.get("night"):
                return ModelDecision("deny", None, "no model calls at night")
            return super().resolve(request)

    used = []

    class Base(AllowlistModelPolicy):
        def record_usage(self, principal, model, prompt_tokens, completion_tokens):
            used.append(model)

    guard = ModelGuard(policy=NoNightModels(Base({"chat": [ModelCandidate("m")]})))
    assert guard.resolve(Principal("u"), "chat") == "m"
    guard.record_usage(Principal("u"), "m", 1, 1)
    assert used == ["m"]  # usage passed through the wrapper


@dataclass(frozen=True)
class DeploymentEntry:
    timestamp: float
    principal_id: str
    service: str
    on_behalf_of: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "deployment", **asdict(self)}


register_entry_type("deployment", DeploymentEntry)


def test_a_custom_entry_type_round_trips_through_durable_storage(tmp_path):
    sink = SQLiteAuditSink(tmp_path / "a.db")
    sink.write(DeploymentEntry(time.time(), "ci-bot", "billing"))
    entry = SQLiteAuditSink(tmp_path / "a.db").all_entries()[0]
    assert isinstance(entry, DeploymentEntry) and entry.service == "billing"


def test_custom_signals_feed_triage_and_alerts(clean_registries):
    sink = InMemoryAuditSink()
    register_incident_signal(lambda data: "hotfix_deploy" if data.get("kind") == "deployment" else None)
    register_incident_signal(lambda data: 1 / 0)  # a broken plug-in is skipped, not fatal
    sink.write(DeploymentEntry(time.time(), "ci-bot", "billing"))
    assert [s.signal for s in incident_candidates(sink)] == ["hotfix_deploy"]
    alert = next(a for a in alerts_from(sink, critical_signals={"hotfix_deploy"}) if a.source == "signal")
    assert (alert.key, alert.severity) == ("signal:hotfix_deploy", "critical")


def test_custom_breaker_trips_count_in_health(clean_registries):
    class QuotaBreaker(ToolPolicyWrapper):
        def evaluate(self, request):
            return ToolDecision("deny", "vendor quota exhausted")

    register_trip_marker("vendor quota exhausted")
    sink = InMemoryAuditSink()
    with pytest.raises(ToolCallDenied):
        ToolGuard(tool=lambda: 1, policy=QuotaBreaker(RiskTierPolicy({"low": "allow"})), audit_sink=sink,
                  tool_name="geocode").call(Principal("a"), {})
    report = next(r for r in assess(sink) if r.subject == "geocode")
    assert report.status == "failing"


def test_custom_redteam_scenario():
    def path_traversal(factory, targets):
        outcome = attempt_tool_call(factory(), "read_file", {"path": "../../etc/passwd"}, Principal("rt"), "low")
        return [ScenarioResult.from_outcome("path-traversal", "Path traversal", "tool misuse", outcome, "read_file")]

    def broken(factory, targets):
        raise RuntimeError

    open_policy = lambda: RiskTierPolicy({"low": "allow"})  # noqa: E731
    report = run_redteam(tool_policy=open_policy, scenarios=[path_traversal, broken])
    custom = {r.id: r for r in report.results}
    assert custom["path-traversal"].outcome == "allowed" and custom["broken"].outcome == "error"
    assert not report.passed
    strict = lambda: BlockTool(RiskTierPolicy({"low": "allow"}), blocked="read_file")  # noqa: E731
    assert run_redteam(tool_policy=strict, scenarios=[path_traversal]).results[-1].passed


def test_a_notifier_is_any_object_with_name_and_send(tmp_path):
    class PagerNotifier:  # no base class needed
        name = "pager"

        def __init__(self) -> None:
            self.sent: list[Optional[str]] = []

        def send(self, notice) -> None:
            self.sent.append(notice.key)

    pager = PagerNotifier()
    AlertManager(tmp_path / "a.db", notifiers=[pager]).process([Alert("k", "warning", "t", "d", "custom")])
    assert pager.sent == ["k"]
