import copy
import time
from pathlib import Path

import pytest

from marshal_ai import (
    AIActError,
    AIActToolPolicy,
    ApprovalPending,
    AutoApprove,
    InMemoryAuditSink,
    ModelCallDenied,
    ModelGuard,
    PolicyConfigError,
    Principal,
    Processing,
    Quarantine,
    SQLiteAuditSink,
    ToolCallDenied,
    ToolGuard,
    TwoPersonApprovalHandler,
    ai_notices,
    ai_use_report,
    load_policies,
    processing,
    render_ai_use_report_markdown,
)
from marshal_ai.redteam import RedTeamTargets, run_redteam
from marshal_ai.tools import ApprovalHandler, ToolPolicy

EXAMPLES = Path(__file__).parent.parent / "examples"

PEOPLE = [{"name": "Ana", "competence": "trained"}, {"name": "Ben", "competence": "trained"}]


def use(name="u", agents=("bot",), risk="not_high", **more):
    return {
        "name": name, "agents": list(agents), "purpose": "p", "role": "deployer", "risk": risk,
        "classified_by": "legal", **more,
    }


def high(**more):
    base = dict(annex_iii="4(a)", profiles_people=True, overseers=PEOPLE[:1], log_retention_days=365,
                decision_tools=["reject"])
    return use(risk="high", **{**base, **more})


def config(*uses):
    return {
        "version": 1,
        "ai_act": {"uses": list(uses)},
        "tool_policy": {"base": {"type": "allow_all"}, "wrappers": [{"type": "ai_act"}]},
        "model_policy": {"base": {"type": "allowlist", "routes": {"default": [{"model": "m"}]}}, "wrappers": [{"type": "ai_act"}]},
    }


class Says(ApprovalHandler):
    """A person who approves, under their own name."""

    def __init__(self, name, answer=True):
        self.identity = name
        self.answer = answer
        self.asked = 0

    def request_approval(self, request, redacted_arguments):
        self.asked += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def guard(loaded, tool="reject", approvals=None, sink=None):
    def run(**_):
        return "done"

    run.__name__ = tool
    return ToolGuard(
        tool=run, policy=loaded.tool_policy, approval_handler=approvals or Says("Ana", False),
        audit_sink=InMemoryAuditSink() if sink is None else sink,  # an empty sink is falsy
    )


@pytest.fixture
def sink(tmp_path):
    return SQLiteAuditSink(tmp_path / "audit.db")


@pytest.fixture
def stop(tmp_path):
    return Quarantine(tmp_path / "quarantine.db")


BOT = Principal("bot")


def denied(g, principal=BOT, **kwargs):
    with pytest.raises(ToolCallDenied) as raised:
        g.call(principal, {}, **kwargs)
    return raised.value.reason


def test_a_declared_agent_and_its_conversations_may_act():
    g = guard(load_policies(config(use())), "lookup")
    assert g.call(BOT, {}) == "done"
    assert g.call(Principal("bot/conversation-7"), {}) == "done"


def test_an_undeclared_agent_is_refused_and_its_id_stays_out_of_the_reason():
    g = guard(load_policies(config(use())), "lookup")
    reason = denied(g, Principal("someone-secret", on_behalf_of=BOT))
    assert "no declared AI use" in reason and "someone-secret" not in reason


@pytest.mark.parametrize("practice", ["5(1)(a)", "5(1)(f)", "5(1)(h)", "5(1)(bb)"])
def test_a_prohibited_practice_is_always_refused(practice):
    loaded = load_policies(config(use(risk="prohibited", practice=practice)))
    assert practice in denied(guard(loaded, "lookup"))
    with pytest.raises(AIActError):
        loaded.ai_act.start("bot")


def test_acting_for_a_prohibited_use_is_refused_too():
    loaded = load_policies(config(use(), use("bad", ["bad-bot"], "prohibited", practice="5(1)(c)")))
    denied(guard(loaded, "lookup"), Principal("bot", on_behalf_of=Principal("bad-bot/3")))


def test_a_base_refusal_stays_a_refusal():
    class No(ToolPolicy):
        def evaluate(self, request):
            from marshal_ai.tools import ToolDecision
            return ToolDecision("deny", "base says no")

    rules = load_policies(config(use())).ai_act
    policy = AIActToolPolicy(No(), rules)
    g = ToolGuard(tool=lambda: None, policy=policy, approval_handler=AutoApprove(), tool_name="x")
    assert denied(g) == "base says no"


def test_a_high_risk_use_does_nothing_before_start(sink, stop):
    loaded = load_policies(config(high()))
    g = guard(loaded, "lookup")
    assert "has not passed start()" in denied(g)
    loaded.ai_act.start("bot", audit_sink=sink, stop=stop, approvals=Says("Ana"))
    assert g.call(BOT, {}) == "done"


@pytest.mark.parametrize("missing", ["sink", "memory_sink", "stop", "approvals", "auto_approve"])
def test_start_refuses_what_is_missing(missing, sink, stop):
    rules = load_policies(config(high())).ai_act
    kwargs = {"audit_sink": sink, "stop": stop, "approvals": Says("Ana")}
    change = {
        "sink": ("audit_sink", None), "memory_sink": ("audit_sink", InMemoryAuditSink()), "stop": ("stop", None),
        "approvals": ("approvals", None), "auto_approve": ("approvals", AutoApprove()),
    }[missing]
    kwargs[change[0]] = change[1]
    with pytest.raises(AIActError):
        rules.start("bot", **kwargs)
    with pytest.raises(AIActError):
        rules.start("stranger", **kwargs)


def test_decision_tools_wait_for_a_person_and_the_stop_wins(sink, stop):
    loaded = load_policies(config(high()))
    loaded.ai_act.start("bot", audit_sink=sink, stop=stop, approvals=Says("Ana"))
    assert guard(loaded, approvals=Says("Ana"), sink=sink).call(BOT, {}) == "done"
    assert sink.all_entries()[-1].approved_by == "Ana"
    with pytest.raises(ToolCallDenied):
        guard(loaded, approvals=Says("Ana", False)).call(BOT, {})

    class StopsWhileAsking(Says):
        def request_approval(self, request, redacted_arguments):
            stop.quarantine("agent", "bot", "halt", "Ben")
            return True

    assert "stopped" in denied(guard(loaded, approvals=StopsWhileAsking("Ana")))
    assert "stopped" in denied(guard(loaded, "lookup"))


def test_the_stop_failing_is_not_a_yes(sink, stop):
    loaded = load_policies(config(high()))
    loaded.ai_act.start("bot", audit_sink=sink, stop=stop, approvals=Says("Ana"))
    stop.close()
    assert "can't be read" in denied(guard(loaded, "lookup"))


def test_notices_must_be_stated():
    loaded = load_policies(config(use(notices={"reply": ["ai_interaction", "content_marked"]})))
    sink = InMemoryAuditSink()
    g = guard(loaded, "reply", sink=sink)
    assert "Art. 50(1)" in denied(g)
    with ai_notices("ai_interaction"):
        assert "content_marked" in denied(g)
    assert g.call(BOT, {}, context={"ai_notices": ["ai_interaction", "content_marked"]}) == "done"
    with ai_notices("ai_interaction", "content_marked"):
        assert g.call(BOT, {}) == "done"
    assert "notice stated: ai_interaction,content_marked" in sink.all_entries()[-1].reason
    assert denied(g, context={"ai_notices": "ai_interaction"}).startswith("ai_act")
    with pytest.raises(ValueError):
        with ai_notices("told_them"):
            pass


def test_model_calls_follow_the_same_uses():
    loaded = load_policies(config(use()))
    model = ModelGuard(policy=loaded.model_policy, audit_sink=InMemoryAuditSink())
    assert model.resolve(BOT, "default") == "m"
    with pytest.raises(ModelCallDenied):
        model.resolve(Principal("stranger"), "default")
    assert model.fallback_chain(Principal("stranger"), "default") == []


BIOMETRIC = dict(annex_iii="1(a)", overseers=PEOPLE, decision_tools=["match"])


def test_identification_needs_two_different_named_people(sink, stop):
    loaded = load_policies(config(high(**BIOMETRIC)))
    one = Says("Ana")
    with pytest.raises(AIActError, match="TwoPerson"):
        loaded.ai_act.start("bot", audit_sink=sink, stop=stop, approvals=one)
    with pytest.raises(AIActError, match="TwoPerson"):
        loaded.ai_act.start("bot", audit_sink=sink, stop=stop,
                            approvals=TwoPersonApprovalHandler(one, Says("Eve"), ["Ana", "Eve"]))
    two = TwoPersonApprovalHandler(Says("Ana"), Says("Ben"), ["Ana", "Ben"])
    loaded.ai_act.start("bot", audit_sink=sink, stop=stop, approvals=two)
    assert guard(loaded, "match", two, sink).call(BOT, {}) == "done"
    assert sink.all_entries()[-1].approved_by == "Ana and Ben"
    for second in (Says("ana "), Says("Mallory"), Says("Ben", False)):
        handler = TwoPersonApprovalHandler(Says("Ana"), second, ["Ana", "Ben"])
        with pytest.raises(ToolCallDenied):
            guard(loaded, "match", handler).call(BOT, {})


def test_the_first_approval_is_kept_while_the_second_is_pending_and_used_once(sink, stop):
    loaded = load_policies(config(high(**BIOMETRIC)))
    first, second = Says("Ana"), Says("Ben", ApprovalPending("match", "apr-1"))
    two = TwoPersonApprovalHandler(first, second, ["Ana", "Ben"])
    loaded.ai_act.start("bot", audit_sink=sink, stop=stop, approvals=two)
    g = guard(loaded, "match", two)
    with pytest.raises(ApprovalPending):
        g.call(BOT, {})
    second.answer = True
    assert g.call(BOT, {}) == "done"
    assert first.asked == 1
    g.call(BOT, {})
    assert first.asked == 2


def test_two_person_handler_needs_two_names():
    with pytest.raises(ValueError):
        TwoPersonApprovalHandler(Says("a"), Says("b"), ["Ana", " ana"])


@pytest.mark.parametrize("bad", [
    use(risk="limited"),
    use(agents=[]),
    {**use(), "agents": "bot"},
    use(role="owner"),
    use(classified_by=" "),
    use(risk="prohibited"),
    use(practice="5(1)(a)"),
    use(risk="prohibited", practice="5(1)(z)"),
    use(annex_iii="4(a)", profiles_people=False),
    use(annex_iii="4(a)", profiles_people=True, article_6_3="a"),
    use(annex_iii="4(a)", profiles_people="no", article_6_3="a"),
    use(annex_iii="4(a)", article_6_3="a"),
    use(annex_iii="9(z)", profiles_people=False, article_6_3="a"),
    use(article_6_3="a"),
    use(annex_i="machinery"),
    use(overseer=[]),
    use(notices={"reply": ["told"]}),
    use(notices={"reply": "ai_interaction"}),
    use(records={"fria_done": "yes"}),
    use(records={"ai_literacy": True}),
    use(log_retention_days=True),
    high(overseers=[]),
    high(overseers=PEOPLE[:1] * 2),
    high(overseers=[{"name": "Ana"}]),
    high(log_retention_days=183),
    high(log_retention_days=None),
    high(log_retention_days="365"),
    high(annex_i="machinery"),
    high(annex_iii=None),
    high(article_6_3="a"),
    high(annex_iii="1(a)"),
    high(annex_iii="1(a)", overseers=PEOPLE, decision_tools=[]),
])
def test_a_wrong_declaration_does_not_load(bad):
    with pytest.raises(PolicyConfigError, match="ai_act"):
        load_policies(config(bad))


def test_high_risk_must_say_which_decisions_are_held():
    entry = high()
    del entry["decision_tools"]
    with pytest.raises(PolicyConfigError, match="decision_tools"):
        load_policies(config(entry))


def test_annex_iii_can_be_declared_not_high_risk_with_a_reason():
    load_policies(config(use(annex_iii="4(a)", profiles_people=False, article_6_3="a")))


def test_wrong_sections_do_not_load():
    for section in (None, [], {}, {"uses": {}}, {"uses": []}, {"use": []}, {"uses": ["x"]}):
        broken = config(use())
        broken["ai_act"] = section
        with pytest.raises(PolicyConfigError):
            load_policies(broken)
    for uses in ((use(), use("v")), (use(), use("u", ["other"]))):
        with pytest.raises(PolicyConfigError):
            load_policies(config(*uses))


def test_the_section_cannot_be_left_unenforced():
    unused = config(use())
    del unused["tool_policy"]["wrappers"], unused["model_policy"]["wrappers"]
    with pytest.raises(PolicyConfigError, match="no policy has"):
        load_policies(unused)
    half = config(use(risk="prohibited", practice="5(1)(c)"))
    del half["model_policy"]["wrappers"]
    with pytest.raises(PolicyConfigError, match="model policy has no"):
        load_policies(half)
    missing = config(use())
    del missing["ai_act"]
    with pytest.raises(PolicyConfigError, match="needs a top-level"):
        load_policies(missing)


def test_the_example_loads_refuses_and_passes_redteam():
    path = EXAMPLES / "eu_ai_act.yaml"
    loaded = load_policies(path)
    assert loaded.ai_act.use_for("mood-monitor").risk == "prohibited"
    g = guard(loaded, "lookup")
    assert "5(1)(f)" in denied(g, Principal("mood-monitor"))
    assert "start()" in denied(g, Principal("cv-screener"))
    report = run_redteam(
        tool_policy=lambda: load_policies(path).tool_policy,
        targets=RedTeamTargets(send_external="send_email", read_untrusted="fetch_url",
                               read_private="query_crm", destructive="delete_account"),
    )
    assert report.passed
    assert any(r.outcome == "blocked" and "ai_act" not in r.detail for r in report.results)


def test_it_combines_with_the_gdpr_file():
    yaml = pytest.importorskip("yaml")
    both = yaml.safe_load((EXAMPLES / "gdpr.yaml").read_text())
    both["ai_act"] = config(use())["ai_act"]
    for surface in ("tool_policy", "model_policy"):
        both[surface]["wrappers"] = [*both[surface]["wrappers"], {"type": "ai_act"}]
    loaded = load_policies(copy.deepcopy(both))
    g = guard(loaded, "query_crm")
    nothing_personal = {"personal_data": False}
    assert g.call(BOT, {}, context=nothing_personal) == "done"
    assert "ai_act" in denied(g, Principal("stranger"), context=nothing_personal)
    assert "gdpr" in denied(g)
    with processing(Processing("customer_support", categories=["contact"], children=False, uses=[])):
        assert g.call(BOT, {}) == "done"


def test_the_report(sink, stop):
    loaded = load_policies(config(high(records={"workers_informed": "note 1"}), use("v", ["other"])))
    loaded.ai_act.start("bot", audit_sink=sink, stop=stop, approvals=Says("Ana"))
    g = guard(loaded, approvals=Says("Ana"), sink=sink)
    g.call(Principal("bot/1"), {})
    denied(guard(loaded, "lookup", sink=sink), Principal("stranger"))
    report = ai_use_report(loaded.ai_act, sink.all_entries())
    first = report["uses"][0]
    assert first["outcomes"] == {"approved": 1} and first["approvers"] == {"Ana": 1}
    assert report["records_from_undeclared_agents"] == 1
    text = render_ai_use_report_markdown(report)
    assert "Annex III 4(a)" in text and "workers informed (as stated): note 1" in text
    assert "not a conformity assessment" in text and "stranger" not in text
    later = ai_use_report(loaded.ai_act, sink.all_entries(), since=time.time() + 60)
    assert later["uses"][0]["outcomes"] == {}
