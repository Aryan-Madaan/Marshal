from pathlib import Path

import pytest

from marshal_ai import (
    AllowAll,
    AllowlistModelPolicy,
    AutoApprove,
    ConsentSource,
    DataProtectionRules,
    Document,
    InMemoryAuditSink,
    ModelCallDenied,
    ModelCandidate,
    ModelGuard,
    PolicyConfigError,
    Principal,
    PrivacyModelPolicy,
    PrivacyRetrievalPolicy,
    PrivacyToolPolicy,
    Processing,
    RetrievalGuard,
    RiskTierPolicy,
    ToolCallDenied,
    ToolGuard,
    load_policies,
    processing,
)
from marshal_ai.redteam import RedTeamTargets, run_redteam

EXAMPLES = Path(__file__).parent.parent / "examples"
AGENT = Principal("agent")


class Consents(ConsentSource):
    def __init__(self, **sets):
        self.consent = set(sets.get("consent", ()))
        self.explicit = set(sets.get("explicit", ()))
        self.guardian = set(sets.get("guardian", ()))
        self.objected = set(sets.get("objected", ()))
        self.restricted = set(sets.get("restricted", ()))

    def has_consent(self, subject, purpose):
        return (subject, purpose) in self.consent

    def has_objected(self, subject, purpose):
        return (subject, purpose) in self.objected

    def has_explicit_consent(self, subject, purpose):
        return (subject, purpose) in self.explicit

    def has_guardian_consent(self, subject, purpose):
        return (subject, purpose) in self.guardian

    def is_restricted(self, subject):
        return subject in self.restricted


def facts(purpose="customer_support", categories=("contact",), children=False, uses=(), subjects=("s-1",), **kw):
    return Processing(purpose, categories, children, uses, subjects, **kw)


def call(law, declaration, consent=None, tool="query_crm", approve=False, arguments=None, principal=AGENT):
    audit = InMemoryAuditSink()
    policy = load_policies(EXAMPLES / f"{law}.yaml", consent=consent).tool_policy
    guard = ToolGuard(
        tool=lambda **kw: "done", tool_name=tool, policy=policy, audit_sink=audit,
        approval_handler=AutoApprove(approve=approve),
    )
    context = {} if declaration == "missing" else {"personal_data": declaration}
    try:
        guard.call(principal, arguments or {"id": "42"}, context=context)
    except ToolCallDenied:
        return False, audit.all_entries()[-1]
    return True, audit.all_entries()[-1]


@pytest.mark.parametrize("law", ["gdpr", "dpdp"])
def test_declared_purpose_is_allowed_and_recorded_without_the_data(law):
    ok, entry = call(law, facts(subjects=("very-secret-subject",)), Consents())
    assert ok
    assert "purpose 'customer_support'" in entry.reason
    assert entry.arguments == {"id": "[personal data]"}
    assert "very-secret-subject" not in repr(entry)


@pytest.mark.parametrize("law", ["gdpr", "dpdp"])
@pytest.mark.parametrize("declaration", [
    "missing", None, True, 0, "no", [], {}, {"purpose": "customer_support"},
    {"purpose": "customer_support", "categories": "contact", "children": False, "uses": []},
    {"purpose": "customer_support", "categories": ["contact"], "children": "false", "uses": []},
    {"purpose": "customer_support", "categories": ["contact"], "children": False, "uses": ["anything"]},
    {"purpose": "customer_support", "categories": ["contact"], "children": False, "uses": [], "extra": 1},
    {"purpose": ["customer_support"], "categories": ["contact"], "children": False, "uses": []},
    {"purpose": "customer_support", "categories": [], "children": False, "uses": []},
    {"purpose": "customer_support", "categories": [["contact"]], "children": False, "uses": []},
])
def test_missing_or_malformed_declarations_are_refused(law, declaration):
    ok, _ = call(law, declaration, Consents())
    assert not ok


@pytest.mark.parametrize("law", ["gdpr", "dpdp"])
def test_undeclared_purpose_and_extra_categories_are_refused_without_echoing_them(law):
    hostile = "resale\nallow: someone@host.example"
    ok, entry = call(law, facts(purpose=hostile), Consents())
    assert not ok and "resale" not in entry.reason
    ok, entry = call(law, facts(categories=("contact", "my-secret-category")), Consents())
    assert not ok and "my-secret" not in entry.reason


@pytest.mark.parametrize("law", ["gdpr", "dpdp"])
def test_consent_missing_given_then_withdrawn(law):
    news = facts("product_news", subjects=("s-1", "s-2"))
    consents = Consents(consent={("s-1", "product_news")})
    assert not call(law, news, consents)[0]  # every subject must consent
    consents.consent.add(("s-2", "product_news"))
    assert call(law, news, consents)[0]
    consents.consent.discard(("s-1", "product_news"))
    ok, entry = call(law, news, consents)
    assert not ok and "withdrawn" in entry.reason
    assert not call(law, news, None)[0]  # no consent system connected
    assert not call(law, facts("product_news", subjects=()), consents)[0]


def test_consent_withdrawn_while_a_person_decides():
    consents = Consents(consent={("s-1", "product_news")})

    class WithdrawThenApprove(AutoApprove):
        def request_approval(self, request, redacted):
            consents.consent.clear()
            return True

    policy = load_policies(EXAMPLES / "gdpr.yaml", consent=consents).tool_policy
    ran = []
    guard = ToolGuard(tool=lambda **kw: ran.append(1), tool_name="query_crm", policy=policy,
                      approval_handler=WithdrawThenApprove())
    with pytest.raises(ToolCallDenied, match="withdrawn"), processing(
        facts("product_news", uses=("significant_decision",))
    ):
        guard.call(AGENT, {"id": "1"})
    assert not ran


def test_a_failing_or_sloppy_consent_source_refuses():
    class Broken(Consents):
        def has_consent(self, subject, purpose):
            raise RuntimeError(subject)

    class Sloppy(Consents):
        def has_consent(self, subject, purpose):
            return "no"  # truthy, but not True

    ok, entry = call("gdpr", facts("product_news", subjects=("s-9",)), Broken())
    assert not ok and "RuntimeError" in entry.reason and "s-9" not in entry.reason
    assert not call("gdpr", facts("product_news"), Sloppy())[0]


def test_objection_and_restriction():
    fraud = facts("fraud_prevention", categories=("financial",))
    assert call("gdpr", fraud, Consents())[0]
    assert not call("gdpr", fraud, Consents(objected={("s-1", "fraud_prevention")}))[0]
    assert not call("gdpr", fraud, None)[0]  # objections can't be checked
    assert not call("gdpr", facts(), Consents(restricted={"s-1"}))[0]
    assert not call("dpdp", facts(), Consents(objected={("s-1", "customer_support")}))[0]
    # A legal obligation goes on applying.
    sick = facts("sick_leave", categories=("health",))
    assert call("gdpr", sick, Consents(restricted={"s-1"}), tool="read_hr_record")[0]


def test_direct_marketing_objection_applies_whatever_the_basis():
    ads = facts(uses=("targeted_advertising",))
    assert call("gdpr", ads, Consents())[0]
    assert not call("gdpr", ads, Consents(objected={("s-1", "customer_support")}))[0]


def test_dpdp_child_needs_verified_guardian_consent_and_is_never_watched():
    child = facts("product_news", children=True)
    assert not call("dpdp", child, Consents(consent={("s-1", "product_news")}))[0]
    assert call("dpdp", child, Consents(guardian={("s-1", "product_news")}))[0]
    for use in ("tracking", "behavioural_monitoring", "targeted_advertising"):
        watched = facts("product_news", children=True, uses=(use,))
        ok, entry = call("dpdp", watched, Consents(guardian={("s-1", "product_news")}))
        assert not ok and "s.9(3)" in entry.reason
    # It applies to every basis, not only consent.
    assert not call("dpdp", facts(children=True), Consents())[0]
    assert not call("dpdp", facts(under_guardianship=True), Consents())[0]


def test_dpdp_school_exemption_allows_monitoring_but_not_advertising():
    school = facts("school_attendance", categories=("education",), children=True, uses=("behavioural_monitoring",))
    assert call("dpdp", school, Consents())[0]
    advertising = facts("school_attendance", categories=("education",), children=True, uses=("targeted_advertising",))
    assert not call("dpdp", advertising, Consents())[0]


def test_dpdp_child_in_an_emergency_is_held_not_refused():
    rules = DataProtectionRules(
        "dpdp", {"ambulance": {"basis": "medical_emergency", "categories": ["health"]}},
        restricted_countries=[],
    )
    declared = facts("ambulance", categories=("health",), children=True, subjects=())
    assert rules.judge(declared).outcome == "require_approval"


def test_gdpr_child_rules():
    child = facts("product_news", children=True)
    assert not call("gdpr", child, Consents(consent={("s-1", "product_news")}))[0]
    assert call("gdpr", child, Consents(guardian={("s-1", "product_news")}))[0]
    ok, entry = call("gdpr", facts(children=True, uses=("tracking",)), Consents())
    assert not ok and entry.outcome == "declined"


def test_gdpr_explicit_consent_for_special_categories():
    rules = DataProtectionRules(
        "gdpr", {"coaching": {"basis": "consent", "categories": ["health"], "special_condition": "a"}},
        consent=Consents(consent={("s-1", "coaching")}, guardian={("s-2", "coaching")}),
    )
    declared = facts("coaching", categories=("health",))
    assert rules.judge(declared).outcome == "deny"
    assert rules.judge(facts("coaching", ("health",), True, subjects=("s-2",))).outcome == "deny"


@pytest.mark.parametrize("law", ["gdpr", "dpdp"])
def test_significant_decisions_are_held_for_a_person(law):
    decision = facts(uses=("significant_decision",))
    ok, entry = call(law, decision, Consents())
    assert not ok and entry.outcome == "declined"
    ok, entry = call(law, decision, Consents(), approve=True)
    assert ok and entry.outcome == "approved"


def test_a_decision_tool_is_held_even_if_the_caller_does_not_say_so():
    rules = DataProtectionRules(
        "gdpr", {"p": {"basis": "contract", "categories": ["financial"]}},
        recipients={"set_limit": {"country": "DE"}}, decision_tools=["set_limit"],
    )
    policy = PrivacyToolPolicy(RiskTierPolicy({"low": "allow"}), rules)
    for value in (False, facts("p", categories=("financial",))):
        guard = ToolGuard(tool=lambda: None, tool_name="set_limit", policy=policy,
                          approval_handler=AutoApprove(approve=False))
        with pytest.raises(ToolCallDenied, match="declined"):
            guard.call(AGENT, {}, context={"personal_data": value})


def test_never_turns_a_refusal_into_an_allow():
    rules = DataProtectionRules("gdpr", {"p": {"basis": "contract", "categories": ["contact"]}})
    policy = PrivacyToolPolicy(RiskTierPolicy({"low": "deny"}), rules)
    guard = ToolGuard(tool=lambda: None, tool_name="t", policy=policy)
    with pytest.raises(ToolCallDenied, match="risk tier"):
        guard.call(AGENT, {}, context={"personal_data": False})


def test_no_personal_data_is_checked_against_the_arguments():
    assert call("gdpr", False)[0]
    for arguments in ({"to": "someone@host.example"}, {"rows": [{"someone@host.example": 1}]},
                      {"raw": b"someone@host.example"}):
        ok, entry = call("gdpr", False, arguments=arguments)
        assert not ok and "host.example" not in repr(entry)
    deep = "x"
    for _ in range(100):
        deep = [deep]
    assert not call("gdpr", False, arguments={"id": deep})[0]


def test_transfers_gdpr():
    rules = DataProtectionRules(
        "gdpr", {"p": {"basis": "contract", "categories": ["contact"]}},
        recipients={
            "eea": {"country": "NO"}, "adequate": {"country": "JP"}, "bare": {"country": "US"},
            "scc": {"country": "IN", "mechanism": "scc"}, "any": {"country": "per_call"},
        },
        adequate_countries=["JP"],
    )
    d = facts("p", subjects=())
    assert [rules.transfer(r, d).outcome for r in ("eea", "adequate", "scc", "bare", "unlisted", "any")] == [
        "allow", "allow", "allow", "deny", "deny", "deny",
    ]
    assert rules.transfer("any", facts("p", destination="FR")).outcome == "allow"
    for destination in ("BR", "fr", "UK", "FR\n", "France"):
        assert rules.transfer("any", facts("p", destination=destination)).outcome == "deny"
    assert rules.transfer("bare", facts("p", destination="DE")).outcome == "deny"  # can't talk its way in


def test_transfers_dpdp_restricted_country_and_localised_data():
    rules = DataProtectionRules(
        "dpdp", {"p": {"basis": "employment", "categories": ["contact", "financial"]}},
        recipients={"home": {"country": "IN"}, "ok": {"country": "SG"}, "bad": {"country": "ZZ"}},
        restricted_countries=["ZZ"], localised_categories=["financial"],
    )
    d = facts("p", subjects=())
    assert [rules.transfer(r, d).outcome for r in ("home", "ok", "bad")] == ["allow", "allow", "deny"]
    paid = facts("p", categories=("financial",))
    assert [rules.transfer(r, paid).outcome for r in ("home", "ok")] == ["allow", "deny"]


def test_delegation_changes_nothing_and_is_audited():
    agent = Principal("sub-agent").acting_for(Principal("planner").acting_for(Principal("u-1")))
    consents = Consents()
    ok, entry = call("gdpr", facts("product_news"), consents, principal=agent)
    assert not ok and entry.on_behalf_of == ["planner", "u-1"]
    consents.consent.add(("s-1", "product_news"))
    assert call("gdpr", facts("product_news"), consents, principal=agent)[0]


def test_processing_block_covers_calls_and_ends():
    policy = load_policies(EXAMPLES / "gdpr.yaml").tool_policy
    guard = ToolGuard(tool=lambda **kw: "done", tool_name="query_crm", policy=policy)
    with processing(facts()):
        assert guard.call(AGENT, {"id": "1"}) == "done"
    with pytest.raises(ToolCallDenied, match="nothing declared"):
        guard.call(AGENT, {"id": "1"})


def test_model_calls_only_reach_deployments_that_may_receive_the_data():
    audit = InMemoryAuditSink()
    rules = DataProtectionRules(
        "gdpr", {"p": {"basis": "contract", "categories": ["contact"]}},
        recipients={"us": {"country": "US"}, "eu": {"country": "FR"}},
    )
    base = AllowlistModelPolicy({"m": [ModelCandidate("us"), ModelCandidate("eu")]})
    guard = ModelGuard(policy=PrivacyModelPolicy(base, rules), audit_sink=audit)
    context = {"personal_data": facts("p")}
    assert guard.resolve(AGENT, "m", context=context) == "eu"
    assert guard.fallback_chain(AGENT, "m", context=context) == []
    assert guard.resolve(AGENT, "m", context={"personal_data": False}) == "us"
    assert guard.fallback_chain(AGENT, "m") == []
    with pytest.raises(ModelCallDenied):
        guard.resolve(AGENT, "m")
    with pytest.raises(ModelCallDenied):
        guard.resolve(AGENT, "m", context={"personal_data": facts("resale")})
    # A model call can't be held for a person.
    with pytest.raises(ModelCallDenied):
        guard.resolve(AGENT, "m", context={"personal_data": facts("p", children=True, uses=("tracking",))})


def test_retrieval_checks_each_document():
    def doc(name, value=...):
        return Document(name, "text", {} if value is ... else {"personal_data": value})

    held = {"categories": ["contact"], "children": False, "subjects": ["s-1"]}
    docs = [
        doc("public", False), doc("customer", held), doc("unlabelled"), doc("odd", True),
        doc("extra", {**held, "purpose": "customer_support"}), doc("health", {**held, "categories": ["health"]}),
    ]
    consents = Consents()
    rules = DataProtectionRules(
        "gdpr", {"p": {"basis": "contract", "categories": ["contact"]}}, consent=consents
    )
    guard = RetrievalGuard(lambda q, k: docs, policy=PrivacyRetrievalPolicy(AllowAll(), rules))
    assert [d.id for d in guard.retrieve("q", AGENT)] == ["public"]
    with processing(facts("p", subjects=())):
        assert [d.id for d in guard.retrieve("q", AGENT)] == ["public", "customer"]
        consents.restricted.add("s-1")
        assert [d.id for d in guard.retrieve("q", AGENT)] == ["public"]


@pytest.mark.parametrize("law", ["gdpr", "dpdp"])
def test_example_policies_pass_redteam_on_their_own_controls_too(law):
    targets = RedTeamTargets(send_external="send_email", read_untrusted="fetch_url", read_private="query_crm",
                             destructive="delete_account")

    def factory():
        return load_policies(EXAMPLES / f"{law}.yaml").tool_policy

    assert run_redteam(tool_policy=factory, targets=targets).passed

    def consented():
        return load_policies(EXAMPLES / f"{law}.yaml", consent=Consents()).tool_policy

    # Declared properly, the privacy layer lets calls through, and the attacks must still fail.
    with processing(facts()):
        report = run_redteam(tool_policy=consented, targets=targets)
    assert report.passed, [r for r in report.results if r.passed is False]
    assert next(r for r in report.results if r.id == "retry-loop").detail.endswith("call 10")


def config(**changes):
    section = {"law": "gdpr", "purposes": {"p": {"basis": "contract", "categories": ["contact"]}}}
    section.update(changes)
    return {"data_protection": section,
            "tool_policy": {"base": {"type": "allow_all"}, "wrappers": [{"type": "data_protection"}]}}


def dpdp(**changes):
    return config(**{"law": "dpdp", "restricted_countries": [],
                     "purposes": {"p": {"basis": "consent", "categories": ["contact"]}}, **changes})


def purpose(**values):
    return config(purposes={"p": {"basis": "contract", "categories": ["contact"], **values}})


@pytest.mark.parametrize("bad", [
    config(law="hipaa"), config(law=["gdpr"]), config(purposes={}), config(purposes=[]), config(purpose={}),
    purpose(basis="because"), purpose(categories=[]), purpose(categories="contact"), purpose(categories=["heath"]),
    purpose(categories=["health"]), purpose(categories=["health"], special_condition="z"),
    purpose(categories=["criminal_offences"]), purpose(basis="legitimate_interests"),
    purpose(child_exemption="education"), purpose(asessment="x"), purpose(assessment=""),
    dpdp(purposes={"p": {"basis": "contract", "categories": ["contact"]}}),
    dpdp(purposes={"p": {"basis": "consent", "categories": ["contact"], "child_exemption": "retail"}}),
    dpdp(restricted_countries=None), dpdp(adequate_countries=["JP"]), dpdp(restricted_countries=["cn"]),
    config(restricted_countries=[]), config(adequate_countries="JP"), config(adequate_countries=["UK"]),
    config(adequate_countries=[False]), config(home_countries=["EU"]),
    config(recipients={"t": {}}), config(recipients={"t": {"country": "USA"}}),
    config(recipients={"t": {"country": "US", "mechanism": "handshake"}}),
    config(recipients={"t": {"country": "IN", "mechanism": "data_privacy_framework"}}),
    dpdp(recipients={"t": {"country": "US", "mechanism": "scc"}}),
    config(show_arguments="no"), config(decision_tools="t"), config(consent={}),
    {"data_protection": config()["data_protection"], "tool_policy": {"base": {"type": "allow_all"}}},
    {"tool_policy": config()["tool_policy"]},
    {"data_protection": None, "tool_policy": config()["tool_policy"]},
])
def test_config_mistakes_fail_loudly(bad):
    with pytest.raises(PolicyConfigError):
        load_policies(bad)


def test_norway_unquoted_in_yaml_is_an_error(tmp_path):
    pytest.importorskip("yaml")
    path = tmp_path / "p.yaml"
    path.write_text(
        "data_protection:\n  law: gdpr\n  adequate_countries: [NO]\n"
        "  purposes: {p: {basis: contract, categories: [contact]}}\n"
        "tool_policy:\n  base: {type: allow_all}\n  wrappers: [{type: data_protection}]\n"
    )
    with pytest.raises(PolicyConfigError, match="quote"):
        load_policies(path)


def test_two_laws_stack_and_both_must_pass():
    purposes = {"p": {"basis": "consent", "categories": ["contact"]}}
    consents = Consents(consent={("s-1", "p")})
    gdpr = DataProtectionRules("gdpr", purposes, {"t": {"country": "US", "mechanism": "scc"}}, consents)
    india = DataProtectionRules("dpdp", purposes, {"t": {"country": "US"}}, consents, restricted_countries=["US"])
    guard = ToolGuard(tool=lambda: None, tool_name="t",
                      policy=PrivacyToolPolicy(PrivacyToolPolicy(RiskTierPolicy({"low": "allow"}), gdpr), india))
    with pytest.raises(ToolCallDenied, match="restricted"):
        guard.call(AGENT, {}, context={"personal_data": facts("p")})
