"""Data-protection checks at the moment an agent acts: EU GDPR and India's
Digital Personal Data Protection (DPDP) Act 2023.

    with processing(Processing("support", categories=["contact"], children=False,
                               uses=[], subjects=["cust-7"])):
        guard.call(agent, {"id": "cust-7"})

The application states what Marshal cannot see (why, whose data, what kind,
children, what it is used for). A rule set says what is allowed, and
anything missing or undeclared is refused. `docs/privacy-laws.md` lists
which duties this helps with and which it cannot; it is not legal advice.

Never build a declaration from model output or retrieved text: it is the
application's statement, and a prompt injection must not be able to write it.

These wrappers only ever tighten: a base policy's refusal stays a refusal.
No reason or audit entry produced here contains a data subject's id or any
other value the caller sent, only names from the rule set.
"""

from __future__ import annotations

import contextvars
import re
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Mapping, Optional

from marshal_ai.models.base import ModelCallRequest, ModelDecision, ModelPolicy, ModelPolicyWrapper
from marshal_ai.models.policies import _first_compliant
from marshal_ai.policy import Policy, PolicyDecision, PolicyWrapper, Principal
from marshal_ai.sensitive import SensitiveDataScanner
from marshal_ai.tools.base import ToolCallRequest, ToolDecision, ToolPolicy, ToolPolicyWrapper

__all__ = [
    "ConsentSource", "DataProtectionRules", "PrivacyModelPolicy", "PrivacyRetrievalPolicy", "PrivacyToolPolicy",
    "Processing", "Purpose", "Recipient", "current_processing", "processing",
]

# GDPR Art. 9(1), plus criminal-offence data (Art. 10). The DPDP Act has no such class.
SPECIAL_CATEGORIES = frozenset({
    "racial_or_ethnic_origin", "political_opinions", "religious_beliefs", "trade_union_membership", "genetic",
    "biometric_id", "health", "sex_life_or_orientation", "criminal_offences",
})
# A fixed vocabulary, so that a typo ("heath") is an error and not an unprotected new category.
ORDINARY_CATEGORIES = frozenset({
    "identity", "contact", "financial", "location", "behavioural", "employment", "education", "communications",
    "online_identifier", "government_id", "images_or_audio", "order_history",
})
USES = frozenset({"tracking", "behavioural_monitoring", "targeted_advertising", "significant_decision"})
_WATCHING = frozenset({"tracking", "behavioural_monitoring", "targeted_advertising"})

# EU member states plus Iceland, Liechtenstein and Norway.
EEA = frozenset(
    "AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK IS LI NO".split()
)
# GDPR Art. 46 safeguards (and the EU-US framework, an Art. 45 decision that covers certified companies only).
GDPR_MECHANISMS = frozenset({
    "scc", "bcr", "code_of_conduct", "certification", "public_authority_instrument", "authorised_clauses",
    "data_privacy_framework",
})
PER_CALL = "per_call"

# Fourth Schedule of the DPDP Rules 2025 -> which watching uses the exemption also lifts.
_CHILD_EXEMPTIONS: dict[str, frozenset[str]] = {
    "healthcare": frozenset(),
    "education": frozenset({"tracking", "behavioural_monitoring"}),
    "child_care": frozenset({"tracking", "behavioural_monitoring"}),
    "child_transport": frozenset({"tracking"}),
    "child_location_safety": frozenset({"tracking"}),
    "statutory_duty": frozenset(),
    "state_benefit": frozenset(),
    "email_account": frozenset(),
    "content_filtering": frozenset(),
    "age_check": frozenset(),
}


@dataclass(frozen=True)
class _Law:
    name: str
    bases: frozenset[str]
    home: frozenset[str]
    special: frozenset[str]
    objectable: frozenset[str]  # bases a person can object to
    binding: frozenset[str]  # bases that go on applying to restricted data
    emergency: frozenset[str]


_LAWS = {
    "gdpr": _Law(
        "gdpr",
        # Art. 6(1)(a)-(f)
        frozenset({"consent", "contract", "legal_obligation", "vital_interests", "public_task",
                   "legitimate_interests"}),
        EEA, SPECIAL_CATEGORIES,
        objectable=frozenset({"public_task", "legitimate_interests"}),  # Art. 21(1)
        binding=frozenset({"legal_obligation"}),
        emergency=frozenset(),
    ),
    "dpdp": _Law(
        "dpdp",
        # s.4(1)(a) consent; s.7(a)-(i) "certain legitimate uses"
        frozenset({"consent", "voluntarily_provided", "state_benefit", "state_function", "legal_disclosure",
                   "court_order", "medical_emergency", "epidemic", "disaster", "employment"}),
        frozenset({"IN"}), frozenset(),
        objectable=frozenset({"voluntarily_provided"}),  # s.7(a)
        binding=frozenset({"legal_disclosure", "court_order"}),
        emergency=frozenset({"medical_emergency", "epidemic", "disaster"}),
    ),
}


class ConsentSource(ABC):
    """Your consent system, as Marshal asks it. `subject` is whatever id your
    application declares; `purpose` is a name from the rule set. Answer for
    now, not from a long cache: a withdrawal has to take effect. Raising
    refuses the call."""

    @abstractmethod
    def has_consent(self, subject: str, purpose: str) -> bool:
        """True only if consent was given for this purpose and not withdrawn."""

    @abstractmethod
    def has_objected(self, subject: str, purpose: str) -> bool:
        """True if they objected (GDPR Art. 21) or indicated that they do not
        consent (DPDP s.7(a)). `purpose` may be any purpose of the rule set."""

    def has_explicit_consent(self, subject: str, purpose: str) -> bool:
        """GDPR Art. 9(2)(a), for special categories. Default: no."""
        return False

    def has_guardian_consent(self, subject: str, purpose: str) -> bool:
        """Consent of a parent or lawful guardian that you have *verified*
        (GDPR Art. 8(2); DPDP s.9(1) and Rules 10-11). Default: no."""
        return False

    def is_restricted(self, subject: str) -> bool:
        """True while their data must not be used: processing restricted
        (GDPR Art. 18), or erasure requested and not yet done."""
        return False


def _names(value: Any, field_name: str) -> tuple[str, ...]:
    # A lone string would otherwise become one "name" per character.
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError(f"{field_name} must be a list")
    if not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"{field_name} must hold non-empty strings")
    return tuple(value)


@dataclass(frozen=True)
class Processing:
    """What the application states about the personal data an action touches.
    `children` and `uses` have no default: say False and [] if that is so."""

    purpose: str
    categories: tuple[str, ...]
    children: bool  # under the age that applies: 18 in India, 13 to 16 for GDPR Art. 8
    uses: tuple[str, ...]
    subjects: tuple[str, ...] = ()
    destination: Optional[str] = None  # country, for a recipient configured as "per_call"
    under_guardianship: bool = False  # an adult with a lawful guardian (DPDP s.9(1))

    def __post_init__(self) -> None:
        if not isinstance(self.purpose, str) or not self.purpose:
            raise ValueError("purpose must be a non-empty string")
        if not isinstance(self.children, bool) or not isinstance(self.under_guardianship, bool):
            raise ValueError("children and under_guardianship must be true or false")
        for name in ("categories", "uses", "subjects"):
            object.__setattr__(self, name, _names(getattr(self, name), name))
        if not set(self.uses) <= USES:
            raise ValueError(f"uses must be among {sorted(USES)}")
        if self.destination is not None and not isinstance(self.destination, str):
            raise ValueError("destination must be a country code")


_PROCESSING: contextvars.ContextVar[Optional[Processing]] = contextvars.ContextVar("marshal_processing", default=None)


@contextmanager
def processing(declaration: Processing) -> Iterator[Processing]:
    """Declare for every guarded action in this block, including ones made by
    framework integrations that can't pass a context."""
    if not isinstance(declaration, Processing):
        raise TypeError("processing() takes a Processing")
    token = _PROCESSING.set(declaration)
    try:
        yield declaration
    finally:
        _PROCESSING.reset(token)


def current_processing() -> Optional[Processing]:
    return _PROCESSING.get()


class _Refusal(Exception):
    pass


def _declared(context: Mapping[str, Any]) -> Optional[Processing]:
    """The declaration for a call: None means "no personal data", stated."""
    if "personal_data" not in context:
        block = current_processing()
        if block is None:
            raise _Refusal("nothing declared about personal data (say False, or declare the processing)")
        return block
    value = context["personal_data"]
    if value is False:
        return None
    if isinstance(value, Processing):
        return value
    if isinstance(value, Mapping):
        try:
            return Processing(**value)
        except (TypeError, ValueError):
            raise _Refusal("the personal data declaration is incomplete or malformed") from None
    raise _Refusal("the personal data declaration is incomplete or malformed")


# Not phone numbers: that pattern matches any ten digits, such as an order id.
_PERSONAL_DETECTORS = frozenset({"EMAIL", "SSN_US", "CREDIT_CARD"})
_SCANNER = SensitiveDataScanner()


def _looks_personal(value: Any, depth: int = 0) -> bool:
    if depth > 32:
        return True  # too deep to check: don't take "no personal data" on trust
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", "replace")
    if isinstance(value, str):
        return any(f.detector in _PERSONAL_DETECTORS for f in _SCANNER.scan(value))
    if isinstance(value, Mapping):
        value = [*value.keys(), *value.values()]
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_looks_personal(v, depth + 1) for v in value)
    return False


@dataclass(frozen=True)
class Purpose:
    """One purpose the organisation has decided on and may tell people about."""

    basis: str
    categories: frozenset[str]
    special_condition: Optional[str] = None  # GDPR Art. 9(2) letter, "a" to "j"
    assessment: Optional[str] = None  # your legitimate-interests assessment
    criminal_data_law: Optional[str] = None  # GDPR Art. 10
    child_exemption: Optional[str] = None  # DPDP Rules, Fourth Schedule


@dataclass(frozen=True)
class Recipient:
    """Where a tool or model deployment takes data, and what covers that."""

    country: str
    mechanism: Optional[str] = None


def _country(value: Any, where: str) -> str:
    # YAML reads a bare NO (Norway) as false.
    if not isinstance(value, str) or not re.fullmatch("[A-Z]{2}", value) or value in ("UK", "EL", "EU"):
        raise ValueError(
            f'{where}: {value!r} is not an ISO 3166 country code (quote "NO"; use GB and GR, never UK, EL or EU)'
        )
    return value


def _countries(value: Any, where: str) -> frozenset[str]:
    if not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError(f"{where} must be a list of country codes")
    return frozenset(_country(v, where) for v in value)


def _entry(cls: type, raw: Any, where: str) -> Any:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{where} must be a mapping")
    unknown = sorted(str(k) for k in set(raw) - set(cls.__dataclass_fields__))
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {unknown}")
    values = dict(raw)
    if "categories" in values:
        values["categories"] = frozenset(_names(values["categories"], f"{where}.categories"))
    try:
        entry = cls(**values)
    except TypeError:
        raise ValueError(f"{where}: a required key is missing") from None
    for key, value in values.items():
        if key != "categories" and value is not None and (not isinstance(value, str) or not value.strip()):
            raise ValueError(f"{where}.{key} must be a non-empty string")
    return entry


@dataclass(frozen=True)
class _Verdict:
    outcome: str  # "allow" | "deny" | "require_approval"
    reason: str


class DataProtectionRules:
    """One law's rules for one organisation. The country lists are your data,
    not Marshal's: keep them current. Anything not stated is refused."""

    def __init__(
        self,
        law: str,
        purposes: Mapping[str, Any],
        recipients: Optional[Mapping[str, Any]] = None,
        consent: Optional[ConsentSource] = None,
        adequate_countries: Optional[Iterable[str]] = None,
        restricted_countries: Optional[Iterable[str]] = None,
        home_countries: Optional[Iterable[str]] = None,
        localised_categories: Iterable[str] = (),
        extra_categories: Iterable[str] = (),
        decision_tools: Iterable[str] = (),
        show_arguments: bool = False,
    ) -> None:
        if law not in _LAWS:
            raise ValueError(f"law must be one of {sorted(_LAWS)}, got {law!r}")
        self._law = _LAWS[law]
        self.law = law
        self._consent = consent
        if not isinstance(show_arguments, bool):
            raise ValueError("show_arguments must be true or false")
        self.show_arguments = show_arguments
        self._decision_tools = frozenset(_names(decision_tools, "decision_tools"))
        self._known = ORDINARY_CATEGORIES | SPECIAL_CATEGORIES | frozenset(_names(extra_categories, "extra_categories"))

        if law == "gdpr":
            if restricted_countries is not None or localised_categories:
                raise ValueError("restricted_countries and localised_categories are DPDP keys")
            self._adequate = _countries(adequate_countries or [], "adequate_countries")
        else:
            if adequate_countries is not None:
                raise ValueError("adequate_countries is a GDPR key; DPDP s.16 works by restriction")
            if restricted_countries is None:
                raise ValueError("restricted_countries is required under dpdp ([] if none is notified)")
        self._restricted = _countries(restricted_countries or [], "restricted_countries")
        self._home = self._law.home if home_countries is None else _countries(home_countries, "home_countries")
        self._localised = frozenset(_names(localised_categories, "localised_categories"))
        self._check_known(self._localised, "localised_categories")

        if not isinstance(purposes, Mapping) or not purposes:
            raise ValueError("purposes must be a non-empty mapping")
        self._purposes = {name: self._purpose(name, raw) for name, raw in purposes.items()}
        recipients = {} if recipients is None else recipients
        if not isinstance(recipients, Mapping):
            raise ValueError("recipients must be a mapping of tool or model name to its country")
        self._recipients = {name: self._recipient(name, raw) for name, raw in recipients.items()}

    def _check_known(self, categories: Iterable[str], where: str) -> None:
        unknown = sorted(set(categories) - self._known)
        if unknown:
            raise ValueError(f"{where}: unknown categories {unknown} (add your own under extra_categories)")

    def _purpose(self, name: Any, raw: Any) -> Purpose:
        where = f"purposes[{name!r}]"
        if not isinstance(name, str) or not name:
            raise ValueError("purpose names must be non-empty strings")
        p: Purpose = raw if isinstance(raw, Purpose) else _entry(Purpose, raw, where)
        if p.basis not in self._law.bases:
            raise ValueError(f"{where}: {p.basis!r} is not a lawful basis under {self.law}; use {sorted(self._law.bases)}")
        if not p.categories:
            raise ValueError(f"{where}: list the categories this purpose needs")
        self._check_known(p.categories, where)
        special = p.categories & self._law.special
        if special - {"criminal_offences"} and p.special_condition not in tuple("abcdefghij"):
            raise ValueError(f"{where}: special categories need special_condition, a GDPR Art. 9(2) letter a-j")
        if "criminal_offences" in special and not p.criminal_data_law:
            raise ValueError(f"{where}: criminal_offences needs criminal_data_law (GDPR Art. 10)")
        if p.basis == "legitimate_interests" and not p.assessment:
            raise ValueError(f"{where}: legitimate_interests needs assessment, a reference to your written test")
        if p.child_exemption is not None and (self.law != "dpdp" or p.child_exemption not in _CHILD_EXEMPTIONS):
            raise ValueError(f"{where}: child_exemption is DPDP only, one of {sorted(_CHILD_EXEMPTIONS)}")
        return p

    def _recipient(self, name: Any, raw: Any) -> Recipient:
        where = f"recipients[{name!r}]"
        r: Recipient = raw if isinstance(raw, Recipient) else _entry(Recipient, raw, where)
        if r.country != PER_CALL:
            _country(r.country, where)
        if r.mechanism is not None:
            if self.law == "dpdp":
                raise ValueError(f"{where}: DPDP has no transfer mechanisms; s.16 restricts countries")
            if r.mechanism not in GDPR_MECHANISMS:
                raise ValueError(f"{where}: mechanism must be one of {sorted(GDPR_MECHANISMS)}")
            if r.mechanism == "data_privacy_framework" and r.country != "US":
                raise ValueError(f"{where}: data_privacy_framework covers certified US companies only")
        return r

    # -- judging -----------------------------------------------------------

    def is_decision_tool(self, name: str) -> bool:
        return name in self._decision_tools

    def judge(self, d: Processing, acting: bool = False) -> _Verdict:
        """Purpose, basis, consent and children. `acting` is True where the
        call does something in the world and a person can hold it."""
        try:
            return self._judge(d, acting)
        except _Refusal as exc:
            return _Verdict("deny", f"{self.law}: {exc}")
        except Exception as exc:  # the consent system failing is not a yes
            return _Verdict("deny", f"{self.law}: consent check failed ({type(exc).__name__}), failing closed")

    def _judge(self, d: Processing, acting: bool) -> _Verdict:
        purpose = self._purposes.get(d.purpose)
        if purpose is None:
            raise _Refusal("that purpose is not declared in the rules")
        label = f"purpose {d.purpose!r}"
        categories = set(d.categories)
        if not categories:
            raise _Refusal(f"{label}: state the categories of personal data")
        if not categories <= purpose.categories:
            raise _Refusal(f"{label}: more categories declared than the purpose needs")

        ads = "targeted_advertising" in d.uses
        guardian = d.under_guardianship and self.law == "dpdp"
        hold: Optional[str] = None
        if d.children:
            if self.law == "dpdp":
                hold = self._judge_child_dpdp(d, purpose, label)
                guardian = guardian or (purpose.child_exemption is None and hold is None)
            else:
                guardian = purpose.basis == "consent"  # Art. 8
                if _WATCHING & set(d.uses):
                    hold = "children and tracking, monitoring or targeted advertising (Recital 38)"

        explicit = purpose.special_condition == "a" and bool(categories & self._law.special)
        needs_subjects = (
            purpose.basis == "consent" or purpose.basis in self._law.objectable or ads or explicit or guardian
        )
        if needs_subjects and not d.subjects:
            raise _Refusal(f"{label}: state whose data this is, so their choices can be checked")
        self._check_choices(d, purpose, label, ads, explicit, guardian)

        if acting and "significant_decision" in d.uses:
            hold = hold or (
                "a decision with legal or similarly significant effect needs a person (GDPR Art. 22)"
                if self.law == "gdpr" else "a significant decision about a person needs a person"
            )
        summary = f"{self.law}: {label}, basis {purpose.basis}, categories {','.join(sorted(categories))}"
        if guardian:
            summary += ", guardian consent checked"
        if hold:
            return _Verdict("require_approval", f"{summary}; held: {hold}")
        return _Verdict("allow", summary)

    def _judge_child_dpdp(self, d: Processing, purpose: Purpose, label: str) -> Optional[str]:
        """DPDP s.9. Returns why a person must look, or None."""
        lifted = _CHILD_EXEMPTIONS.get(purpose.child_exemption or "", frozenset())
        if (_WATCHING & set(d.uses)) - lifted:
            raise _Refusal(f"{label}: no tracking, behavioural monitoring or targeted advertising of children (s.9(3))")
        if purpose.child_exemption is None and purpose.basis in self._law.emergency:
            return "a child's data in an emergency without a guardian's consent"
        return None

    def _check_choices(
        self, d: Processing, purpose: Purpose, label: str, ads: bool, explicit: bool, guardian: bool
    ) -> None:
        source = self._consent
        needed = purpose.basis == "consent" or purpose.basis in self._law.objectable or ads or explicit or guardian
        if source is None:
            if needed:
                raise _Refusal(f"{label}: no consent source is connected")
            return
        for subject in d.subjects:
            if purpose.basis not in self._law.binding and source.is_restricted(subject) is not False:
                raise _Refusal(f"{label}: a person's data is restricted or awaiting erasure")
            if (purpose.basis in self._law.objectable or ads) and source.has_objected(subject, d.purpose) is not False:
                raise _Refusal(f"{label}: a person has objected")
            # A guardian's consent stands in for the child's own.
            if guardian:
                if source.has_guardian_consent(subject, d.purpose) is not True:
                    raise _Refusal(f"{label}: no verified consent of a parent or guardian")
            elif purpose.basis == "consent" and source.has_consent(subject, d.purpose) is not True:
                raise _Refusal(f"{label}: consent missing or withdrawn")
            if explicit and source.has_explicit_consent(subject, d.purpose) is not True:
                raise _Refusal(f"{label}: explicit consent missing or withdrawn")

    def transfer(self, recipient: str, d: Processing) -> _Verdict:
        """May the declared data go to this tool or model deployment?"""
        def no(why: str) -> _Verdict:
            return _Verdict("deny", f"{self.law}: {why}")

        entry = self._recipients.get(recipient)
        if entry is None:
            return no("no country is configured for this recipient")
        country = entry.country
        if country == PER_CALL:
            if d.destination is None or not re.fullmatch("[A-Z]{2}", d.destination):
                return no("state the destination country (two capital letters)")
            if d.destination in ("UK", "EL", "EU"):
                return no("the destination is not an ISO country code")
            country = d.destination
        elif d.destination is not None and d.destination != country:
            return no("the declared destination is not where this recipient is")

        if country in self._home:
            return _Verdict("allow", f"recipient in {country}, no transfer")
        if self.law == "dpdp":
            if set(d.categories) & self._localised:
                return no("these categories must stay in India (Rule 13(4) or a sector law)")
            if country in self._restricted:
                return no(f"transfer to {country} is restricted (s.16)")
            return _Verdict("allow", f"transfer to {country}, not a restricted country")
        if entry.mechanism is not None:
            return _Verdict("allow", f"transfer to {country} under {entry.mechanism}")
        if country in self._adequate:
            return _Verdict("allow", f"transfer to {country} under an adequacy decision (Art. 45)")
        return no(f"no GDPR Chapter V mechanism for a transfer to {country}")


_SEVERITY = {"allow": 0, "require_approval": 1, "deny": 2}


class PrivacyToolPolicy(ToolPolicyWrapper):
    """Checks a tool call against `rules`, on top of another policy. The
    tool's name must be among the rules' `recipients`. Arguments of a call
    with personal data are left out of the audit trail and the approval
    prompt unless `show_arguments` is set."""

    def __init__(self, base: ToolPolicy, rules: DataProtectionRules) -> None:
        super().__init__(base)
        self._rules = rules

    def evaluate(self, request: ToolCallRequest) -> ToolDecision:
        decision = self._base.evaluate(request)
        if decision.outcome == "deny":
            return decision
        mine = self._check(request)
        if _SEVERITY[mine.outcome] > _SEVERITY.get(decision.outcome, 2):
            return ToolDecision(mine.outcome, mine.reason)
        return ToolDecision(decision.outcome, f"{decision.reason}; {mine.reason}")

    def _check(self, request: ToolCallRequest) -> _Verdict:
        law = self._rules.law
        try:
            declared = _declared(request.context)
        except _Refusal as exc:
            return _Verdict("deny", f"{law}: {exc}")
        deciding = self._rules.is_decision_tool(request.tool_name)
        if declared is None:
            if _looks_personal(request.arguments):
                return _Verdict("deny", f"{law}: declared as no personal data, but the arguments look like some")
            if deciding:
                return _Verdict("require_approval", f"{law}: this tool decides about people")
            return _Verdict("allow", f"{law}: declared no personal data")
        verdict = self._rules.judge(declared, acting=True)
        if verdict.outcome == "deny":
            return verdict
        moved = self._rules.transfer(request.tool_name, declared)
        if moved.outcome == "deny":
            return moved
        outcome, reason = verdict.outcome, f"{verdict.reason}; {moved.reason}"
        if deciding and outcome == "allow":
            outcome, reason = "require_approval", f"{reason}; held: this tool decides about people"
        return _Verdict(outcome, reason)

    def stopped(self, request: ToolCallRequest) -> Optional[str]:
        # Consent can be withdrawn while a person is still deciding.
        mine = self._check(request)
        return mine.reason if mine.outcome == "deny" else super().stopped(request)

    def redact_arguments(self, request: ToolCallRequest) -> dict[str, Any]:
        arguments = self._base.redact_arguments(request)
        if self._rules.show_arguments:
            return arguments
        try:
            declared = _declared(request.context)
        except _Refusal:
            pass
        else:
            if declared is None and not _looks_personal(request.arguments):
                return arguments
        return {name: "[personal data]" for name in arguments}


class PrivacyModelPolicy(ModelPolicyWrapper):
    """Checks a model call against `rules`, and only resolves to deployments
    the declared data may be sent to."""

    def __init__(self, base: ModelPolicy, rules: DataProtectionRules) -> None:
        super().__init__(base)
        self._rules = rules

    def _candidates(self, request: ModelCallRequest, declared: Processing) -> list[str]:
        return _first_compliant(
            self._base, request, lambda c: self._rules.transfer(c, declared).outcome == "allow"
        )

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        decision = self._base.resolve(request)
        if decision.outcome != "allow":
            return decision
        law = self._rules.law
        try:
            declared = _declared(request.context)
        except _Refusal as exc:
            return ModelDecision("deny", None, f"{law}: {exc}")
        if declared is None:
            return ModelDecision("allow", decision.resolved_model, f"{decision.reason}; {law}: declared no personal data")
        verdict = self._rules.judge(declared)
        if verdict.outcome != "allow":  # a model call can't be held for a person
            return ModelDecision("deny", None, verdict.reason)
        allowed = self._candidates(request, declared)
        if not allowed:
            return ModelDecision("deny", None, f"{law}: no deployment for this model may receive the declared data")
        chosen = allowed[0]
        base_reason = decision.reason
        if chosen != decision.resolved_model:
            base_reason = f"resolved {request.logical_name!r} -> {chosen!r}"
        moved = self._rules.transfer(chosen, declared)
        return ModelDecision("allow", chosen, f"{base_reason}; {verdict.reason}; {moved.reason}")

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        try:
            declared = _declared(request.context)
        except _Refusal:
            return []
        if declared is None:
            return self._base.fallback_chain(request)
        if self._rules.judge(declared).outcome != "allow":
            return []
        return self._candidates(request, declared)[1:]


class PrivacyRetrievalPolicy(PolicyWrapper):
    """Checks a document before an agent reads it. Each document states its
    own facts in `metadata["personal_data"]`: False, or a mapping with
    `categories`, `children`, `subjects` and optionally
    `under_guardianship`. Purpose and uses come from the `processing()`
    block around the retrieval. Documents are filtered after the search."""

    _FACTS = frozenset({"categories", "children", "subjects", "under_guardianship"})

    def __init__(self, base: Policy, rules: DataProtectionRules) -> None:
        super().__init__(base)
        self._rules = rules

    def evaluate(self, principal: Principal, metadata: dict[str, Any]) -> PolicyDecision:
        decision = self._base.evaluate(principal, metadata)
        if not decision.allowed:
            return decision
        law = self._rules.law
        facts = metadata.get("personal_data")
        if facts is False:
            return decision
        block = current_processing()
        if block is None:
            return PolicyDecision(False, f"{law}: no purpose declared for reading personal data")
        if not isinstance(facts, Mapping) or not set(facts) <= self._FACTS or "children" not in facts \
                or "categories" not in facts:
            return PolicyDecision(False, f"{law}: the document does not state what personal data it holds")
        try:
            declared = Processing(purpose=block.purpose, uses=block.uses, **facts)
        except (TypeError, ValueError):
            return PolicyDecision(False, f"{law}: the document's personal data facts are malformed")
        verdict = self._rules.judge(declared)
        if verdict.outcome != "allow":
            return PolicyDecision(False, verdict.reason)
        return PolicyDecision(True, f"{decision.reason}; {verdict.reason}")

    def to_filter(self, principal: Principal) -> Optional[dict[str, Any]]:
        return None


def rules_from_mapping(section: Any, consent: Optional[ConsentSource] = None) -> DataProtectionRules:
    """The `data_protection:` section of a policy file. Raises ValueError for
    anything it does not know."""
    if not isinstance(section, Mapping):
        raise ValueError("data_protection must be a mapping")
    keys = {
        "law", "purposes", "recipients", "adequate_countries", "restricted_countries", "home_countries",
        "localised_categories", "extra_categories", "decision_tools", "show_arguments",
    }
    unknown = sorted(str(k) for k in set(section) - keys)
    if unknown:
        raise ValueError(f"unknown key(s) {unknown}")
    if "law" not in section or "purposes" not in section:
        raise ValueError("'law' and 'purposes' are required")
    return DataProtectionRules(consent=consent, **section)
