"""EU AI Act (Regulation (EU) 2024/1689, as amended by 2026/1744) checks at
the moment an agent acts.

The `ai_act:` section of a policy file declares each AI use: what it is for,
your role, the risk class *you* gave it, who oversees it. Marshal never
classifies a system. It records your classification and holds the agent to
it:

- an agent that belongs to no declared use is refused;
- a use declared as an Article 5 practice is always refused;
- a high-risk use is refused until `AIActRules.start()` has seen a durable
  audit sink, a stop switch and an approval handler a person answers;
- calls to its `decision_tools` wait for a person;
- where a notice is owed (Art. 50), the application has to state it gave it.

    loaded = load_policies("eu_ai_act.yaml", audit_sink=sink)
    loaded.ai_act.start("cv-screener", audit_sink=sink, stop=quarantine,
                        approvals=QueuedApprovalHandler(queue))
    with ai_notices("ai_interaction"):
        guard.call(agent, {"text": reply})

Nothing here establishes conformity. `docs/laws/eu-ai-act.md` lists the duties
this helps with, the ones it cannot, and when each applies. Not legal advice.
"""

from __future__ import annotations

import contextvars
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Mapping, Optional

from marshal_ai._rules import _Refusal, _Verdict, _known_keys, _names, _tighten
from marshal_ai.audit import AuditSink, InMemoryAuditSink
from marshal_ai.models.base import ModelCallRequest, ModelDecision, ModelPolicy, ModelPolicyWrapper
from marshal_ai.policy import Principal
from marshal_ai.quarantine import Quarantine, _agents, _stopped
from marshal_ai.tools.approval import ApprovalHandler, AutoApprove, DeferToHostApprovalHandler
from marshal_ai.tools.base import ToolCallRequest, ToolDecision, ToolPolicy, ToolPolicyWrapper

__all__ = [
    "AIActError", "AIActModelPolicy", "AIActRules", "AIActToolPolicy", "AIUse", "Overseer",
    "TwoPersonApprovalHandler", "ai_notices", "ai_use_report", "render_ai_use_report_markdown",
]

ANNEX_III = frozenset(
    "1(a) 1(b) 1(c) 2 3(a) 3(b) 3(c) 3(d) 4(a) 4(b) 5(a) 5(b) 5(c) 5(d) "
    "6(a) 6(b) 6(c) 6(d) 6(e) 7(a) 7(b) 7(c) 7(d) 8(a) 8(b)".split()
)
PRACTICES = frozenset(f"5(1)({letter})" for letter in ("a", "b", "ba", "bb", "c", "d", "e", "f", "g", "h"))
NOTICES = {
    "ai_interaction": "Art. 50(1)",
    "content_marked": "Art. 50(2)",
    "emotion_or_biometric": "Art. 50(3)",
    "deep_fake": "Art. 50(4)",
    "public_interest_text": "Art. 50(4)",
}
# Art. 19(1) and 26(6) say "at least six months"; six calendar months can be 184 days.
MINIMUM_LOG_DAYS = 184
_RECORDS = frozenset({
    "ai_literacy", "instructions_for_use", "workers_informed", "affected_persons_informed",
    "fundamental_rights_assessment", "data_protection_assessment", "registration", "classification_assessment",
})
_ROLES = ("provider", "deployer")
_RISKS = ("high", "not_high", "prohibited")


class AIActError(ValueError):
    """An agent must not start: something its declared use needs is missing."""


@dataclass(frozen=True)
class Overseer:
    """A named person who oversees an AI use declared under `ai_act:`."""

    name: str
    competence: str  # training and authority, in your words (Art. 26(2))


@dataclass(frozen=True)
class AIUse:
    """One declared use. Built and checked by `ai_act_rules_from_mapping`."""

    name: str
    agents: tuple[str, ...]
    purpose: str
    role: str
    risk: str
    classified_by: str
    annex_iii: Optional[str] = None
    annex_i: Optional[str] = None
    article_6_3: Optional[str] = None
    practice: Optional[str] = None
    overseers: tuple[Overseer, ...] = ()
    log_retention_days: Optional[int] = None
    decision_tools: frozenset[str] = frozenset()
    notices: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    records: Mapping[str, str] = field(default_factory=dict)

    @property
    def two_persons(self) -> bool:  # Art. 14(5): remote biometric identification
        return self.risk == "high" and self.annex_iii == "1(a)"


def _text(raw: Mapping[str, Any], key: str, where: str, required: bool = True) -> Optional[str]:
    value = raw.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}.{key} must be a non-empty string")
    return value


def _one_of(value: Any, allowed: Iterable[str], where: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ValueError(f"{where} must be one of {sorted(allowed)}")
    return value


def _overseers(value: Any, where: str) -> tuple[Overseer, ...]:
    if not isinstance(value, list):
        raise ValueError(f"{where} must be a list")
    people = []
    for item in value:
        raw = _known_keys(item, {"name", "competence"}, where)
        people.append(Overseer(_text(raw, "name", where) or "", _text(raw, "competence", where) or ""))
    if len({_person(p.name) for p in people}) != len(people):
        raise ValueError(f"{where}: the same person is listed twice")
    return tuple(people)


def _person(name: str) -> str:
    return " ".join(name.split()).casefold()


_USE_KEYS = frozenset(AIUse.__dataclass_fields__) | {"profiles_people"}


def _use(item: Any, index: int) -> AIUse:
    where = f"uses[{index}]"
    raw = _known_keys(item, _USE_KEYS, where)
    risk = _one_of(raw.get("risk"), _RISKS, f"{where}.risk")
    agents = _names(raw.get("agents"), f"{where}.agents")
    if not agents:
        raise ValueError(f"{where}.agents is empty")

    point = raw.get("annex_iii")
    if point is not None:
        point = _one_of(str(point), ANNEX_III, f"{where}.annex_iii")
        if risk != "prohibited" and type(raw.get("profiles_people")) is not bool:
            raise ValueError(f"{where}.profiles_people must be true or false for an Annex III use")
    derogation = raw.get("article_6_3")
    annex_i = _text(raw, "annex_i", where, required=False)
    practice = raw.get("practice")
    if (practice is None) == (risk == "prohibited"):
        raise ValueError(f"{where}: 'practice' goes with risk 'prohibited', and only with it")
    if practice is not None:
        _one_of(practice, PRACTICES, f"{where}.practice")

    if derogation is not None:
        _one_of(derogation, ("a", "b", "c", "d"), f"{where}.article_6_3")
        if risk != "not_high" or point is None:
            raise ValueError(f"{where}.article_6_3 is only for an Annex III use declared not_high")
    if risk == "not_high":
        if annex_i is not None:
            raise ValueError(f"{where}.annex_i is only for a high-risk use")
        if point is not None:
            if derogation is None:
                raise ValueError(f"{where}: an Annex III use is high-risk unless you state the article_6_3 condition")
            if raw["profiles_people"]:
                raise ValueError(f"{where}: an Annex III use that profiles people is always high-risk (Art. 6(3))")

    overseers = _overseers(raw.get("overseers", []), f"{where}.overseers")
    days = raw.get("log_retention_days")
    if days is not None and (type(days) is not int or days < 1):
        raise ValueError(f"{where}.log_retention_days must be a positive whole number")
    decision_tools = frozenset(_names(raw.get("decision_tools", []), f"{where}.decision_tools"))
    if risk == "high":
        if (point is None) == (annex_i is None):
            raise ValueError(f"{where}: a high-risk use names its annex_iii point or its annex_i law, one of them")
        if not overseers:
            raise ValueError(f"{where}: a high-risk use needs a named overseer (Art. 14, 26(2))")
        if days is None or days < MINIMUM_LOG_DAYS:
            raise ValueError(f"{where}.log_retention_days must be at least {MINIMUM_LOG_DAYS} (Art. 19, 26(6))")
        if "decision_tools" not in raw:
            raise ValueError(f"{where}: list the decision_tools a person must confirm, or [] if none")
        if point == "1(a)" and (len(overseers) < 2 or not decision_tools):
            raise ValueError(f"{where}: Annex III 1(a) needs two overseers and its decision_tools (Art. 14(5))")

    notices = raw.get("notices", {})
    if not isinstance(notices, Mapping):
        raise ValueError(f"{where}.notices must be a mapping of tool name to notices")
    checked: dict[str, tuple[str, ...]] = {}
    for tool, kinds in notices.items():
        checked[str(tool)] = _names(kinds, f"{where}.notices.{tool}")
        for kind in checked[str(tool)]:
            _one_of(kind, NOTICES, f"{where}.notices.{tool}")
    records = _known_keys(raw.get("records", {}), _RECORDS, f"{where}.records")
    for key in records:
        _text(records, key, f"{where}.records")

    return AIUse(
        name=_text(raw, "name", where) or "",
        agents=agents,
        purpose=_text(raw, "purpose", where) or "",
        role=_one_of(raw.get("role"), _ROLES, f"{where}.role"),
        risk=risk,
        classified_by=_text(raw, "classified_by", where) or "",
        annex_iii=point,
        annex_i=annex_i,
        article_6_3=derogation,
        practice=practice,
        overseers=overseers,
        log_retention_days=days,
        decision_tools=decision_tools,
        notices=checked,
        records=records,
    )


_NOTICES: contextvars.ContextVar[frozenset[str]] = contextvars.ContextVar("marshal_ai_notices", default=frozenset())


@contextmanager
def ai_notices(*kinds: str) -> Iterator[None]:
    """State that these notices were given for the actions in this block
    (`ai_interaction`, `content_marked`, `emotion_or_biometric`, `deep_fake`,
    `public_interest_text`). Your application's statement: Marshal records
    it and does not check it. Never take it from model output."""
    unknown = sorted(set(kinds) - set(NOTICES))
    if unknown:
        raise ValueError(f"unknown notice(s) {unknown}")
    token = _NOTICES.set(_NOTICES.get() | set(kinds))
    try:
        yield
    finally:
        _NOTICES.reset(token)


class AIActRules:
    """The declared uses, and what has been checked before they run."""

    def __init__(self, uses: Iterable[AIUse]) -> None:
        self.uses = tuple(uses)
        if not self.uses:
            raise ValueError("declare at least one use")
        self._by_agent: dict[str, AIUse] = {}
        if len({u.name for u in self.uses}) != len(self.uses):
            raise ValueError("two uses have the same name")
        for use in self.uses:
            for agent in use.agents:
                if agent in self._by_agent:
                    raise ValueError(f"agent {agent!r} is declared in two uses; give it one")
                self._by_agent[agent] = use
        self._started: dict[str, Quarantine] = {}

    def use_for(self, agent_id: str) -> Optional[AIUse]:
        """The use `agent_id` (or `<agent>/<conversation>`) is declared in."""
        for name in _agents(Principal(agent_id)):
            if name in self._by_agent:
                return self._by_agent[name]
        return None

    def start(
        self,
        agent_id: str,
        *,
        audit_sink: Optional[AuditSink] = None,
        stop: Optional[Quarantine] = None,
        approvals: Optional[ApprovalHandler] = None,
    ) -> AIUse:
        """Call before the agent runs, with the objects you give its guards.
        Raises `AIActError` if its use is undeclared, prohibited, or
        high-risk without what it needs; a high-risk use is refused on every
        call until this has succeeded."""
        use = self.use_for(agent_id)
        if use is None:
            raise AIActError("this agent is in no declared AI use")
        if use.risk == "prohibited":
            raise AIActError(f"use {use.name!r} is declared a prohibited practice (Art. {use.practice})")
        if use.risk != "high":
            return use
        missing = []
        if not isinstance(audit_sink, AuditSink) or isinstance(audit_sink, InMemoryAuditSink):
            missing.append("an audit sink that outlives the process (Art. 12, 26(6))")
        if not isinstance(stop, Quarantine):
            missing.append("a Quarantine as the stop switch (Art. 14(4)(e))")
        if use.decision_tools and (
            not isinstance(approvals, ApprovalHandler) or isinstance(approvals, (AutoApprove, DeferToHostApprovalHandler))
        ):
            missing.append("an approval handler that a person answers (Art. 14(4)(d))")
        if use.two_persons:
            declared = {_person(o.name) for o in use.overseers}
            if not isinstance(approvals, TwoPersonApprovalHandler) or not approvals.overseers <= declared:
                missing.append("a TwoPersonApprovalHandler over the declared overseers (Art. 14(5))")
        if missing:
            raise AIActError(f"use {use.name!r} must not start without: {'; '.join(missing)}")
        assert stop is not None
        self._started[use.name] = stop
        return use

    def _gate(self, principal: Principal) -> list[AIUse]:
        """The uses this call belongs to: the actor's, then those of anyone
        it acts for. Raises `_Refusal` if any of them forbids acting."""
        actor = self.use_for(principal.id)
        if actor is None:
            raise _Refusal("this agent is in no declared AI use")
        uses = [actor]
        for other in principal.delegation_chain:
            use = self.use_for(other)
            if use is not None and use not in uses:
                uses.append(use)
        for use in uses:
            if use.risk == "prohibited":
                raise _Refusal(f"use {use.name!r} is declared a prohibited practice (Art. {use.practice})")
            if use.risk != "high":
                continue
            stop = self._started.get(use.name)
            if stop is None:
                raise _Refusal(f"high-risk use {use.name!r} has not passed start()")
            try:
                stopped = _stopped(stop, principal)
            except Exception as exc:
                raise _Refusal(f"the stop switch can't be read ({type(exc).__name__})") from exc
            if stopped is not None:
                raise _Refusal(f"use {use.name!r} has been stopped by a person")
        return uses

    def judge_tool(self, request: ToolCallRequest) -> _Verdict:
        try:
            uses = self._gate(request.principal)
            given = _NOTICES.get() | frozenset(_names(request.context.get("ai_notices", []), "ai_notices"))
            owed = {kind for use in uses for kind in use.notices.get(request.tool_name, ())}
            if owed - given:
                needed = ", ".join(f"{k} ({NOTICES[k]})" for k in sorted(owed - given))
                raise _Refusal(f"state that the notice was given: {needed}")
        except (_Refusal, ValueError) as exc:
            return _Verdict("deny", f"ai_act: {exc}")
        summary = f"ai_act: use {uses[0].name!r}, {uses[0].risk} risk as declared"
        if owed:
            summary += f", notice stated: {','.join(sorted(owed))}"
        if any(request.tool_name in use.decision_tools for use in uses):
            return _Verdict("require_approval", f"{summary}; held: a person confirms this output")
        return _Verdict("allow", summary)


def ai_act_rules_from_mapping(section: Any) -> AIActRules:
    """The `ai_act:` section of a policy file. Raises ValueError for anything
    it does not know."""
    raw = _known_keys(section, {"uses"}, "ai_act")
    uses = raw.get("uses")
    if not isinstance(uses, list):
        raise ValueError("'uses' must be a list")
    return AIActRules([_use(item, i) for i, item in enumerate(uses)])


class AIActToolPolicy(ToolPolicyWrapper):
    """Applies `rules` to a tool call, on top of another policy."""

    def __init__(self, base: ToolPolicy, rules: AIActRules) -> None:
        super().__init__(base)
        self._rules = rules

    def evaluate(self, request: ToolCallRequest) -> ToolDecision:
        decision = self._base.evaluate(request)
        if decision.outcome == "deny":
            return decision
        return _tighten(decision, self._rules.judge_tool(request))

    def stopped(self, request: ToolCallRequest) -> Optional[str]:
        # A person may pull the stop while another is still approving.
        mine = self._rules.judge_tool(request)
        return mine.reason if mine.outcome == "deny" else super().stopped(request)


class AIActModelPolicy(ModelPolicyWrapper):
    """Refuses a model call from an undeclared, prohibited, unstarted or
    stopped use."""

    def __init__(self, base: ModelPolicy, rules: AIActRules) -> None:
        super().__init__(base)
        self._rules = rules

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        decision = self._base.resolve(request)
        if decision.outcome != "allow":
            return decision
        try:
            uses = self._rules._gate(request.principal)
        except _Refusal as exc:
            return ModelDecision("deny", None, f"ai_act: {exc}")
        return ModelDecision("allow", decision.resolved_model, f"{decision.reason}; ai_act: use {uses[0].name!r}")

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        try:
            self._rules._gate(request.principal)
        except _Refusal:
            return []
        return self._base.fallback_chain(request)


class TwoPersonApprovalHandler(ApprovalHandler):
    """Approves only when two different named overseers have each approved
    the call (Art. 14(5)). `first` and `second` must report who answered
    through `approved_by`, as `QueuedApprovalHandler` does. The first
    approval is remembered in this process while the second is pending."""

    def __init__(
        self,
        first: ApprovalHandler,
        second: ApprovalHandler,
        overseers: Iterable[str],
        remember_seconds: float = 900.0,
    ) -> None:
        self.overseers = frozenset(_person(n) for n in _names(list(overseers), "overseers"))
        if len(self.overseers) < 2:
            raise ValueError("name at least two overseers")
        self._first = first
        self._second = second
        self._remember = remember_seconds
        self._held: dict[str, tuple[str, float]] = {}  # call -> first approver, when
        self._done: dict[str, str] = {}
        self._lock = threading.Lock()
        self.identity = "two-person"

    @staticmethod
    def _key(request: ToolCallRequest) -> str:
        return repr((
            request.tool_name, sorted((k, repr(v)) for k, v in request.arguments.items()),
            request.principal.id, request.principal.delegation_chain, request.risk_tier,
        ))

    def _ask(self, handler: ApprovalHandler, request: ToolCallRequest, shown: dict[str, Any]) -> Optional[str]:
        if handler.request_approval(request, shown) is not True:
            return None
        name = handler.approved_by(request)
        return name if _person(name) in self.overseers else None

    def request_approval(self, request: ToolCallRequest, redacted_arguments: dict[str, Any]) -> bool:
        key = self._key(request)
        with self._lock:  # taken out, so one first approval can't serve two calls
            held = self._held.pop(key, None)
        if held is not None and time.monotonic() - held[1] > self._remember:
            held = None
        if held is None:
            first = self._ask(self._first, request, redacted_arguments)
            if first is None:
                return False
            held = (first, time.monotonic())
        try:
            second = self._ask(self._second, request, redacted_arguments)
        except Exception:  # pending, usually: keep the first answer for the retry
            with self._lock:
                self._held[key] = held
            raise
        if second is None or _person(second) == _person(held[0]):
            return False
        with self._lock:
            self._done[key] = f"{held[0]} and {second}"
        return True

    def approved_by(self, request: ToolCallRequest) -> str:
        with self._lock:
            return self._done.pop(self._key(request), self.identity)


def ai_use_report(
    rules: AIActRules, entries: Iterable[Any], *, since: Optional[float] = None, until: Optional[float] = None
) -> dict[str, Any]:
    """Each declared use beside what the audit trail shows its agents did:
    counts of tool and model calls by outcome, who approved, and how far back
    the records go. No arguments or results. Evidence, not a conformity
    assessment."""
    seen: dict[str, dict[str, Any]] = {
        u.name: {"outcomes": Counter(), "approvers": Counter(), "first": None, "last": None} for u in rules.uses
    }
    undeclared = 0
    for entry in entries:
        outcome = getattr(entry, "outcome", None)
        when = entry.timestamp
        if outcome is None or (since is not None and when < since) or (until is not None and when > until):
            continue
        use = rules.use_for(entry.principal_id)
        if use is None:
            undeclared += 1
            continue
        row = seen[use.name]
        row["outcomes"][f"shadow {outcome}" if getattr(entry, "shadow", False) else outcome] += 1
        if getattr(entry, "approved_by", None):
            row["approvers"][entry.approved_by] += 1
        row["first"] = when if row["first"] is None else min(row["first"], when)
        row["last"] = when if row["last"] is None else max(row["last"], when)
    uses = []
    for use in rules.uses:
        row = seen[use.name]
        uses.append({
            "name": use.name, "purpose": use.purpose, "role": use.role, "risk_as_declared": use.risk,
            "classified_by": use.classified_by, "annex_iii": use.annex_iii, "annex_i": use.annex_i,
            "article_6_3": use.article_6_3, "practice": use.practice, "agents": list(use.agents),
            "overseers": [{"name": o.name, "competence": o.competence} for o in use.overseers],
            "decision_tools": sorted(use.decision_tools), "log_retention_days": use.log_retention_days,
            "records": dict(use.records), "outcomes": dict(row["outcomes"]), "approvers": dict(row["approvers"]),
            "first_record": row["first"], "last_record": row["last"],
        })
    return {"since": since, "until": until, "uses": uses, "records_from_undeclared_agents": undeclared}


def _day(timestamp: Optional[float]) -> str:
    return "none" if timestamp is None else time.strftime("%Y-%m-%d", time.gmtime(timestamp))


def render_ai_use_report_markdown(report: Mapping[str, Any]) -> str:
    """The result of `ai_use_report` as a Markdown page."""
    def counts(values: Mapping[str, int]) -> str:
        return ", ".join(f"{k} {v}" for k, v in sorted(values.items())) or "none"

    lines = [
        "# AI use report", "",
        "Classifications are the organisation's own, by the person named. Counts come from Marshal's "
        "audit trail. This is not a conformity assessment.", "",
        f"Records from agents in no declared use: {report['records_from_undeclared_agents']}",
    ]
    for use in report["uses"]:
        basis = use["annex_iii"] and f"Annex III {use['annex_iii']}" or use["annex_i"] or "no Annex III point"
        if use["article_6_3"]:
            basis += f", not high-risk under Art. 6(3)({use['article_6_3']})"
        if use["practice"]:
            basis = f"Art. {use['practice']}"
        overseers = "; ".join(f"{o['name']} ({o['competence']})" for o in use["overseers"]) or "none named"
        lines += [
            "", f"## {use['name']}", "",
            f"- Purpose: {use['purpose']}",
            f"- Role: {use['role']}",
            f"- Risk as declared: {use['risk_as_declared']} ({basis}), by {use['classified_by']}",
            f"- Agents: {', '.join(use['agents'])}",
            f"- Overseers: {overseers}",
            f"- Calls a person must confirm: {', '.join(use['decision_tools']) or 'none'}",
            f"- Log retention stated: {use['log_retention_days']} days" if use["log_retention_days"]
            else "- Log retention stated: none",
            f"- Calls by outcome: {counts(use['outcomes'])}",
            f"- Approvals by: {counts(use['approvers'])}",
            f"- Records run from {_day(use['first_record'])} to {_day(use['last_record'])} (UTC)",
        ]
        lines += [f"- {key.replace('_', ' ')} (as stated): {value}" for key, value in sorted(use["records"].items())]
    return "\n".join(lines) + "\n"
