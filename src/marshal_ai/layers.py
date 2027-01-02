"""Several sets of rules at once: company, country, team, one agent.

    version: 1
    layers:
      - name: company
        file: company.yaml                       # applies to everyone
      - name: eu
        file: gdpr.yaml
        applies_to: {jurisdictions: [EU]}
      - name: payments
        file: payments.yaml
        applies_to: {agents: [refund-bot]}
        exceptions_allowed: true
    exceptions:
      - id: refund-backlog
        layer: payments
        agent: refund-bot
        tool: issue_refund
        outcome: require_approval                # or allow
        approved_by: head-of-payments
        reason: January backlog
        expires: 2027-01-31

`load_policies` reads this like any other policy file, so guards, `serve`,
`replay` and `redteam` need nothing new. How layers combine:

- **Every layer that applies must agree.** Refuse beats ask-a-person beats
  allow. A later or narrower layer can't loosen an earlier one, so order
  doesn't matter for the answer.
- **Unknown means it applies.** A `region:eu` layer is skipped only for a
  caller known to be in another region: one with a `region:` attribute and
  not that one. The same goes for a call that doesn't say its jurisdiction.
- **No layer applies: refused.**
- **Exceptions are the only way to loosen a rule.** One agent, one tool, one
  layer, a reason, a name and an end date, and only in a layer that says
  `exceptions_allowed: true`. An exception changes the answer of the layer's
  `base` rule. Its wrappers (limits, secrets, egress) and every other layer
  still apply. `approved_by` is what the file says, not proof: protect the
  file with code review.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Callable, Generic, Iterable, Mapping, Optional, Sequence, TypeVar

from marshal_ai._hints import did_you_mean
from marshal_ai.models.base import ModelCallRequest, ModelDecision, ModelPolicy
from marshal_ai.models.policies import AllowAllModels
from marshal_ai.policy import Policy, PolicyDecision, Principal
from marshal_ai.tools.base import ToolCallRequest, ToolDecision, ToolPolicy, ToolPolicyWrapper

if TYPE_CHECKING:
    from marshal_ai.retrieval import Document

MAX_EXCEPTION_DAYS = 366
_SEVERITY = {"allow": 0, "require_approval": 1, "deny": 2}
_NO_LAYER = "no layer of rules applies to this call"

P = TypeVar("P")


def _is_agent(principal_id: str, agent: str) -> bool:
    """`support` is the agent, `support/chat-1` one of its conversations."""
    return principal_id == agent or principal_id.startswith(agent + "/")


@dataclass(frozen=True)
class Scope:
    """Who and what a layer is for. An empty field doesn't narrow; within a
    field any value is enough; every field given must match."""

    agents: frozenset[str] = frozenset()
    attributes: frozenset[str] = frozenset()
    tools: frozenset[str] = frozenset()
    jurisdictions: frozenset[str] = frozenset()

    def check(self, principal: Principal, tool: Optional[str] = None, jurisdiction: Any = None) -> tuple[bool, str]:
        """Whether the layer applies, and why, in words for a person."""
        hops = principal.hops()
        why = []
        if self.agents:
            if not any(_is_agent(hop.id, agent) for hop in hops for agent in self.agents):
                return False, f"only for {_names(self.agents)}"
            why.append("this agent")
        if self.attributes:
            held = frozenset().union(*(hop.attributes for hop in hops))
            matched = self.attributes & held
            if matched:
                why.append(_names(matched))
            else:
                unknown = sorted({a.partition(":")[0] for a in self.attributes if ":" in a}
                                 - {a.partition(":")[0] for a in held if ":" in a})
                if not unknown:
                    return False, f"only for {_names(self.attributes)}"
                why.append(f"{unknown[0]} is unknown, so the stricter reading is used")
        if self.tools:
            if tool not in self.tools:
                return False, f"only for the tools {_names(self.tools)}"
            why.append("this tool")
        if self.jurisdictions:
            if not isinstance(jurisdiction, str) or not jurisdiction.strip():
                why.append("jurisdiction is unknown, so the stricter reading is used")
            elif jurisdiction.strip().casefold() not in {j.casefold() for j in self.jurisdictions}:
                return False, f"only for {_names(self.jurisdictions)}"
            else:
                why.append(f"jurisdiction {jurisdiction.strip()}")
        return True, ", ".join(why) or "applies to everyone"


def _names(values: Iterable[str]) -> str:
    return ", ".join(sorted(values))


@dataclass(frozen=True)
class Layer(Generic[P]):
    name: str
    policy: P
    scope: Scope = field(default_factory=Scope)


@dataclass(frozen=True)
class LayerAnswer:
    """What one layer said about one call. `outcome` is None when the layer
    doesn't apply."""

    layer: str
    applies: bool
    why: str
    outcome: Optional[str] = None
    reason: str = ""


@dataclass(frozen=True)
class PolicyException:
    """One agreed, temporary loosening of one layer's base rule."""

    id: str
    layer: str
    agent: str
    tool: str
    outcome: str  # "allow" | "require_approval"
    approved_by: str
    reason: str
    expires_at: float

    def __post_init__(self) -> None:
        if self.outcome not in ("allow", "require_approval"):
            raise ValueError("outcome must be 'allow' or 'require_approval'")
        if _is_agent(self.approved_by, self.agent):
            raise ValueError("an agent can't approve its own exception")
        if self.expires_at > time.time() + MAX_EXCEPTION_DAYS * 86400:
            raise ValueError(f"expires must be within {MAX_EXCEPTION_DAYS} days; renew it when it runs out")

    def covers(self, request: ToolCallRequest, now: float) -> bool:
        return now < self.expires_at and request.tool_name == self.tool and _is_agent(request.principal.id, self.agent)


class ExceptionToolPolicy(ToolPolicyWrapper):
    """Applies agreed exceptions to a layer's base rule. The one policy that
    may loosen what it wraps, so it belongs directly around a base rule and
    inside every limit and check."""

    def __init__(self, base: ToolPolicy, exceptions: Iterable[PolicyException],
                 clock: Callable[[], float] = time.time) -> None:
        super().__init__(base)
        self._exceptions = tuple(exceptions)
        self._clock = clock

    def evaluate(self, request: ToolCallRequest) -> ToolDecision:
        decision = self._base.evaluate(request)
        for item in self._exceptions:
            if item.covers(request, self._clock()) and _SEVERITY[item.outcome] < _SEVERITY.get(decision.outcome, -1):
                return ToolDecision(
                    item.outcome,
                    f"exception {item.id!r} agreed by {item.approved_by!r} instead of "
                    f"{decision.outcome} ({decision.reason})")
        return decision


class _Layered(Generic[P]):
    def __init__(self, layers: Sequence[Layer[P]]) -> None:
        if not layers:
            raise ValueError("at least one layer is needed")
        self._layers = tuple(layers)

    @property
    def layers(self) -> tuple[Layer[P], ...]:
        return self._layers

    def _applying(self, principal: Principal, tool: Optional[str] = None, jurisdiction: Any = None) -> list[Layer[P]]:
        return [x for x in self._layers if x.scope.check(principal, tool, jurisdiction)[0]]


class LayeredToolPolicy(_Layered[ToolPolicy], ToolPolicy):
    def _for(self, request: ToolCallRequest) -> list[Layer[ToolPolicy]]:
        return self._applying(request.principal, request.tool_name, request.context.get("jurisdiction"))

    def evaluate(self, request: ToolCallRequest) -> ToolDecision:
        outcome, reasons = "allow", []
        for layer in self._for(request):
            decision = layer.policy.evaluate(request)
            reason = f"[{layer.name}] {decision.reason}"
            if decision.outcome == "deny" or decision.outcome not in _SEVERITY:
                return ToolDecision(decision.outcome, reason)  # the guard refuses an unknown outcome
            if _SEVERITY[decision.outcome] > _SEVERITY[outcome]:
                outcome, reasons = decision.outcome, []  # an approver needs the reasons for asking, not the others
            if decision.outcome == outcome:
                reasons.append(reason)
        return ToolDecision(outcome, "; ".join(reasons)) if reasons else ToolDecision("deny", _NO_LAYER)

    def explain(self, request: ToolCallRequest) -> list[LayerAnswer]:
        """Every layer's own answer. It evaluates the rules, so limits count
        it: use a separately loaded copy, as `marshal-ai explain` does."""
        answers = []
        for layer in self._layers:
            applies, why = layer.scope.check(request.principal, request.tool_name, request.context.get("jurisdiction"))
            decision = layer.policy.evaluate(request) if applies else None
            answers.append(LayerAnswer(layer.name, applies, why, decision and decision.outcome,
                                       decision.reason if decision else ""))
        return answers

    def stopped(self, request: ToolCallRequest) -> Optional[str]:
        return next((reason for x in self._layers if (reason := x.policy.stopped(request))), None)

    def redact_arguments(self, request: ToolCallRequest) -> dict[str, Any]:
        # A call no layer claims is refused but still logged: hide what any layer would.
        for layer in self._for(request) or self._layers:
            request = replace(request, arguments=layer.policy.redact_arguments(request))
        return dict(request.arguments)

    def inspect_result(self, request: ToolCallRequest, result: Any) -> Any:
        for layer in self._for(request) or self._layers:
            result = layer.policy.inspect_result(request, result)
        return result

    def record_outcome(self, request: ToolCallRequest, success: bool, latency_ms: Optional[float] = None,
                       error: Optional[str] = None) -> None:
        for layer in self._for(request):
            layer.policy.record_outcome(request, success, latency_ms, error)


class LayeredPolicy(_Layered[Policy], Policy):
    """For retrieval. A document search carries no jurisdiction, so a layer
    for one always applies here."""

    def evaluate(self, principal: Principal, metadata: dict[str, Any]) -> PolicyDecision:
        reasons = []
        for layer in self._applying(principal):
            decision = layer.policy.evaluate(principal, metadata)
            reasons.append(f"[{layer.name}] {decision.reason}")
            if not decision.allowed:
                return PolicyDecision(False, reasons[-1])
        return PolicyDecision(True, "; ".join(reasons)) if reasons else PolicyDecision(False, _NO_LAYER)

    def redact(self, principal: Principal, document: "Document") -> "Document":
        for layer in self._applying(principal) or self._layers:
            document = layer.policy.redact(principal, document)
        return document

    def to_filter(self, principal: Principal) -> Optional[dict[str, Any]]:
        # Two filters can't be joined the same way in every store, and the guard checks each document anyway.
        applying = self._applying(principal)
        return applying[0].policy.to_filter(principal) if len(applying) == 1 else None


def _names_no_model(policy: ModelPolicy) -> bool:
    """Whether the layer only limits models (`allow_all` at the bottom)
    rather than listing them."""
    base: Any = policy
    while isinstance(getattr(base, "base", None), ModelPolicy):
        base = base.base
    return isinstance(base, AllowAllModels)


class LayeredModelPolicy(_Layered[ModelPolicy], ModelPolicy):
    """Picks the first model that every applying layer accepts. Layers that
    list models are asked with the logical name; layers that only limit
    (built on `allow_all`) are then asked about the real model.

    Usage reports carry no jurisdiction, so they count against every layer
    that could apply: a shared budget can fill early, never late."""

    def _for(self, request: ModelCallRequest) -> list[Layer[ModelPolicy]]:
        return self._applying(request.principal, None, request.context.get("jurisdiction"))

    def _choose(self, request: ModelCallRequest) -> tuple[ModelDecision, list[str]]:
        layers = self._for(request)
        if not layers:
            return ModelDecision("deny", None, _NO_LAYER), []
        listing = [x for x in layers if not _names_no_model(x.policy)]
        limiting = [x for x in layers if _names_no_model(x.policy)]
        names, reasons = [request.logical_name], []
        for index, layer in enumerate(listing):
            decision = layer.policy.resolve(request)
            if decision.outcome != "allow" or decision.resolved_model is None:
                return ModelDecision("deny", None, f"[{layer.name}] {decision.reason}"), []
            accepted = [decision.resolved_model, *layer.policy.fallback_chain(request)]
            names = accepted if index == 0 else [n for n in names if n in accepted]
            reasons.append(f"[{layer.name}] {decision.reason}")
            if not names:
                return ModelDecision("deny", None, f"[{layer.name}] accepts none of the models the other layers do"), []
        refused = ""
        usable = []
        for name in names:
            for layer in limiting:
                answer = layer.policy.resolve(replace(request, logical_name=name, peek=True))
                if answer.outcome != "allow" or answer.resolved_model != name:
                    refused = refused or f"[{layer.name}] {answer.reason}"
                    break
            else:
                usable.append(name)
        if not usable:
            return ModelDecision("deny", None, refused), []
        for layer in limiting if not request.peek else ():
            answer = layer.policy.resolve(replace(request, logical_name=usable[0]))
            if answer.outcome != "allow":
                return ModelDecision("deny", None, f"[{layer.name}] {answer.reason}"), []
            reasons.append(f"[{layer.name}] {answer.reason}")
        return ModelDecision("allow", usable[0], "; ".join(reasons)), usable[1:]

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        return self._choose(request)[0]

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        return self._choose(replace(request, peek=True))[1]

    def explain(self, request: ModelCallRequest) -> list[LayerAnswer]:
        """Every layer's own answer, asked with the logical name."""
        answers = []
        for layer in self._layers:
            applies, why = layer.scope.check(request.principal, None, request.context.get("jurisdiction"))
            decision = layer.policy.resolve(replace(request, peek=True)) if applies else None
            answers.append(LayerAnswer(layer.name, applies, why, decision and decision.outcome,
                                       decision.reason if decision else ""))
        return answers

    def record_usage(self, principal: Principal, model: str, prompt_tokens: int, completion_tokens: int) -> None:
        for layer in self._applying(principal):
            layer.policy.record_usage(principal, model, prompt_tokens, completion_tokens)

    def record_outcome(self, principal: Principal, model: str, success: bool, latency_ms: Optional[float] = None,
                       error: Optional[str] = None) -> None:
        for layer in self._applying(principal):
            layer.policy.record_outcome(principal, model, success, latency_ms, error)


# --------------------------------------------------------------------------
# Reading the `layers:` and `exceptions:` sections. Errors are ValueErrors
# naming the entry; `load_policies` turns them into PolicyConfigError.
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class LayerSpec:
    name: str
    rules: Mapping[str, Any]
    scope: Scope
    exceptions: tuple[PolicyException, ...]


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError(f"{where}: must be a line of text")
    return value


def _mapping(value: Any, where: str, needed: set[str], optional: set[str] = frozenset()) -> dict[str, Any]:  # type: ignore[assignment]
    if not isinstance(value, dict):
        raise ValueError(f"{where}: expected a mapping, got {type(value).__name__}")
    if missing := sorted(needed - set(value)):
        raise ValueError(f"{where}: missing {', '.join(missing)}")
    if unknown := sorted(str(k) for k in set(value) - needed - optional):
        raise ValueError(f"{where}: unknown key(s) {', '.join(unknown)}{did_you_mean(unknown[0], needed | optional)}")
    return value


def _scope(value: Any, where: str) -> Scope:
    kinds = {"agents", "attributes", "tools", "jurisdictions"}
    data = _mapping(value, where, set(), kinds)
    if not data:
        raise ValueError(f"{where}: is empty; leave it out for a layer that applies to everyone")
    for kind, values in data.items():
        if not isinstance(values, list) or not values:
            raise ValueError(f"{where}.{kind}: expected a list of names")
    return Scope(**{k: frozenset(_text(v, f"{where}.{k}") for v in values) for k, values in data.items()})


def _expiry(value: Any, where: str) -> float:
    """A day means the end of that day, UTC. A time needs its offset."""
    try:
        if isinstance(value, str):
            value = date.fromisoformat(value) if len(value) == 10 else datetime.fromisoformat(value.replace("Z", "+00:00"))
        if isinstance(value, datetime):
            if value.tzinfo is None:
                raise ValueError("no time zone")
            return value.timestamp()
        if isinstance(value, date):
            return (datetime(value.year, value.month, value.day, tzinfo=timezone.utc) + timedelta(days=1)).timestamp()
    except (ValueError, OverflowError):
        pass
    raise ValueError(f"{where}: must be a day like 2027-01-31, or a time with its offset like 2027-01-31T18:00:00Z")


def read_layers(layers: Any, exceptions: Any) -> list[LayerSpec]:
    """The sections with every `file:` already replaced by its `policy:`."""
    if not isinstance(layers, list) or not layers:
        raise ValueError("layers: expected a list")
    if not isinstance(exceptions, list):
        raise ValueError("exceptions: expected a list")
    open_to_exceptions: dict[str, bool] = {}
    parsed = []
    for i, raw in enumerate(layers):
        where = f"layers[{i}]"
        data = _mapping(raw, where, {"name", "policy"}, {"applies_to", "exceptions_allowed"})
        name = _text(data["name"], f"{where}.name")
        if name in open_to_exceptions:
            raise ValueError(f"{where}: the name {name!r} is used twice")
        allowed = data.get("exceptions_allowed", False)
        if not isinstance(allowed, bool):
            raise ValueError(f"{where}.exceptions_allowed: must be true or false")
        open_to_exceptions[name] = allowed
        rules = _mapping(data["policy"], f"{where}.policy", set(),
                         {"version", "ai_act", "data_protection", "retrieval_policy", "tool_policy", "model_policy"})
        scope = _scope(data["applies_to"], f"{where}.applies_to") if "applies_to" in data else Scope()
        if scope.tools and {"retrieval_policy", "model_policy"} & set(rules):
            raise ValueError(f"{where}.applies_to.tools: only works for a layer whose rules are all about tools")
        parsed.append((name, rules, scope))

    found: dict[str, PolicyException] = {}
    fields = {"id", "layer", "agent", "tool", "outcome", "approved_by", "reason", "expires"}
    for i, raw in enumerate(exceptions):
        where = f"exceptions[{i}]"
        data = dict(_mapping(raw, where, fields))
        expires_at = _expiry(data.pop("expires"), f"{where}.expires")
        texts = {k: _text(v, f"{where}.{k}") for k, v in data.items()}
        if texts["id"] in found:
            raise ValueError(f"{where}: the id {texts['id']!r} is used twice")
        if texts["layer"] not in open_to_exceptions:
            raise ValueError(f"{where}: there is no layer {texts['layer']!r}")
        if not open_to_exceptions[texts["layer"]]:
            raise ValueError(f"{where}: layer {texts['layer']!r} doesn't allow exceptions")
        if "tool_policy" not in next(rules for name, rules, _ in parsed if name == texts["layer"]):
            raise ValueError(f"{where}: layer {texts['layer']!r} has no tool rules to make an exception to")
        try:
            found[texts["id"]] = PolicyException(expires_at=expires_at, **texts)
        except ValueError as exc:
            raise ValueError(f"{where}: {exc}") from exc
    return [LayerSpec(name, rules, scope, tuple(x for x in found.values() if x.layer == name))
            for name, rules, scope in parsed]
