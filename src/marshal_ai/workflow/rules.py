"""The rules a map is judged against, asked through the real policy classes."""

from __future__ import annotations

import copy
import itertools
import time
from dataclasses import dataclass, replace
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable, Optional

from marshal_ai.config import LoadedPolicies, PolicyConfigError, _load_source, _read_rules, load_policies
from marshal_ai.layers import LayerAnswer
from marshal_ai.models import ModelCallRequest, ModelDecision
from marshal_ai.policy import Principal
from marshal_ai.tools import ToolCallRequest, ToolDecision
from marshal_ai.workflow.model import Node, WorkflowError

SEVERITY = {"allow": 0, "require_approval": 1, "deny": 2}
UNLISTED_MODEL = "marshal-unlisted-model-probe"
LOOP_PROBE_CALLS = 1_000
ELSEWHERE = "somewhere-else"
# These refuse until the running program supplies consent or starts the agent, which a map can't.
_NOT_JUDGED = ("ai_act", "data_protection")


def _plain(value: Any) -> Any:
    """YAML reads a bare day as a date; JSON and the UI need text."""
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    return value


def read_rules(source: "str | Path | dict[str, Any]") -> dict[str, Any]:
    """The rules of a policy file as one dict that `load_policies` takes, layer
    files included. Raises `WorkflowError` when the rules don't load."""
    try:
        rules = _plain(copy.deepcopy(_read_rules(source)))
        load_policies(rules)
    except (PolicyConfigError, RecursionError) as exc:
        raise WorkflowError(f"the rules can't be used: {exc}") from exc
    return rules


def layer_files(path: "str | Path") -> dict[str, str]:
    """`{layer name: file name}` for the layers of a rules file that live in
    their own file."""
    try:
        raw = _load_source(path)
    except PolicyConfigError as exc:
        raise WorkflowError(f"the rules can't be used: {exc}") from exc
    layers = raw.get("layers") if isinstance(raw, dict) else None
    return {x["name"]: x["file"] for x in layers or ()
            if isinstance(x, dict) and isinstance(x.get("name"), str) and isinstance(x.get("file"), str)}


def documents(rules: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """(layer name, rules) for each set of rules; ("", rules) without layers."""
    if "layers" not in rules:
        return [("", rules)]
    return [(layer["name"], layer["policy"]) for layer in rules["layers"]]


def _without_unjudged(rules: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    rules = copy.deepcopy(rules)
    found: set[str] = set()
    for _, document in documents(rules):
        for name in _NOT_JUDGED:
            if document.pop(name, None) is not None:
                found.add(name)
        for surface in ("retrieval_policy", "tool_policy", "model_policy"):
            spec = document.get(surface)
            if spec and spec.get("wrappers"):
                spec["wrappers"] = [w for w in spec["wrappers"] if w.get("type") not in _NOT_JUDGED]
    return rules, sorted(found)


def _uses_tool_tiers(value: Any) -> bool:
    if isinstance(value, dict):
        tiers = value.get("tiers")
        if isinstance(tiers, dict) and any(str(k).startswith("tool:") for k in tiers):
            return True
        return any(_uses_tool_tiers(v) for v in value.values())
    return isinstance(value, list) and any(_uses_tool_tiers(v) for v in value)


def tool_tier(node: Node, rules: Optional[dict[str, Any]]) -> str:
    """The risk tier the code passes for a tool: the map's, else one per tool
    when the rules are written that way, else the guard's default."""
    if node.tier:
        return node.tier
    return f"tool:{node.name}" if _uses_tool_tiers(rules) else "low"


@dataclass(frozen=True)
class Answer:
    outcome: str
    reason: str
    layers: tuple[LayerAnswer, ...] = ()
    jurisdiction: Optional[str] = None


class Judge:
    """Every question is asked as a new conversation, so limits and what an
    earlier question read never carry over by accident."""

    def __init__(self, rules: "str | Path | dict[str, Any] | None") -> None:
        self.rules = None if rules is None else read_rules(rules)
        self.not_judged: list[str] = []
        self._judged: Optional[dict[str, Any]] = None
        now = time.time()
        self._clock = lambda: now
        self._cache: dict[tuple[Any, ...], Answer] = {}
        if self.rules is not None:
            self._judged, self.not_judged = _without_unjudged(self.rules)
        self._conversations = itertools.count()
        first = self._shared = self.load()
        self._limits: dict[tuple[str, str], bool] = {}
        self.has_tool_rules = first is not None and first.tool_policy is not None
        self.has_model_rules = first is not None and first.model_policy is not None
        self._jurisdictions = sorted({
            j for policy in (first and (first.tool_policy, first.model_policy)) or ()
            for layer in getattr(policy, "layers", ()) for j in layer.scope.jurisdictions
        })

    def load(self) -> Optional[LoadedPolicies]:
        if self._judged is None:
            return None
        try:
            return load_policies(self._judged, clock=self._clock)
        except PolicyConfigError as exc:
            raise WorkflowError(f"the rules can't be used: {exc}") from exc

    def contexts(self, jurisdiction: Optional[str] = None) -> list[dict[str, str]]:
        """What a call may say about where it is. Without a chosen place, all
        of them are tried and the most permissive answer counts."""
        if jurisdiction:
            return [{"jurisdiction": jurisdiction}]
        if not self._jurisdictions:
            return [{}]
        return [{}, *({"jurisdiction": j} for j in (*self._jurisdictions, ELSEWHERE))]

    def caller(self, agent: str, attributes: Iterable[str] = ()) -> Principal:
        return Principal(f"{agent}/review-{next(self._conversations)}", frozenset(attributes))

    def tool_request(self, agent: str, node: Node, context: dict[str, str], attributes: Iterable[str] = (),
                     arguments: Optional[dict[str, Any]] = None,
                     principal: Optional[Principal] = None) -> ToolCallRequest:
        return ToolCallRequest(node.name, arguments or {}, principal or self.caller(agent, attributes),
                               tool_tier(node, self.rules), dict(context))

    def model_request(self, agent: str, model: str, context: dict[str, str],
                      attributes: Iterable[str] = ()) -> ModelCallRequest:
        return ModelCallRequest(model, self.caller(agent, attributes), dict(context), peek=True)

    def _ask(self, request: Any, model: bool) -> Answer:
        loaded = self._shared
        policy = loaded and (loaded.model_policy if model else loaded.tool_policy)
        if policy is None:
            return Answer("allow", "no rules cover this kind of call")
        jurisdiction = request.context.get("jurisdiction")
        try:
            layers = tuple(policy.explain(request)) if hasattr(policy, "explain") else ()
            # Explaining counts against limits, so the answer is asked as another conversation.
            again = replace(request, principal=self.caller(request.principal.id.rsplit("/", 1)[0],
                                                           request.principal.attributes))
            decision: Any = policy.resolve(again) if model else policy.evaluate(again)
        except Exception as exc:  # a rule that crashes must not read as "fine"
            raise WorkflowError(f"a rule failed while being checked: {type(exc).__name__}: {exc}") from exc
        outcome = decision.outcome if decision.outcome in SEVERITY else "deny"
        if not layers:
            layers = (LayerAnswer("rules", True, "the only rules in use", outcome, decision.reason),)
        return Answer(outcome, decision.reason, layers, jurisdiction)

    def _weakest(self, make: Any, model: bool, jurisdiction: Optional[str]) -> Answer:
        found: Optional[Answer] = None
        for context in self.contexts(jurisdiction):
            answer = self._ask(make(context), model)
            if found is None or SEVERITY[answer.outcome] < SEVERITY[found.outcome]:
                found = answer
        assert found is not None
        return found

    def tool(self, agent: str, node: Node, attributes: Iterable[str] = (),
             jurisdiction: Optional[str] = None) -> Answer:
        attributes = tuple(sorted(attributes))
        key = ("tool", agent, node.name, tool_tier(node, self.rules), attributes, jurisdiction)
        if key not in self._cache:
            self._cache[key] = self._weakest(
                lambda context: self.tool_request(agent, node, context, attributes), False, jurisdiction)
        return self._cache[key]

    def model(self, agent: str, model: str, attributes: Iterable[str] = (),
              jurisdiction: Optional[str] = None) -> Answer:
        attributes = tuple(sorted(attributes))
        key = ("model", agent, model, attributes, jurisdiction)
        if key not in self._cache:
            self._cache[key] = self._weakest(
                lambda context: self.model_request(agent, model, context, attributes), True, jurisdiction)
        return self._cache[key]

    def sends_after_reading(self, agent: str, reads: list[Node], send: Node) -> bool:
        """Whether one conversation can read with `reads` and then `send` with
        nobody asked, under any jurisdiction."""
        policy = self._shared and self._shared.tool_policy
        if policy is None:
            return True
        for context in self.contexts():
            conversation = self.caller(agent)
            # A tool the rules refuse can't be used to read.
            for node in (*reads, send):
                decision = policy.evaluate(self.tool_request(agent, node, context, principal=conversation))
            if decision.outcome == "allow":
                return True
        return False

    def call_limit(self, calls: list[tuple[str, Node]]) -> bool:
        """Whether the rules stop every one of these calls sooner or later,
        by trying each many times with different arguments."""
        policy = self._shared and self._shared.tool_policy
        if policy is None:
            return False
        for agent, node in calls:
            for context in self.contexts():
                conversation = self.caller(agent)
                for i in range(LOOP_PROBE_CALLS):
                    request = self.tool_request(agent, node, context, arguments={"turn": i}, principal=conversation)
                    if policy.evaluate(request).outcome != "allow":
                        break
                else:
                    return False
        return True

    def has_spending_limit(self, agent: str, model: str) -> bool:
        if (agent, model) not in self._limits:
            self._limits[(agent, model)] = self._spending_limit(agent, model)
        return self._limits[(agent, model)]

    def _spending_limit(self, agent: str, model: str) -> bool:
        for context in self.contexts():
            loaded = self._shared
            if loaded is None or loaded.model_policy is None:
                return False
            request = self.model_request(agent, model, context)
            decision: ModelDecision = loaded.model_policy.resolve(request)
            if decision.outcome != "allow" or decision.resolved_model is None:
                continue
            loaded.model_policy.record_usage(request.principal, decision.resolved_model, 10**9, 10**9)
            if loaded.model_policy.resolve(request).outcome == "allow":
                return False
        return True


__all__ = ["Answer", "Judge", "SEVERITY", "ToolDecision", "UNLISTED_MODEL", "documents", "layer_files", "read_rules",
           "tool_tier"]
