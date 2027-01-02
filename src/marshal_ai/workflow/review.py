"""What is dangerous in a map, and the path that makes it possible.

Each check is a small function. The rules are asked, through the real policy
classes, what they would do; nothing here reads the YAML to guess.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from marshal_ai.layers import _expiry, _is_agent
from marshal_ai.starter import TRAITS
from marshal_ai.workflow.graph import Call, Graph
from marshal_ai.workflow.model import Edge, Node, Workflow
from marshal_ai.workflow.rules import UNLISTED_MODEL, Judge

SEVERITIES = ("critical", "high", "medium", "low")
MAX_RISKS = 2_000
MAX_LOOP_PROBES = 20
_POWERS = ("reads_private", "sends_out", "irreversible")
_SOON_SECONDS = 14 * 86400
# What the built-in base rules say when nothing in them is about this tool.
_UNNAMED = ("not configured, default", "AllowAllTools")


@dataclass(frozen=True)
class Risk:
    id: str
    severity: str  # "critical" | "high" | "medium" | "low"
    title: str
    why: str
    nodes: list[str] = field(default_factory=list)  # ids to highlight
    path: list[dict[str, str]] = field(default_factory=list)  # [{"from", "to"}] showing how
    fix: Optional[dict[str, Any]] = None  # a change for apply_change

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def traits_of(node: Node) -> frozenset[str]:
    """What a step does. A tool nobody described could do anything."""
    if node.kind == "tool" and (not node.traits or "unsure" in node.traits):
        return frozenset(TRAITS)
    return frozenset(node.traits) & frozenset(TRAITS)


def _said(node: Node) -> str:
    text = node.label or node.name
    return f"'{text[:80]}'"


def _risk(check: str, severity: str, title: str, why: str, about: Iterable[str], path: Iterable[Edge] = (),
          fix: Optional[dict[str, Any]] = None) -> Risk:
    edges = list(dict.fromkeys(path))
    about = list(about)
    ids = list(dict.fromkeys([*about, *(x for e in edges for x in (e.source, e.target))]))
    digest = hashlib.sha256("\0".join(about).encode()).hexdigest()[:10]
    return Risk(f"{check}-{digest}", severity, title, why, ids, [{"from": e.source, "to": e.target} for e in edges], fix)


def _ask_first(node: Node) -> dict[str, Any]:
    return {"kind": "require_approval", "tool": node.name}


@dataclass
class _Context:
    workflow: Workflow
    graph: Graph
    judge: Judge

    def __post_init__(self) -> None:
        graph = self.graph
        self.used_by: dict[str, set[str]] = {}  # agent name -> the steps it calls
        self.callers: dict[str, list[Call]] = {}  # step -> the calls that reach it
        for call in graph.calls:
            self.used_by.setdefault(call.agent_name, set()).add(call.target.id)
            self.callers.setdefault(call.target.id, []).append(call)
        self.private = graph.flow(n.id for n in self._readers("reads_private"))
        self.outside = graph.flow(n.id for n in self._readers("reads_outside"))
        self.alone = graph.without_a_person()

    def _readers(self, trait: str) -> Iterator[Node]:
        """Steps that bring `trait` in. A tool the rules refuse to everyone who could call it brings nothing."""
        for node in self.graph.nodes.values():
            if trait in traits_of(node) and (node.kind != "tool" or any(
                    self.judge.tool(c.agent_name, node).outcome != "deny" for c in self.callers.get(node.id, ()))):
                yield node

    def tool_calls(self) -> Iterator[Call]:
        return (c for c in self.graph.calls if c.target.kind == "tool")

    def allowed(self, call: Call) -> bool:
        return self.judge.tool(call.agent_name, call.target).outcome == "allow"

    def unwatched(self, call: Call) -> bool:
        """Whether the program can get to this call with nobody in between."""
        if any(self.graph.nodes[e.target].kind == "person" for e in call.path):
            return False
        return call.agent is None or call.agent.id in self.alone


def _sources(context: _Context, parents: dict[str, Optional[Edge]], call: Call, trait: str) -> tuple[list[Edge], Optional[Node]]:
    """How something with `trait` reaches this call: the path and where it
    starts. The tool being called counts for itself."""
    if call.agent is not None and call.agent.id in parents:
        path = context.graph.trace(parents, call.agent.id)
        start = call.agent.id
        if path:
            first = path[0]
            start = first.target if first.kind == "uses" and context.graph.nodes[first.target].kind != "agent" \
                else first.source
        return path, context.graph.nodes[start]
    if trait in traits_of(call.target):
        return [], call.target
    return [], None


def check_trifecta(context: _Context) -> Iterator[Risk]:
    for call in context.tool_calls():
        tool = call.target
        if "sends_out" not in traits_of(tool) or not context.allowed(call) or not context.unwatched(call):
            continue
        private_path, private = _sources(context, context.private, call, "reads_private")
        outside_path, outside = _sources(context, context.outside, call, "reads_outside")
        if private is None or outside is None:
            continue
        # Only reads by the sending agent itself are in the conversation the rules see.
        own = context.used_by[call.agent_name]
        same_agent = all(n.kind == "tool" and n.id in own for n in (private, outside))
        reads = list({n.id: n for n in (private, outside) if n.id != tool.id}.values()) if same_agent else []
        if same_agent and not context.judge.sends_after_reading(call.agent_name, reads, tool):
            continue
        across = "" if same_agent else (
            " The rules count what each agent has read on its own, so the sending agent looks clean to them.")
        yield _risk(
            "trifecta", "critical", f"Private data can be sent out after reading outside text: {_said(tool)}",
            f"Text an outsider wrote ({_said(outside)}) and private data ({_said(private)}) can both reach "
            f"'{call.agent_name}', which can then send with {_said(tool)} without asking anyone. A hidden "
            f"instruction in that text could make it send the data to the outsider.{across}",
            [call.agent.id if call.agent else tool.id, tool.id, private.id, outside.id],
            [*outside_path, *private_path, *call.path], _ask_first(tool))


def check_irreversible(context: _Context) -> Iterator[Risk]:
    for call in context.tool_calls():
        tool = call.target
        if "irreversible" not in traits_of(tool) or not context.unwatched(call) or not context.allowed(call):
            continue
        tainted = call.agent is not None and call.agent.id in context.outside
        way = context.graph.trace(context.alone, call.agent.id) if call.agent else []
        yield _risk(
            "irreversible", "critical" if tainted else "high",
            f"Something that can't be undone runs with nobody asked: {_said(tool)}",
            f"'{call.agent_name}' can use {_said(tool)} and no person is asked on the way, by the map or by the "
            "rules." + (" The agent also reads text that outsiders can write." if tainted else ""),
            [call.agent.id if call.agent else tool.id, tool.id], [*way, *call.path], _ask_first(tool))


def check_loops(context: _Context) -> Iterator[Risk]:
    graph = context.graph
    people = [n.id for n in graph.of_kind("person")]
    for number, members in enumerate(graph.loops(skip=people)):
        if any(graph.nodes[m].max_turns for m in members):
            continue
        inside = set(members)
        calls = [c for c in graph.calls
                 if c.target.kind == "tool" and (c.target.id in inside or (c.agent and c.agent.id in inside))]
        unique = list({(c.agent_name, c.target.id): (c.agent_name, c.target) for c in calls}.values())
        if unique and number < MAX_LOOP_PROBES and context.judge.call_limit(unique[:10]) and len(unique) <= 10:
            continue
        edges = [e for m in members for e in graph.out[m] if e.target in inside]
        names = ", ".join(_said(graph.nodes[m]) for m in members[:6])
        yield _risk(
            "loop", "medium", f"A loop with no limit: {names}",
            "These steps can repeat without end: the map shows no turn limit and the rules never stop the "
            "calls. This costs money and can repeat actions. Your framework may have its own limit; check it.",
            members, edges,
            {"kind": "limit_calls", "max_calls": 60, "window_seconds": 60} if unique else None)


def check_coverage(context: _Context) -> Iterator[Risk]:
    calls = list(context.tool_calls())
    if not context.judge.has_tool_rules:
        if calls:
            yield _risk("no-rules", "high", "No rules about tools",
                        "Nothing checks what any agent does with its tools. Start with `marshal-ai init`.",
                        [c.target.id for c in calls][:50])
        return
    for call in calls:
        tool, answer = call.target, context.judge.tool(call.agent_name, call.target)
        about = [call.agent.id if call.agent else tool.id, tool.id]
        # A layer that only allows the rest doesn't count: some layer has to name the tool.
        named = any(x.applies and not any(mark in x.reason for mark in _UNNAMED) for x in answer.layers)
        if answer.layers and not any(x.applies for x in answer.layers):
            yield _risk("uncovered", "medium", f"No layer of rules is for '{call.agent_name}'",
                        f"Its calls to {_said(tool)} are refused because no layer applies to it.", about, call.path)
        elif answer.outcome == "allow" and not named:
            yield _risk("uncovered", "high" if traits_of(tool) & set(_POWERS) else "medium",
                        f"No rule names this tool, and it runs anyway: {_said(tool)}",
                        f"'{call.agent_name}' can use it because the rules allow whatever they don't list.",
                        about, call.path, _ask_first(tool))
        elif answer.outcome == "deny" and not named:
            yield _risk("unlisted", "low", f"The rules will refuse this tool: {_said(tool)}",
                        f"No rule lists it for '{call.agent_name}'. That is safe, but the agent can't use it.",
                        about, call.path)


def check_deputy(context: _Context) -> Iterator[Risk]:
    graph = context.graph
    allowed: dict[str, dict[str, Node]] = {}
    usable: dict[str, set[str]] = {}
    for call in context.tool_calls():
        if call.agent is None:
            continue
        outcome = context.judge.tool(call.agent_name, call.target).outcome
        if outcome != "deny":
            usable.setdefault(call.agent.id, set()).update(traits_of(call.target))
        if outcome == "allow":
            allowed.setdefault(call.agent.id, {})[call.target.id] = call.target
    for agent in graph.of_kind("agent"):
        tainted = agent.id in context.outside
        queue = [(e, (e,)) for e in graph.out[agent.id]]
        seen: set[str] = set()
        while queue:
            edge, path = queue.pop(0)
            other = graph.nodes[edge.target]
            if other.id in seen:
                continue
            seen.add(other.id)
            if other.kind == "decision":
                queue += [(e, (*path, e)) for e in graph.out[other.id]]
                continue
            # A plain next step between agents is only a worry when outsiders can steer the first.
            if other.kind != "agent" or other.id == agent.id or (path[-1].kind == "next" and not tainted):
                continue
            extra = [n for n in allowed.get(other.id, {}).values()
                     if (traits_of(n) & set(_POWERS)) - usable.get(agent.id, set())]
            if not extra:
                continue
            extra.sort(key=lambda n: ("irreversible" not in traits_of(n), n.id))
            yield _risk(
                "deputy", "high" if tainted else "medium",
                f"{_said(agent)} can pass work to an agent with wider powers: {_said(other)}",
                f"{_said(other)} can use {', '.join(_said(n) for n in extra[:5])} without asking anyone, and "
                f"{_said(agent)} can't do that itself. Whoever steers the first agent can try to use the second."
                + (" The first agent reads outside text." if tainted else ""),
                [agent.id, other.id, *(n.id for n in extra)], path, _ask_first(extra[0]))


def check_models(context: _Context) -> Iterator[Risk]:
    calls = [c for c in context.graph.calls if c.target.kind == "model"]
    agents = context.graph.of_kind("agent")
    if not context.judge.has_model_rules:
        if agents:
            first = calls[0].target.name if calls else None
            yield _risk("models", "medium", "No list of allowed models, and no spending limit",
                        "Nothing checks which model an agent calls or what it spends.",
                        [c.target.id for c in calls] or [a.id for a in agents][:50],
                        fix={"kind": "add_model_allowlist", "model": first} if first else None)
        return
    for call in calls:
        agent, name = call.agent_name, call.target.name
        about = [call.agent.id if call.agent else call.target.id, call.target.id]
        if context.judge.model(agent, UNLISTED_MODEL).outcome == "allow":
            yield _risk("any-model", "medium", f"'{agent}' may use any model",
                        "The rules have no list of allowed models for this agent.", about, call.path)
        elif context.judge.model(agent, name).outcome != "allow":
            yield _risk("model-refused", "low", f"The rules will refuse a model: {_said(call.target)}",
                        f"{context.judge.model(agent, name).reason}. Check the model's name.", about, call.path)
            continue
        if not context.judge.has_spending_limit(agent, name):
            yield _risk("budget", "medium", f"No spending limit on {_said(call.target)} for '{agent}'",
                        "A stuck or misused agent can keep calling the model. Add a budget with your real prices.",
                        about, call.path)


def check_unsure(context: _Context) -> Iterator[Risk]:
    for tool in context.graph.of_kind("tool"):
        if tool.traits and "unsure" not in tool.traits:
            continue
        open_to = any(context.allowed(c) for c in context.callers.get(tool.id, ()))
        yield _risk("unsure", "medium" if open_to else "low", f"Nobody has said what this tool does: {_said(tool)}",
                    "It is treated as if it could do anything. Say what it does in the map (its traits).",
                    [tool.id], fix=_ask_first(tool) if open_to else None)


def check_exceptions(context: _Context) -> Iterator[Risk]:
    now = time.time()
    tools = context.graph.of_kind("tool")
    agents = context.graph.of_kind("agent")
    for item in (context.judge.rules or {}).get("exceptions", []):
        left = _expiry(item["expires"], "expires") - now
        about = [n.id for n in tools if n.name == item["tool"]]
        about += [n.id for n in agents if _is_agent(n.name, item["agent"])]
        fix = {"kind": "remove_exception", "id": item["id"]}
        if left <= 0:
            yield _risk("expired", "low", f"An exception has run out: '{item['id']}'",
                        "It no longer does anything. Remove it so the file stays easy to read.",
                        about or [], fix=fix)
            continue
        risky = any(traits_of(n) & set(_POWERS) for n in tools if n.name == item["tool"])
        ends = " It ends within two weeks." if left < _SOON_SECONDS else ""
        yield _risk(
            "exception", "medium" if risky else "low",
            f"A temporary exception loosens layer '{item['layer']}' for '{item['tool']}'",
            f"'{item['agent']}' gets '{item['outcome']}' until {item['expires']}. Agreed by "
            f"'{item['approved_by']}': {item['reason']}.{ends}", about, fix=fix)


def check_completeness(context: _Context) -> Iterator[Risk]:
    notes = len(context.workflow.notes)
    if context.graph.truncated:
        yield _risk("too-big", "high", "The map is too big to check fully",
                    "Some calls were not checked. Split the map into smaller ones.", [])
    if notes:
        yield _risk("incomplete", "low", f"The map may be incomplete: {notes} note(s)",
                    "Some things could not be read. Risks there are not shown. Read the map's notes.", [])


CHECKS: tuple[Callable[[_Context], Iterator[Risk]], ...] = (
    check_trifecta, check_irreversible, check_loops, check_coverage, check_deputy, check_models, check_unsure,
    check_exceptions, check_completeness,
)


def review(workflow: Workflow, policy: "str | Path | dict[str, Any] | None" = None) -> list[Risk]:
    """The risks in a map, judged against the rules, worst first. With no
    rules, everything is treated as allowed."""
    context = _Context(workflow, Graph(workflow), Judge(policy))
    found: dict[str, Risk] = {}
    for check in CHECKS:
        for risk in check(context):
            found.setdefault(risk.id, risk)
    ordered = sorted(found.values(), key=lambda r: (SEVERITIES.index(r.severity), r.id))
    return ordered[:MAX_RISKS]


__all__ = ["CHECKS", "Risk", "SEVERITIES", "review", "traits_of"]
