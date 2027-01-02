"""Microsoft Agent Framework and AutoGen."""

from __future__ import annotations

import ast
from typing import Any

from marshal_ai.workflow.discovery.base import Found, MapBuilder, Reader, SourceFile, argument, kw, last

# WorkflowBuilder stops after this many rounds unless told otherwise.
DEFAULT_ITERATIONS = 100


class AgentFrameworkReader(Reader):
    framework = "agent_framework"

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        if not source.uses("agent_framework"):
            return
        out.functions(source)
        limit = DEFAULT_ITERATIONS
        flows: list[Found] = []
        for found in source.calls:
            call = found.call
            name = last(call.func)
            if name in ("ChatAgent", "Agent", "create_agent", "as_agent"):
                label = source.text_of(kw(call, "name", "id")) or found.target or "agent"
                client = kw(call, "client", "chat_client")
                if client is None and isinstance(call.func, ast.Attribute):
                    client = call.func.value
                out.agent(source, found, label, tools=kw(call, "tools"), model=client)
            elif name in ("add_edge", "add_chain", "add_fan_out_edges", "add_fan_in_edges",
                          "add_switch_case_edge_group", "add_multi_selection_edge_group", "set_start_executor"):
                flows.append(found)
            elif name == "WorkflowBuilder":
                limit = source.number_of(kw(call, "max_iterations")) or limit
                flows.append(found)
        members: dict[str, None] = {}
        for found in flows:
            call = found.call
            name = last(call.func)
            ends = [self._end(source, out, a) for a in call.args]
            if name == "add_edge" and len(ends) >= 2:
                pairs = [(ends[0], ends[1], "maybe" if len(call.args) > 2 or kw(call, "condition") else "")]
            elif name == "add_chain":
                chain = [self._end(source, out, a) for a in source.items(argument(call, 0, "executors"))[0]]
                pairs = [(a, b, "") for a, b in zip(chain, chain[1:])]
            elif name in ("add_fan_out_edges", "add_multi_selection_edge_group", "add_switch_case_edge_group") \
                    and len(call.args) >= 2:
                targets = []
                for item in source.items(call.args[1])[0]:
                    if isinstance(item, ast.Call) and last(item.func) in ("Case", "Default"):
                        item = kw(item, "target") or (item.args[-1] if item.args else item)
                    targets.append(self._end(source, out, item))
                pairs = [(ends[0], t, "" if name == "add_fan_out_edges" else "maybe") for t in targets]
            elif name == "add_fan_in_edges" and len(call.args) >= 2:
                pairs = [(self._end(source, out, a), ends[1], "") for a in source.items(call.args[0])[0]]
            elif name in ("WorkflowBuilder", "set_start_executor"):
                first = self._end(source, out, argument(call, 0, "start_executor", "executor"))
                start = out.node("start", f"{source.rel}:workflow", label="Start", name="start")
                pairs = [(start, first, "")] if first else []
            else:
                pairs = []
            for a, b, label in pairs:
                if a and b:
                    out.link(a, b, "next", label)
                    members.update(dict.fromkeys([a, b]))
                else:
                    out.note(source.rel, call.lineno, "part of a workflow could not be read")
        for member in members:
            if isinstance(member, str) and member in out.nodes and out.nodes[member]["kind"] != "start":
                out.nodes[member]["max_turns"] = limit

    def _end(self, source: SourceFile, out: MapBuilder, node: "ast.expr | None") -> Any:
        if node is None:
            return None
        if isinstance(node, ast.Call):
            name = source.text_of(kw(node, "id", "name")) or last(node.func)
            kind = "person" if "Request" in name or "Approval" in name else "agent"
            return out.node(kind, f"{source.rel}:{name}", name=name, source=f"{source.rel}:{node.lineno}")
        name = last(node)
        if bound := out.bound(source.rel, name):
            return bound
        return out.node("agent", f"{source.rel}:{name}", name=name, source=f"{source.rel}:{node.lineno}") \
            if name else None


class AutoGenReader(Reader):
    framework = "autogen"

    def __init__(self) -> None:
        self._teams: list[tuple[SourceFile, Found]] = []

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        if not source.uses("autogen", "autogen_agentchat", "autogen_core", "autogen_ext", "ag2"):
            return
        out.functions(source)
        for found in source.calls:
            call = found.call
            name = last(call.func)
            label = source.text_of(argument(call, 0, "name")) or found.target or "agent"
            if name in ("AssistantAgent", "ConversableAgent", "CodeExecutorAgent"):
                agent = out.agent(source, found, label, tools=kw(call, "tools"), model=kw(call, "model_client"))
                if not agent:
                    continue
                out.bind(source.rel, label, agent)
                if name == "CodeExecutorAgent":
                    out.link(agent, out.tool(source, "run_code", call.lineno, ("unsure",)), "uses")
                for handoff in source.items(kw(call, "handoffs"))[0]:
                    if target := out.ref(source, handoff, "agent"):
                        out.link(agent, target, "hands_over")
            elif name == "UserProxyAgent":
                person = out.node("person", label, label=label, source=f"{source.rel}:{call.lineno}")
                out.bind(source.rel, found.target, person)
                out.bind(source.rel, label, person)
            elif name.endswith("GroupChat") or name in ("Swarm", "GroupChatBuilder"):
                self._teams.append((source, found))
            elif name == "add_edge" and "DiGraphBuilder" in str(source.imports) and len(call.args) >= 2:
                a, b = (out.ref(source, x, "agent") for x in call.args[:2])
                out.link(a, b)

    def finish(self, out: MapBuilder) -> None:
        for source, found in self._teams:
            call = found.call
            name = last(call.func)
            members = [out._resolve(r) for r in (
                out.ref(source, x, "agent") for x in source.items(argument(call, 0, "participants", "agents"))[0]) if r]
            members = [m for m in members if m]
            if not members:
                out.note(source.rel, call.lineno, "who is in the team could not be read")
                continue
            limit = source.number_of(kw(call, "max_turns", "max_round"))
            ending = kw(call, "termination_condition")
            if isinstance(ending, ast.Name):
                ending = source.assigned.get(ending.id)
            for inner in ast.walk(ending) if ending is not None else ():
                if isinstance(inner, ast.Call) and last(inner.func) == "MaxMessageTermination":
                    limit = limit or source.number_of(argument(inner, 0, "max_messages"))
            if limit:
                for member in members:
                    out.nodes[member]["max_turns"] = limit
            start = out.node("start", f"{source.rel}:{call.lineno}", label="Team starts", name="start")
            out.link(start, members[0])
            if name == "RoundRobinGroupChat":
                for a, b in zip(members, members[1:] + members[:1]):
                    out.link(a, b, "next", "turn")
            elif name in ("SelectorGroupChat", "GroupChat"):
                chooser = out.node("decision", f"{source.rel}:{call.lineno}:choose", label="Who speaks next",
                                   max_turns=limit)
                out.link(members[0], chooser)
                for member in members:
                    out.link(chooser, member)
                    out.link(member, chooser)
            out.group(f"{name} in {source.rel}", members)
