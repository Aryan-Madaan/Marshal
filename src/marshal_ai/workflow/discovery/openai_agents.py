"""OpenAI Agents SDK."""

from __future__ import annotations

import ast

from marshal_ai.workflow.discovery.base import MapBuilder, Reader, SourceFile, argument, kw, last

# `Runner.run` stops after this many turns unless told otherwise.
DEFAULT_MAX_TURNS = 10


class OpenAIAgentsReader(Reader):
    framework = "openai_agents"

    def __init__(self) -> None:
        self._agents: list[str] = []
        self._limits: list[object] = []

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        if not source.uses("agents"):
            return
        out.functions(source)
        for found in source.calls:
            call = found.call
            name = source.origin(call.func)
            if name in ("agents.Agent", "agents.SandboxAgent", "agents.realtime.RealtimeAgent"):
                label = source.text_of(argument(call, 0, "name")) or found.target or "agent"
                agent = out.agent(source, found, label, tools=kw(call, "tools"), model=kw(call, "model"))
                if not agent:
                    continue
                self._agents.append(agent)
                for server in source.items(kw(call, "mcp_servers"))[0]:
                    if target := out.ref(source, server, "tool"):
                        out.link(agent, target, "uses")
                self._handoffs(source, out, agent, kw(call, "handoffs"), call.lineno)
            elif isinstance(call.func, ast.Attribute) and last(call.func.value) == "handoffs" and \
                    call.func.attr == "append" and call.args:
                owner = call.func.value
                owner_name = last(owner.value) if isinstance(owner, ast.Attribute) else ""
                if (agent := out.bound(source.rel, owner_name)) and (
                        target := out.ref(source, call.args[0], "agent")):
                    out.link(agent, target, "hands_over")
            elif last(call.func) in ("run", "run_sync", "run_streamed") and "Runner" in name:
                limit = kw(call, "max_turns")
                if limit is not None:
                    self._limits.append(source.number_of(limit))
            elif last(call.func).startswith("MCPServer") and found.target:
                label = source.text_of(kw(call, "name")) or found.target
                server = out.node("tool", f"mcp:{label}", label=f"MCP server {label}", name=f"mcp:{label}",
                                  traits=("unsure",), source=f"{source.rel}:{call.lineno}")
                out.bind(source.rel, found.target, server)
                out.note(source.rel, call.lineno, f"the tools of the MCP server {label!r} are only known when it runs")
        for name, function in source.functions.items():
            for decorator in function.decorator_list:
                if isinstance(decorator, ast.Call) and last(decorator.func) == "function_tool" and \
                        isinstance(kw(decorator, "needs_approval"), ast.Constant) and \
                        kw(decorator, "needs_approval").value is True:  # type: ignore[union-attr]
                    out.gated.add(source.text_of(kw(decorator, "name_override")) or name)

    def _handoffs(self, source: SourceFile, out: MapBuilder, agent: str, expr: "ast.expr | None", line: int) -> None:
        elements, complete = source.items(expr)
        for element in elements:
            if target := out.ref(source, element, "agent"):
                out.link(agent, target, "hands_over")
        if not complete:
            out.note(source.rel, line, "a list of handoffs is built when the program runs")

    def finish(self, out: MapBuilder) -> None:
        # One run without a limit means the map can't promise one.
        if None in self._limits:
            return
        limit = max([DEFAULT_MAX_TURNS, *(x for x in self._limits if isinstance(x, int))])
        for agent in self._agents:
            out.nodes[agent]["max_turns"] = limit
