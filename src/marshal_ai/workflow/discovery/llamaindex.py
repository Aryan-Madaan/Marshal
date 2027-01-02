"""LlamaIndex agents."""

from __future__ import annotations

from typing import Any

from marshal_ai.workflow.discovery.base import MapBuilder, Reader, Ref, SourceFile, argument, kw, last

# An agent run stops after this many steps unless told otherwise.
DEFAULT_MAX_ITERATIONS = 20
_AGENTS = ("FunctionAgent", "ReActAgent", "CodeActAgent", "AgentRunner", "OpenAIAgent", "from_tools")


class LlamaIndexReader(Reader):
    framework = "llamaindex"

    def __init__(self) -> None:
        self._open: set[str] = set()  # agents that may hand over to anyone
        self._teams: list[list[Any]] = []

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        if not source.uses("llama_index"):
            return
        out.functions(source)
        for found in source.calls:
            call = found.call
            name = last(call.func)
            if name in _AGENTS:
                label = source.text_of(kw(call, "name")) or found.target or "agent"
                tools = argument(call, 0, "tools") if name == "from_tools" else kw(call, "tools")
                agent = out.agent(source, found, label, tools=tools, model=kw(call, "llm"),
                                  max_turns=source.number_of(kw(call, "max_iterations")) or DEFAULT_MAX_ITERATIONS)
                if not agent:
                    continue
                out.bind(source.rel, label, agent)
                allowed = kw(call, "can_handoff_to")
                if allowed is None:
                    self._open.add(agent)
                for other in source.items(allowed)[0]:
                    if text := source.text_of(other):
                        out.link(agent, Ref(source.rel, text, "agent", call.lineno), "hands_over")
            elif name == "AgentWorkflow":
                members = [m for m in (out.ref(source, x, "agent")
                                       for x in source.items(argument(call, 0, "agents"))[0]) if m]
                self._teams.append(members)
                root = source.text_of(kw(call, "root_agent"))
                if root:
                    start = out.node("start", f"{source.rel}:{call.lineno}", label="Start", name="start")
                    out.link(start, Ref(source.rel, root, "agent", call.lineno))

    def finish(self, out: MapBuilder) -> None:
        for team in self._teams:
            members = [x for x in (out._resolve(m) for m in team) if x]
            for agent in members:
                if agent in self._open:
                    for other in members:
                        if other != agent:
                            out.link(agent, other, "hands_over")
            out.group("Agent workflow", members)
