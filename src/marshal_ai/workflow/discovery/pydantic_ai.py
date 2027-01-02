"""Pydantic AI."""

from __future__ import annotations

import ast

from marshal_ai.workflow.discovery.base import MapBuilder, Reader, SourceFile, argument, is_true, kw, last


class PydanticAIReader(Reader):
    framework = "pydantic_ai"

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        if not source.uses("pydantic_ai"):
            return
        out.functions(source)
        for found in source.calls:
            call = found.call
            if source.origin(call.func) != "pydantic_ai.Agent":
                continue
            name = source.text_of(kw(call, "name")) or found.target or "agent"
            agent = out.agent(source, found, name, tools=kw(call, "tools"), model=argument(call, 0, "model"))
            if not agent:
                continue
            for toolset in source.items(kw(call, "toolsets"))[0]:
                if target := out.ref(source, toolset, "tool"):
                    out.link(agent, target, "uses")
                    out.note(source.rel, call.lineno, f"the tools inside a toolset of {name!r} were not listed")
        for name, function in source.functions.items():
            for decorator in function.decorator_list:
                given = decorator if isinstance(decorator, ast.Call) else None
                target = given.func if given else decorator
                if not isinstance(target, ast.Attribute) or target.attr not in ("tool", "tool_plain"):
                    continue
                agent = out.bound(source.rel, last(target.value))
                if not agent:
                    continue
                label = (given and source.text_of(kw(given, "name"))) or name
                tool = out.tool(source, label, function.lineno, symbol=name)
                out.link(agent, tool, "uses")
                out.runs_inside(tool, source, function)
                if given and is_true(kw(given, "requires_approval")):
                    out.gated.add(label)
