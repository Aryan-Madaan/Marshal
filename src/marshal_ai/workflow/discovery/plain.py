"""Tools declared with a decorator or a schema, and agents written by hand
around a model provider's API."""

from __future__ import annotations

import ast
from typing import Optional

from marshal_ai import scan
from marshal_ai.workflow.discovery.base import MapBuilder, Reader, SourceFile, is_true, kw, last

_API_CALLS = ("create", "stream", "generate_content", "parse")
_APIS = ("messages", "completions", "responses", "models", "chat")
_DECORATORS = ("tool", "function_tool", "tool_plain", "ai_function")


class PlainReader(Reader):
    def __init__(self) -> None:
        self._schemas: list[tuple[SourceFile, str, int]] = []

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        out.functions(source)
        for name, function in source.functions.items():
            if not scan._is_tool(function) and not any(
                    last(d.func if isinstance(d, ast.Call) else d) in _DECORATORS for d in function.decorator_list):
                continue
            given: Optional[str] = None
            for decorator in function.decorator_list:
                if isinstance(decorator, ast.Call):
                    values = [*decorator.args[:1], kw(decorator, "name", "name_override")]
                    given = given or next(filter(None, map(source.text_of, values)), None)
                    if is_true(kw(decorator, "needs_approval", "require_confirmation", "requires_approval")) or \
                            source.text_of(kw(decorator, "approval_mode")) == "always_require":
                        out.gated.add(given or name)
            label = given or name
            if not out.bound(source.rel, name):
                out.runs_inside(out.tool(source, label, function.lineno, symbol=name), source, function)
        for node in ast.walk(source.tree) if source.tree else ():
            if isinstance(node, ast.Dict):
                keys = {source.text_of(k): v for k, v in zip(node.keys, node.values) if k is not None}
                if {"input_schema", "inputSchema", "parameters"} & keys.keys() and \
                        (name := source.text_of(keys.get("name"))):
                    self._schemas.append((source, name, node.lineno))
        for found in source.calls:
            if source.text_of(kw(found.call, "mode")) == "shadow" and source.uses("marshal_ai"):
                out.note(source.rel, found.call.lineno, "Marshal is in shadow mode here: it records what the rules "
                                                        "would do and stops nothing")
        self._loops(source, out)

    def _loops(self, source: SourceFile, out: MapBuilder) -> None:
        """A function that calls a model API and offers it tools is an agent."""
        if not source.uses("openai", "anthropic", "google.genai", "litellm", "mistralai", "cohere", "boto3"):
            return
        for found in source.calls:
            call = found.call
            path = source.origin(call.func).split(".")
            if path[-1] not in _API_CALLS + ("completion", "converse") or not (set(_APIS) & set(path) or
                                                                               path[0] == "litellm"):
                continue
            model = kw(call, "model", "modelId")
            tools = kw(call, "tools")
            if model is None and tools is None:
                continue
            name = found.function or source.rel.rsplit("/", 1)[-1][:-3]
            agent = out.node("agent", f"{source.rel}:{name}", name=name, source=f"{source.rel}:{call.lineno}")
            if agent:
                out.tools(source, agent, tools, call.lineno)
                out.model(source, agent, model, call.lineno)

    def finish(self, out: MapBuilder) -> None:
        for source, name, line in self._schemas:
            out.tool(source, name, line)
