"""OpenAI Agents SDK: govern function-tool calls with tool input and
output guardrails.

    from agents import Agent, function_tool
    from marshal_ai.integrations.openai_agents import (
        govern_tools, marshal_tool_guardrail, marshal_tool_output_guardrail,
    )

    guardrail = marshal_tool_guardrail(governor)
    results = marshal_tool_output_guardrail(governor)

    @function_tool(tool_input_guardrails=[guardrail], tool_output_guardrails=[results])
    def refund(order_id: str, amount: float) -> str: ...

    # or attach to every function tool an agent already has:
    govern_tools(agent, guardrail, results)

A refused call returns `ToolGuardrailFunctionOutput.reject_content(...)`:
the tool doesn't run and the model receives Marshal's reason as the tool
result, so the run continues. Arguments arrive as the model's raw JSON
string; JSON that doesn't parse to an object is refused (fail closed).
Verified against openai-agents 0.25 (`ToolInputGuardrail`,
`ToolInputGuardrailData.context.tool_name/tool_arguments`).

The output guardrail puts the result through the policy's `inspect_result`.
A rewritten or withheld result also uses `reject_content`, whose message is
what the model receives instead: a rewritten string as it is, anything else
rewritten as JSON.

Scope, stated plainly: tool guardrails apply to *function tools*. Hosted
tools (web search, file search, hosted MCP, code interpreter) execute on
OpenAI's side and never pass through them — govern those at the request
with `marshal_ai.integrations.enable(..., hosted_tools=...)`. Requires
the `[openai-agents]` extra.
"""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from typing import Any

from agents import ToolGuardrailFunctionOutput, ToolInputGuardrail, ToolOutputGuardrail

from marshal_ai.integrations._governor import ToolGovernor
from marshal_ai.tools import ToolResultBlocked


def _arguments(ctx: Any) -> Any:
    raw = getattr(ctx, "tool_arguments", None) or "{}"
    try:
        return json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return raw  # not a dict -> the governor refuses it


def _as_message(value: Any) -> str:
    def encode(item: Any) -> Any:
        if hasattr(item, "model_dump"):
            return item.model_dump(mode="json")
        return asdict(item) if is_dataclass(item) else str(item)

    return value if isinstance(value, str) else json.dumps(value, default=encode)


def marshal_tool_output_guardrail(governor: ToolGovernor, name: str = "marshal_results") -> ToolOutputGuardrail:
    def inspect(data: Any) -> ToolGuardrailFunctionOutput:
        ctx = data.context
        try:
            inspected = governor.inspect_result(getattr(ctx, "tool_name", "tool"), _arguments(ctx), data.output)
        except ToolResultBlocked as exc:
            return ToolGuardrailFunctionOutput.reject_content(str(exc), output_info={"marshal": exc.reason})
        if inspected is data.output:
            return ToolGuardrailFunctionOutput.allow()
        return ToolGuardrailFunctionOutput.reject_content(
            _as_message(inspected), output_info={"marshal": "result rewritten"}
        )

    return ToolOutputGuardrail(guardrail_function=inspect, name=name)


def marshal_tool_guardrail(governor: ToolGovernor, name: str = "marshal") -> ToolInputGuardrail:
    def check(data: Any) -> ToolGuardrailFunctionOutput:
        ctx = data.context
        result = governor.check(getattr(ctx, "tool_name", "tool"), _arguments(ctx))
        if result.allowed:
            return ToolGuardrailFunctionOutput.allow(output_info={"marshal": result.reason})
        return ToolGuardrailFunctionOutput.reject_content(
            f"Tool call blocked by policy: {result.reason}", output_info={"marshal": result.reason}
        )

    return ToolInputGuardrail(guardrail_function=check, name=name)


def govern_tools(agent_or_tools: Any, *guardrails: "ToolInputGuardrail | ToolOutputGuardrail") -> int:
    """Append each guardrail — input or output — to every function tool on
    an `Agent` (or in a list of tools) that doesn't already have it. Returns
    how many tools were updated. Tools without guardrail lists (hosted
    tools) are skipped — see the module docstring."""
    tools = getattr(agent_or_tools, "tools", agent_or_tools)
    updated = 0
    for tool in tools:
        if not hasattr(tool, "tool_input_guardrails"):
            continue
        changed = False
        for guardrail in guardrails:
            kind = "output" if isinstance(guardrail, ToolOutputGuardrail) else "input"
            attribute = f"tool_{kind}_guardrails"
            existing = list(getattr(tool, attribute) or [])
            if guardrail not in existing:
                setattr(tool, attribute, [*existing, guardrail])
                changed = True
        updated += changed
    return updated
