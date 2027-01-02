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

    # or attach to every tool an agent, and the agents it can reach, already has:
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

`govern_tools` follows the agent graph: function tools, MCP servers (their
guardrail lists, which the SDK copies onto the tools it builds each run),
handoff agents and agents wrapped with `as_tool()`. Call it after the graph
is built: anything added later isn't covered.

Scope, stated plainly: tool guardrails apply to *function tools*. Hosted
tools (web search, file search, hosted MCP, code interpreter) execute on
OpenAI's side and never pass through them — govern those at the request
with `marshal_ai.integrations.enable(..., hosted_tools=...)`. Tools that run
on your machine but take no guardrail (shell, local shell, computer,
apply-patch, custom, sandbox capabilities) make `govern_tools` raise, unless
named in `allow_ungoverned`. Requires the `[openai-agents]` extra.
"""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from typing import Any, Iterable

import agents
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


# These run on OpenAI's side: `enable(hosted_tools=...)` is where they are checked.
_HOSTED = tuple(filter(None, (getattr(agents, name, None) for name in (
    "WebSearchTool", "FileSearchTool", "HostedMCPTool", "CodeInterpreterTool", "ImageGenerationTool",
    "ToolSearchTool", "ProgrammaticToolCallingTool",
))))


def _hosted(tool: Any) -> bool:
    shell = getattr(agents, "ShellTool", None)
    # A shell tool without an executor runs in OpenAI's container.
    return isinstance(tool, _HOSTED) or (shell is not None and isinstance(tool, shell) and tool.executor is None)


def _reachable(agent_or_tools: Any) -> tuple[list, list[str]]:
    """Everything that takes guardrails, and the names of what runs locally but takes none."""
    governable: list = []
    ungovernable: list[str] = []
    seen: set[int] = set()
    agents_left: list = []

    def visit(tool: Any) -> None:
        if hasattr(tool, "tool_input_guardrails"):
            governable.append(tool)
            if getattr(tool, "_is_agent_tool", False):
                if tool._agent_instance is None:
                    ungovernable.append(tool.name)
                else:
                    agents_left.append(tool._agent_instance)
        elif not _hosted(tool):
            ungovernable.append(getattr(tool, "name", type(tool).__name__))

    if hasattr(agent_or_tools, "tools"):
        agents_left.append(agent_or_tools)
    else:
        for tool in agent_or_tools:
            visit(tool)
    while agents_left:
        agent = agents_left.pop()
        if id(agent) in seen:
            continue
        seen.add(id(agent))
        for tool in agent.tools:
            visit(tool)
        governable.extend(getattr(agent, "mcp_servers", None) or [])
        if getattr(agent, "capabilities", None):  # a SandboxAgent builds these tools per run
            ungovernable.append("sandbox")
        for handoff in getattr(agent, "handoffs", None) or []:
            if hasattr(handoff, "tools"):
                agents_left.append(handoff)
                continue
            reference = getattr(handoff, "_agent_ref", None)
            target = reference() if reference is not None else None
            if target is None:
                ungovernable.append(handoff.tool_name)
            else:
                agents_left.append(target)
    return governable, ungovernable


def govern_tools(
    agent_or_tools: Any,
    *guardrails: "ToolInputGuardrail | ToolOutputGuardrail",
    allow_ungoverned: Iterable[str] = (),
) -> int:
    """Append each guardrail — input or output — to every function tool and
    MCP server reachable from an `Agent` (or in a list of tools) that doesn't
    already have it. Returns how many were updated. Raises `ValueError`,
    before changing anything, if something runs locally that no guardrail can
    reach (a handoff built by hand counts) and `allow_ungoverned` doesn't name it."""
    governable, ungovernable = _reachable(agent_or_tools)
    refused = sorted(set(ungovernable) - set(allow_ungoverned))
    if refused:
        raise ValueError(
            f"govern_tools can't guard: {', '.join(refused)}. Remove them, or name them in allow_ungoverned "
            "to run them unchecked."
        )
    updated = 0
    for target in governable:
        changed = False
        for guardrail in guardrails:
            kind = "output" if isinstance(guardrail, ToolOutputGuardrail) else "input"
            attribute = f"tool_{kind}_guardrails"
            existing = list(getattr(target, attribute, None) or [])
            if guardrail not in existing:
                setattr(target, attribute, [*existing, guardrail])
                changed = True
        updated += changed
    return updated
