"""CrewAI: govern tool calls with `before_tool_call` and `after_tool_call`
hooks.

    from marshal_ai.integrations.crewai import enable_crewai

    enable_crewai(governor)          # every tool call in every crew, and its result

or, scoped to one crew, register the hook yourself:

    from crewai.hooks import register_after_tool_call_hook, register_before_tool_call_hook
    from marshal_ai.integrations.crewai import marshal_result_hook, marshal_tool_hook
    register_before_tool_call_hook(marshal_tool_hook(governor))
    register_after_tool_call_hook(marshal_result_hook(governor))

CrewAI's before-tool hooks receive a `ToolCallHookContext` (`tool_name`,
`tool_input`, `agent`, `task`, `crew`) and block the call by returning
`False` (verified against crewai 1.9.1 and 1.15; before 1.9.1, native
function calls run no tool hooks at all, so nothing here applies to them). The agent's `role` is
passed in the call's context as `crewai_agent_role`.

The after hook puts `tool_result` (the string the model will read) through
the policy's `inspect_result`; a string it returns replaces the result
(verified against crewai 1.15). CrewAI swallows an after hook's exception
and keeps the original, so this hook never raises: any failure replaces
the result. `raw_tool_result` is never rewritten by CrewAI, and a hook
registered after this one can replace what it returned.

Why there's no `[crewai]` extra: every current CrewAI release pins
`mcp<2` and `openai<3`, below the versions Marshal requires (mcp<2.3 has
client-side security advisories). This module therefore imports nothing
from CrewAI except inside `enable_crewai`, and works against whatever
CrewAI you've installed — just not in the same environment as
`marshal-ai[mcp]` or `[openai]`.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from marshal_ai.integrations._governor import ToolGovernor
from marshal_ai.tools import ToolResultBlocked


def marshal_tool_hook(governor: ToolGovernor) -> Callable[[Any], Optional[bool]]:
    def hook(context: Any) -> Optional[bool]:
        agent = getattr(context, "agent", None)
        result = governor.check(
            str(getattr(context, "tool_name", "tool")),
            getattr(context, "tool_input", None) or {},
            context={"crewai_agent_role": getattr(agent, "role", None)},
        )
        return None if result.allowed else False

    return hook


def marshal_result_hook(governor: ToolGovernor) -> Callable[[Any], Optional[str]]:
    def hook(context: Any) -> Optional[str]:
        try:
            result = context.tool_result
            agent = getattr(context, "agent", None)
            inspected = governor.inspect_result(
                str(getattr(context, "tool_name", "tool")),
                getattr(context, "tool_input", None) or {},
                result,
                context={"crewai_agent_role": getattr(agent, "role", None)},
            )
            if inspected is result:
                return None
            return inspected if isinstance(inspected, str) else str(inspected)
        except ToolResultBlocked as exc:
            return str(exc)
        except Exception as exc:
            return f"Tool result withheld: inspection failed ({type(exc).__name__}). The tool already ran."

    return hook


def enable_crewai(governor: ToolGovernor) -> Callable[[Any], Optional[bool]]:
    """Register `marshal_tool_hook(governor)` and
    `marshal_result_hook(governor)` globally; returns the before hook (pass
    it to `crewai.hooks.unregister_before_tool_call_hook` to undo;
    `clear_all_tool_call_hooks` removes both)."""
    from crewai.hooks import register_after_tool_call_hook, register_before_tool_call_hook

    hook = marshal_tool_hook(governor)
    register_before_tool_call_hook(hook)
    register_after_tool_call_hook(marshal_result_hook(governor))
    return hook
