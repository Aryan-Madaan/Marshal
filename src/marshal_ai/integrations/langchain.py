"""LangChain v1 / LangGraph: govern tool calls with agent middleware.

    from langchain.agents import create_agent
    from marshal_ai.integrations._governor import ToolGovernor
    from marshal_ai.integrations.langchain import MarshalToolMiddleware

    governor = ToolGovernor(policy=RiskTierPolicy({...}), principal=agent_principal,
                            risk_tiers={"delete_user": "high"})
    agent = create_agent(model, tools=[...], middleware=[MarshalToolMiddleware(governor)])

Uses LangChain's own `wrap_tool_call`/`awrap_tool_call` hook (verified
against langchain 1.5), which every tool call an agent built with
`create_agent` makes passes through — sync and async. A refused call
never reaches the tool: by default the model gets an error `ToolMessage`
explaining the refusal (so the agent can recover or tell the user);
`on_deny="raise"` raises `ToolCallDenied` out of the agent run instead.

What the tool returns goes through the policy's `inspect_result` before
the model reads it: the `ToolMessage`'s content (or a whole `Command`) is
rewritten, or replaced by an error message naming why it was withheld
(`ToolResultBlocked` with `on_deny="raise"`). `ToolMessage.artifact` never
reaches the model and is left as the tool returned it.

Requires `langchain>=1.0` (the `[langchain]` extra).
"""

from __future__ import annotations

import time
from typing import Any, Callable, Literal, Optional

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import ToolMessage

from marshal_ai.integrations._governor import GovernorResult, ToolGovernor
from marshal_ai.policy import Principal
from marshal_ai.tools import ToolCallDenied, ToolResultBlocked


class MarshalToolMiddleware(AgentMiddleware):
    """`principal_from_request` — optional `(request) -> Principal` for
    agents whose identity is in the run's state/runtime context; otherwise
    the governor's own `principal` is used."""

    def __init__(
        self,
        governor: ToolGovernor,
        on_deny: Literal["message", "raise"] = "message",
        principal_from_request: Optional[Callable[[Any], Principal]] = None,
    ) -> None:
        super().__init__()
        if on_deny not in ("message", "raise"):
            raise ValueError("on_deny must be 'message' or 'raise'")
        self._governor = governor
        self._on_deny = on_deny
        self._principal_from_request = principal_from_request

    def _check(self, request: Any) -> tuple[GovernorResult, dict]:
        call = request.tool_call
        principal = self._principal_from_request(request) if self._principal_from_request else None
        result = self._governor.check(call["name"], call.get("args", {}), principal=principal)
        return result, call

    def _refusal(self, result: GovernorResult, call: dict) -> ToolMessage:
        if self._on_deny == "raise":
            raise ToolCallDenied(call["name"], result.reason)
        return ToolMessage(
            content=f"Tool call blocked by policy: {result.reason}",
            tool_call_id=call.get("id") or "",
            name=call["name"],
            status="error",
        )

    def _report(self, request: Any, call: dict, start: float, output: Any, exc: Optional[BaseException]) -> None:
        failed = exc is not None or getattr(output, "status", None) == "error"
        error = type(exc).__name__ if exc is not None else ("tool_error" if failed else None)
        principal = self._principal_from_request(request) if self._principal_from_request else None
        self._governor.record_outcome(
            call["name"], call.get("args", {}), not failed, (time.monotonic() - start) * 1000, error, principal
        )

    def _inspect(self, request: Any, call: dict, output: Any) -> Any:
        principal = self._principal_from_request(request) if self._principal_from_request else None
        is_message = isinstance(output, ToolMessage)
        content = output.content if is_message else output
        try:
            inspected = self._governor.inspect_result(call["name"], call.get("args", {}), content, principal=principal)
        except ToolResultBlocked as exc:
            if self._on_deny == "raise":
                raise
            return ToolMessage(
                content=str(exc), tool_call_id=call.get("id") or "", name=call["name"], status="error"
            )
        if inspected is content:
            return output
        return output.model_copy(update={"content": inspected}) if is_message else inspected

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        result, call = self._check(request)
        if not result.allowed:
            return self._refusal(result, call)
        start = time.monotonic()
        try:
            output = handler(request)
        except Exception as exc:
            self._report(request, call, start, None, exc)
            raise
        self._report(request, call, start, output, None)
        return self._inspect(request, call, output)

    async def awrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        result, call = self._check(request)
        if not result.allowed:
            return self._refusal(result, call)
        start = time.monotonic()
        try:
            output = await handler(request)
        except Exception as exc:
            self._report(request, call, start, None, exc)
            raise
        self._report(request, call, start, output, None)
        return self._inspect(request, call, output)
