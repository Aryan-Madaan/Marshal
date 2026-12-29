"""Microsoft Agent Framework: govern tool (function) calls with function
middleware.

    from agent_framework import ChatAgent
    from marshal_ai.integrations.agent_framework import MarshalFunctionMiddleware

    agent = ChatAgent(chat_client=client, tools=[...], middleware=[MarshalFunctionMiddleware(governor)])

Agent Framework (the AutoGen + Semantic Kernel successor) runs every
function call through `FunctionMiddleware.process(context, call_next)`.
A refused call never calls `call_next()`: by default `context.result` is
set to Marshal's reason, which the framework returns to the model as the
tool result; `on_deny="raise"` raises the framework's own
`MiddlewareFailure`, which aborts the run fail-closed. Outcomes (success,
failure, latency) are reported for reliability policies.

After `call_next()`, `context.result` goes through the policy's
`inspect_result`: text items are rewritten, or the whole result is replaced
by the reason it was withheld (`on_deny="raise"`: `MiddlewareFailure`).
Middleware registered before this one sees the inspected result; anything
registered after it can still change what Marshal inspects.

Register it after any argument-repair middleware: Agent Framework's own
guidance is that policy middleware must inspect the effective arguments,
and it fails closed if they change after security middleware ran.
Verified against agent-framework-core 1.26. Requires the
`[agent-framework]` extra.
"""

from __future__ import annotations

import copy
import time
from typing import Any, Awaitable, Callable, Literal

from agent_framework import Content, FunctionMiddleware, MiddlewareFailure

from marshal_ai.integrations._governor import ToolGovernor
from marshal_ai.tools import ToolResultBlocked


def _arguments(context: Any) -> Any:
    args = context.arguments
    if hasattr(args, "model_dump"):
        return args.model_dump()
    return dict(args) if hasattr(args, "items") else args


def _text_of(item: Any) -> Any:
    return item.text if isinstance(item, Content) and item.type == "text" else None


def _with_text(item: Any, text: str) -> Any:
    rewritten = copy.copy(item)
    rewritten.text = text
    rewritten.raw_representation = None  # it can still hold the original text
    return rewritten


class MarshalFunctionMiddleware(FunctionMiddleware):
    def __init__(self, governor: ToolGovernor, on_deny: Literal["message", "raise"] = "message") -> None:
        if on_deny not in ("message", "raise"):
            raise ValueError("on_deny must be 'message' or 'raise'")
        self._governor = governor
        self._on_deny = on_deny

    async def process(self, context: Any, call_next: Callable[[], Awaitable[None]]) -> None:
        name = getattr(context.function, "name", "function")
        arguments = _arguments(context)
        result = self._governor.check(name, arguments)
        if not result.allowed:
            if self._on_deny == "raise":
                raise MiddlewareFailure(f"Tool call to {name!r} blocked by policy: {result.reason}")
            context.result = f"Tool call blocked by policy: {result.reason}"
            return
        start = time.monotonic()
        try:
            await call_next()
        except Exception as exc:
            self._governor.record_outcome(name, arguments, False, (time.monotonic() - start) * 1000, type(exc).__name__)
            raise
        self._governor.record_outcome(name, arguments, True, (time.monotonic() - start) * 1000)
        try:
            context.result = self._inspect(name, arguments, context.result)
        except ToolResultBlocked as exc:
            if self._on_deny == "raise":
                context.result = None
                raise MiddlewareFailure(str(exc)) from exc
            context.result = str(exc)

    def _inspect(self, name: str, arguments: Any, output: Any) -> Any:
        # A tool's result arrives as a list of `Content`, which policies
        # couldn't walk: show them each text item as a string.
        if not isinstance(output, list):
            return self._governor.inspect_result(name, arguments, output)
        texts = [_text_of(item) for item in output]
        view = [item if text is None else text for item, text in zip(output, texts)]
        inspected = self._governor.inspect_result(name, arguments, view)
        if inspected is view:
            return output
        if not isinstance(inspected, list) or len(inspected) != len(output):
            raise ToolResultBlocked(name, "a policy changed the shape of the result")
        return [
            new if text is None else (item if new is text else _with_text(item, new))
            for item, text, new in zip(output, texts, inspected)
        ]
