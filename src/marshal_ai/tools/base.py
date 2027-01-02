"""Tool-call request/decision types and the `ToolPolicy` interface — everything a
third-party tool policy needs to import."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from marshal_ai.policy import Principal


@dataclass(frozen=True)
class ToolCallRequest:
    """One agent's attempt to call one tool. `risk_tier` is assigned by the
    caller (you decide what "high risk" means for your tools) — policies
    decide what to *do* with that tier. `context` mirrors
    `ModelCallRequest.context` — free-form, policy-interpreted extra
    facts about this specific call (e.g. jurisdiction) that don't belong
    on the principal's own identity."""

    tool_name: str
    arguments: dict[str, Any]
    principal: Principal
    risk_tier: str = "low"
    context: dict[str, Any] = field(default_factory=dict)
    approval_reason: str = ""  # set by the guard for the approver: why the policy is asking


@dataclass(frozen=True)
class ToolDecision:
    """What a `ToolPolicy` answers about one call: allow, deny or
    require_approval, and why."""

    outcome: str  # "allow" | "deny" | "require_approval"
    reason: str


class ToolCallDenied(Exception):
    """Raised when a call is blocked outright, or a required approval is
    declined. Deliberately loud — a blocked tool call should never look
    like a silent no-op to the caller's code."""

    def __init__(self, tool_name: str, reason: str) -> None:
        self.tool_name = tool_name
        self.reason = reason
        super().__init__(f"Tool call to {tool_name!r} denied: {reason}")


class ToolResultBlocked(ToolCallDenied):
    """Raised when a tool's *result* is withheld. Unlike every other
    `ToolCallDenied`, the tool already ran — side effects included — so the
    message says so: a caller that treats this like a refused call and
    retries would do the action twice."""

    def __init__(self, tool_name: str, reason: str) -> None:
        self.tool_name = tool_name
        self.reason = reason
        Exception.__init__(
            self,
            f"Result of tool call to {tool_name!r} withheld: {reason}. The tool already ran — do not retry the call.",
        )


class ToolPolicy(ABC):
    """Decides what happens when a principal tries to call a tool.
    Implement this to back it with your own risk model (a DB lookup, an
    OPA call, a simple risk-tier table)."""

    @abstractmethod
    def evaluate(self, request: ToolCallRequest) -> ToolDecision: ...

    def stopped(self, request: ToolCallRequest) -> Optional[str]:
        """Called once more when a person approves a call, which may be long
        after `evaluate`: a reason to refuse it after all, or None. For
        emergency stops only, so it must not count against any limit.
        Default: ask a wrapped `_base` policy, if any."""
        base = getattr(self, "_base", None)
        return base.stopped(request) if isinstance(base, ToolPolicy) else None

    def redact_arguments(self, request: ToolCallRequest) -> dict[str, Any]:
        """Called before arguments are written to the audit trail or shown
        to an approver. Default: no redaction. Override, or wrap with
        `RedactingToolPolicy`, to strip specific argument values — the
        underlying tool still receives the real arguments; only what gets
        logged/displayed is affected.
        """
        return dict(request.arguments)

    def inspect_result(self, request: ToolCallRequest, result: Any) -> Any:
        """Called with what an allowed call returned, before the caller (and
        so the model) sees it. Return the result — the same object if
        unchanged, or a rewritten *copy* (never mutate the tool's own) — or
        raise `ToolResultBlocked` to withhold it. Any other exception also
        withholds it. Default: forward to a wrapped `_base` policy, like
        `record_outcome`, else return the result unchanged."""
        base = getattr(self, "_base", None)
        if isinstance(base, ToolPolicy):
            return base.inspect_result(request, result)
        return result

    def record_outcome(
        self,
        request: ToolCallRequest,
        success: bool,
        latency_ms: Optional[float] = None,
        error: Optional[str] = None,
    ) -> None:
        """Called after an allowed call actually ran — success or failure —
        so reliability-tracking policies (`ToolCircuitBreakerPolicy`,
        `RunawayAgentPolicy(failed_call_threshold=...)`) learn what really
        happened. A governance denial is never reported here: a call that
        never ran didn't fail. `error` is an exception *type* name, never
        a message. Default: forward to a wrapped `_base` policy, if any,
        so every wrapper passes outcomes through without opting in."""
        # Kept for wrappers written before ToolPolicyWrapper existed, which
        # store their base as `_base` by convention.
        base = getattr(self, "_base", None)
        if isinstance(base, ToolPolicy):
            base.record_outcome(request, success, latency_ms, error)


class ToolPolicyWrapper(ToolPolicy):
    """Base class for a tool policy that adds behaviour on top of another
    one — how every built-in wrapper (`RateLimitPolicy`, `EgressPolicy`,
    ...) is built. `evaluate`, `redact_arguments`, `inspect_result` and
    `record_outcome` all pass through to `base`; override only what you change:

        class NoWeekendDeploys(ToolPolicyWrapper):
            def evaluate(self, request):
                if request.tool_name == "deploy" and date.today().weekday() >= 5:
                    return ToolDecision("require_approval", "weekend deploy")
                return super().evaluate(request)

    Pass-through of `record_outcome` matters: it's how reliability
    policies further down the chain learn whether calls worked. Keep
    wrappers monotonic — never turn a base's deny into an allow."""

    def __init__(self, base: ToolPolicy) -> None:
        if not isinstance(base, ToolPolicy):
            raise TypeError(f"base must be a ToolPolicy, got {type(base).__name__}")
        self._base = base

    @property
    def base(self) -> ToolPolicy:
        return self._base

    def evaluate(self, request: ToolCallRequest) -> ToolDecision:
        return self._base.evaluate(request)

    def redact_arguments(self, request: ToolCallRequest) -> dict[str, Any]:
        return self._base.redact_arguments(request)

    def inspect_result(self, request: ToolCallRequest, result: Any) -> Any:
        return self._base.inspect_result(request, result)

    def record_outcome(
        self, request: ToolCallRequest, success: bool, latency_ms: Optional[float] = None, error: Optional[str] = None
    ) -> None:
        self._base.record_outcome(request, success, latency_ms, error)
