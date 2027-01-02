"""Model-call request/decision types and the `ModelPolicy` interface — everything
a third-party model policy needs to import."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from marshal_ai.policy import Principal


@dataclass(frozen=True)
class ModelCallRequest:
    """A request to resolve a *logical* model name (e.g.
    "default-chat-model") to a real one. `context` carries whatever your
    policy needs to decide — e.g. {"contains_pii": True} — Marshal doesn't
    interpret it, your policy does.

    `peek` means "which candidates would qualify", not a new call: a policy
    that counts calls must still deny if its limit is already exceeded, but
    must not count this one."""

    logical_name: str
    principal: Principal
    context: dict[str, Any] = field(default_factory=dict)
    peek: bool = False


@dataclass(frozen=True)
class ModelDecision:
    """What a `ModelPolicy` answers: allow or deny, and which real model to use."""

    outcome: str  # "allow" | "deny"
    resolved_model: Optional[str]
    reason: str


class ModelCallDenied(Exception):
    """Raised when a model call is refused."""

    def __init__(self, logical_name: str, reason: str) -> None:
        self.logical_name = logical_name
        self.reason = reason
        super().__init__(f"Model call for {logical_name!r} denied: {reason}")


class ModelPolicy(ABC):
    """Decides which real model a logical name resolves to for this
    principal/context — and, separately, what to try next if that model
    turns out to be unavailable.

    Note what this deliberately does *not* do: make the actual LLM call.
    Marshal doesn't depend on any specific SDK or provider. You resolve a
    model here, call it yourself however you already do, then report back
    usage via `record_usage` for budget tracking.
    """

    @abstractmethod
    def resolve(self, request: ModelCallRequest) -> ModelDecision: ...

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        """Ordered candidates to try if the resolved model errors, rate
        limits, or times out. Every name returned here has *already*
        cleared this policy for this principal/context — a fallback is
        not a backdoor around governance just because the preferred model
        is down. Default: no fallbacks configured.
        """
        return []

    def record_usage(
        self, principal: Principal, model: str, prompt_tokens: int, completion_tokens: int
    ) -> None:
        """Called after a real call completes, so budget-tracking policies
        can update spend. Default: no-op (most policies don't track cost)."""
        return None

    def record_outcome(
        self,
        principal: Principal,
        model: str,
        success: bool,
        latency_ms: Optional[float] = None,
        error: Optional[str] = None,
    ) -> None:
        """Called after a real call *attempt* completes — success or
        failure — so reliability-tracking policies (e.g.
        `CircuitBreakerPolicy`) can update their view of a deployment's
        health. A different question from `record_usage`: usage is
        reported only on success and answers "what did this cost,"
        `record_outcome` is reported on every attempt and answers "did
        this deployment actually work, and how fast." Default: no-op
        (most policies don't track reliability)."""
        return None


class ModelPolicyWrapper(ModelPolicy):
    """Base class for a model policy that adds behaviour on top of another
    one. `resolve`, `fallback_chain`, `record_usage` and `record_outcome`
    all pass through to `base`; override only what you change. If you
    narrow what `resolve` may return, narrow `fallback_chain` the same
    way — a fallback must never be a way around the policy."""

    def __init__(self, base: ModelPolicy) -> None:
        if not isinstance(base, ModelPolicy):
            raise TypeError(f"base must be a ModelPolicy, got {type(base).__name__}")
        self._base = base

    @property
    def base(self) -> ModelPolicy:
        return self._base

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        return self._base.resolve(request)

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        return self._base.fallback_chain(request)

    def record_usage(self, principal: Principal, model: str, prompt_tokens: int, completion_tokens: int) -> None:
        self._base.record_usage(principal, model, prompt_tokens, completion_tokens)

    def record_outcome(
        self, principal: Principal, model: str, success: bool,
        latency_ms: Optional[float] = None, error: Optional[str] = None,
    ) -> None:
        self._base.record_outcome(principal, model, success, latency_ms, error)
