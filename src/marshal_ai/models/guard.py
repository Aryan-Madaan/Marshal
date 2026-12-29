"""`ModelGuard` — enforces a `ModelPolicy` around model resolution — and its audit entries."""

from __future__ import annotations

import logging
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from marshal_ai._runctx import current_parent_run_id, current_run_id
from marshal_ai.audit import AuditSink, InMemoryAuditSink, register_entry_type
from marshal_ai.models.base import (
    ModelCallDenied,
    ModelCallRequest,
    ModelDecision,
    ModelPolicy,
)
from marshal_ai.models.policies import (
    AllowAllModels,
)
from marshal_ai.policy import GuardMode, Principal
from marshal_ai.state import StateUnavailable

_log = logging.getLogger("marshal_ai")


@dataclass(frozen=True)
class ModelCallEntry:
    """`resolved_model` is `None` only for a real (enforced) denial —
    `outcome == "deny"` and `shadow == False`. A shadow-mode denial keeps
    `outcome == "deny"` (the real policy's decision, audited verbatim,
    the same reuse-the-vocabulary approach `ToolCallEntry.outcome` uses)
    but `resolved_model` is still populated with whatever `ModelGuard`
    handed back to the caller instead of raising — see
    `ModelGuard._shadow_fallback_model`. Because `outcome` keeps its
    enforce-mode meaning, a shadow "deny" entry still shows up under
    `AuditSink.query(denied_only=True)` for free.
    """

    timestamp: float
    principal_id: str
    logical_name: str
    resolved_model: Optional[str]
    outcome: str  # "allow" | "deny"
    reason: str
    shadow: bool = False
    policy_version: Optional[str] = None
    on_behalf_of: list[str] = field(default_factory=list)
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "model_call", **asdict(self)}


register_entry_type("model_call", ModelCallEntry)


@dataclass(frozen=True)
class ModelUsageEntry:
    """A record of actual usage reported after a real call completed —
    separate from `ModelCallEntry` (the routing decision) since usage is
    only known after the fact, often well after resolution happened.
    `estimated` marks counts the provider never sent (a stream abandoned
    early, or a server that omits usage)."""

    timestamp: float
    principal_id: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    estimated: bool = False
    on_behalf_of: list[str] = field(default_factory=list)
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "model_usage", **asdict(self)}


register_entry_type("model_usage", ModelUsageEntry)


@dataclass(frozen=True)
class ModelOutcomeEntry:
    """A record of whether a real call *attempt* to a resolved deployment
    actually succeeded — separate from both `ModelCallEntry` (the routing
    decision) and `ModelUsageEntry` (cost, success-only): this is the
    piece that answers "is this deployment actually working, and how
    fast," which nothing else in the audit trail captures. `error` is a
    short category (`"timeout"`, `"rate_limited"`, `"server_error"`,
    `"connection_error"`, `"other"`) — never a raw exception message,
    same discipline `SensitiveDataEntry.findings` already applies to
    what's safe to persist in an audit trail. `ttft_ms` is the time to the
    first output of a streamed call."""

    timestamp: float
    principal_id: str
    model: str
    success: bool
    latency_ms: Optional[float] = None
    error: Optional[str] = None
    ttft_ms: Optional[float] = None
    on_behalf_of: list[str] = field(default_factory=list)
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "model_outcome", **asdict(self)}


register_entry_type("model_outcome", ModelOutcomeEntry)


class ModelGuard:
    """Resolves logical model names through a policy, audits every
    resolution, and forwards usage reports for budget tracking — sharing
    the same `AuditSink` as `RetrievalGuard`/`ToolGuard` if you pass one
    in, for one trail across every surface.

    `mode="enforce"` (the default) is today's behavior unchanged: a
    denied resolution raises `ModelCallDenied`. `mode="shadow"` still
    resolves and audits the real decision, but never raises — see
    `resolve` below for what it returns instead of raising.
    """

    def __init__(
        self,
        policy: Optional[ModelPolicy] = None,
        audit_sink: Optional[AuditSink] = None,
        mode: GuardMode = "enforce",
        policy_version: Optional[str] = None,
    ) -> None:
        self._policy = policy if policy is not None else AllowAllModels()
        self._audit_sink = audit_sink if audit_sink is not None else InMemoryAuditSink()
        self._mode = mode
        self._policy_version = policy_version

    @property
    def audit_log(self) -> AuditSink:
        return self._audit_sink

    def _shadow_fallback_model(self, request: ModelCallRequest) -> str:
        """What shadow mode hands back when the real policy would have
        denied `request` — `resolve()` must always return a usable model
        name in shadow mode, never `None`, the same way a caller expects
        a real answer in enforce mode.

        Prefers the policy's own `fallback_chain()`, which can be
        non-empty even under a denial — e.g. `BudgetPolicy.fallback_chain`
        forwards to its base regardless of spend (see `BudgetPolicy`
        above), so an over-budget principal still gets back a real,
        already-qualifying candidate rather than nothing. Falls back to
        the bare logical name itself only when the policy has genuinely
        nothing configured for it — the same last-resort behavior
        `AllowAllModels` already uses when there's no routing at all.
        """
        chain = self._policy.fallback_chain(request)
        if chain:
            return chain[0]
        return request.logical_name

    def resolve(
        self, principal: Principal, logical_name: str, context: Optional[dict[str, Any]] = None
    ) -> str:
        """Resolve `logical_name` to a real model name for `principal`.
        Raises `ModelCallDenied` if no candidate qualifies. Make your real
        LLM call with the returned name, using whatever client you
        already have — Marshal doesn't wrap the call itself.

        In shadow mode, never raises: a denial is still computed and
        audited (see `ModelCallEntry`), but this returns a sensible model
        anyway (the policy's own governed fallback if one exists,
        otherwise `logical_name` itself) so the caller's code keeps
        working exactly as if governance weren't wired in yet.
        """
        request = ModelCallRequest(logical_name, principal, context or {})
        # Fail closed, like ToolGuard: a policy that raises is an audited
        # denial, recorded with the exception type only.
        try:
            decision = self._policy.resolve(request)
        except Exception as exc:
            decision = ModelDecision("deny", None, f"policy error ({type(exc).__name__}) — failing closed")
        if decision.outcome not in ("allow", "deny"):
            # A buggy custom policy returning "allowed" or "" is not an allow.
            decision = ModelDecision("deny", None, f"unknown policy outcome {decision.outcome!r} — failing closed")
        shadow = self._mode == "shadow"

        resolved_model = decision.resolved_model
        if shadow and decision.outcome != "allow":
            try:
                resolved_model = self._shadow_fallback_model(request)
            except Exception:
                resolved_model = logical_name

        self._audit_sink.write(
            ModelCallEntry(
                timestamp=time.time(),
                principal_id=principal.id,
                on_behalf_of=principal.delegation_chain,
                logical_name=logical_name,
                resolved_model=resolved_model,
                outcome=decision.outcome,
                reason=decision.reason,
                shadow=shadow,
                policy_version=self._policy_version,
            )
        )
        if decision.outcome == "deny" and not shadow:
            raise ModelCallDenied(logical_name, decision.reason)
        return resolved_model  # type: ignore[return-value]

    def fallback_chain(
        self, principal: Principal, logical_name: str, context: Optional[dict[str, Any]] = None
    ) -> list[str]:
        """Governed fallback candidates, in order, if the model from
        `resolve` turns out to be unavailable — every name here has
        already cleared the same policy check."""
        request = ModelCallRequest(logical_name, principal, context or {})
        return self._policy.fallback_chain(request)

    def record_usage(
        self, principal: Principal, model: str, prompt_tokens: int, completion_tokens: int,
        *, estimated: bool = False,
    ) -> None:
        """Report actual token usage after a real call completes, so
        budget-tracking policies (e.g. `BudgetPolicy`) can update spend —
        and so the usage itself shows up in the audit trail, not just as
        invisible internal policy state."""
        try:
            self._policy.record_usage(principal, model, prompt_tokens, completion_tokens)
        except StateUnavailable as exc:
            _log.warning("usage of %s not counted: state store unavailable (%s)", model, exc)
        self._audit_sink.write(
            ModelUsageEntry(
                timestamp=time.time(),
                principal_id=principal.id,
                on_behalf_of=principal.delegation_chain,
                model=model,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                estimated=estimated,
            )
        )

    def record_outcome(
        self,
        principal: Principal,
        model: str,
        success: bool,
        latency_ms: Optional[float] = None,
        error: Optional[str] = None,
        *,
        ttft_ms: Optional[float] = None,
    ) -> None:
        """Report whether a real call attempt to `model` succeeded, so
        reliability-tracking policies (e.g. `CircuitBreakerPolicy`) can
        update their view of that deployment's health — and so the
        outcome itself lands in the audit trail. Call this for *every*
        attempt, success or failure; `record_usage` above only fires on
        success and only carries cost, not reliability."""
        try:
            self._policy.record_outcome(principal, model, success, latency_ms, error)
        except StateUnavailable as exc:
            _log.warning("outcome of %s not recorded: state store unavailable (%s)", model, exc)
        self._audit_sink.write(
            ModelOutcomeEntry(
                timestamp=time.time(),
                principal_id=principal.id,
                on_behalf_of=principal.delegation_chain,
                model=model,
                success=success,
                latency_ms=latency_ms,
                error=error,
                ttft_ms=ttft_ms,
            )
        )
