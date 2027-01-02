"""Built-in model policies."""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from typing import Any, Callable, Literal, Optional

from marshal_ai.models.base import (
    ModelCallRequest,
    ModelDecision,
    ModelPolicy,
    ModelPolicyWrapper,
)
from marshal_ai.policy import Principal
from marshal_ai.state import InMemoryState, StateStore, fingerprint


class AllowAllModels(ModelPolicy):
    """No routing/governance configured — the logical name is used as the
    literal model name, unchanged. The default if you don't pass a
    policy: get the audit trail for free, add real routing when ready."""

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        return ModelDecision("allow", request.logical_name, "AllowAllModels policy")


@dataclass(frozen=True)
class ModelCandidate:
    """One entry in an AllowlistModelPolicy route. `requires_attribute`,
    if set, means the principal needs that attribute for this candidate to
    qualify — e.g. a candidate hosted outside the EU might require
    `requires_attribute="region:non-eu-ok"`."""

    name: str
    requires_attribute: Optional[str] = None


class AllowlistModelPolicy(ModelPolicy):
    """The default real policy: each logical name maps to an *ordered*
    list of candidates. `resolve` picks the first one the principal
    qualifies for; `fallback_chain` returns the rest of the qualifying
    ones, in order — so a caller retrying on failure never has to
    re-implement the governance check itself.

    Example: route "default-chat-model" to a fast/cheap model for anyone,
    but only fall back to an on-prem model for principals with
    "region:restricted" if the primary is down — and never fall back to
    an even-cheaper model that wasn't approved for that principal at all.
    """

    def __init__(self, routes: dict[str, list[ModelCandidate]]) -> None:
        self._routes = routes

    def _qualifying(self, request: ModelCallRequest) -> list[ModelCandidate]:
        candidates = self._routes.get(request.logical_name, [])
        return [
            c
            for c in candidates
            if c.requires_attribute is None or c.requires_attribute in request.principal.attributes
        ]

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        qualifying = self._qualifying(request)
        if not qualifying:
            return ModelDecision(
                "deny",
                None,
                f"no candidate for {request.logical_name!r} this principal qualifies for",
            )
        chosen = qualifying[0]
        return ModelDecision(
            "allow", chosen.name, f"resolved {request.logical_name!r} -> {chosen.name!r}"
        )

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        return [c.name for c in self._qualifying(request)[1:]]


_PERIOD_FORMATS = {"hour": "%Y-%m-%dT%H", "day": "%Y-%m-%d", "month": "%Y-%m"}


class BudgetPolicy(ModelPolicyWrapper):
    """Wraps another policy, keeping its routing decision unchanged, and
    additionally denies once a principal's tracked spend hits `limit_usd`.

    Spend is tracked per-principal from `record_usage` calls,
    and by default the limit is enforced on the *next* call once prior
    usage has been reported. With `enforce_estimates=True`, a call is also
    refused up front when its estimated cost would take the principal past
    the limit — using `context["estimated_prompt_tokens"]` and
    `context["max_output_tokens"]` (both filled in automatically by
    `marshal_ai.integrations`; the prompt estimate is ~4 characters per
    token, deliberately rough). The estimate assumes the full
    `max_output_tokens` is used, so it errs toward refusing; a call with no
    estimate in its context falls back to the after-the-fact check. A
    stale or missing `pricing` entry for a model is treated as
    unbudgeted/unpriced (that model's usage silently doesn't count toward
    spend) rather than raising — call out unpriced models in your own
    monitoring if that matters for your setup.

    `period` ("hour", "day", "month"; UTC calendar periods) resets the
    budget each period; without it the limit is a lifetime total for as
    long as the state lives. `state` (`marshal_ai.state`) makes the budget
    hold across processes and restarts.
    """

    def __init__(
        self,
        base: ModelPolicy,
        pricing: dict[str, tuple[float, float]],
        limit_usd: float,
        enforce_estimates: bool = False,
        period: Optional[Literal["hour", "day", "month"]] = None,
        state: Optional[StateStore] = None,
        state_name: str = "model_budget",
        clock: Callable[[], float] = time.time,
    ) -> None:
        if period is not None and period not in _PERIOD_FORMATS:
            raise ValueError(f"period must be one of {sorted(_PERIOD_FORMATS)} or None, got {period!r}")
        # pricing: model name -> (usd per 1K prompt tokens, usd per 1K completion tokens)
        super().__init__(base)
        self._pricing = pricing
        self._limit_usd = limit_usd
        self._enforce_estimates = enforce_estimates
        self._period = period
        self._state = state if state is not None else InMemoryState()
        self._name = state_name
        self._clock = clock

    def _key(self, principal_id: str) -> str:
        if self._period is None:
            return f"{self._name}:{principal_id}"
        bucket = time.strftime(_PERIOD_FORMATS[self._period], time.gmtime(self._clock()))
        return f"{self._name}:{bucket}:{principal_id}"

    def _estimated_cost(self, model: Optional[str], context: dict[str, Any]) -> Optional[float]:
        if model not in self._pricing:
            return None
        prompt = context.get("estimated_prompt_tokens")
        output = context.get("max_output_tokens")
        if not isinstance(prompt, int) and not isinstance(output, int):
            return None
        prompt_rate, completion_rate = self._pricing[model]
        return ((prompt or 0) / 1000) * prompt_rate + ((output or 0) / 1000) * completion_rate

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        decision = self._base.resolve(request)
        if decision.outcome != "allow":
            return decision
        spent = self.spent_by(request.principal.id)
        if spent >= self._limit_usd:
            return ModelDecision(
                "deny",
                None,
                f"budget exceeded: ${spent:.4f} >= ${self._limit_usd:.4f}",
            )
        if self._enforce_estimates:
            estimate = self._estimated_cost(decision.resolved_model, request.context)
            if estimate is not None and spent + estimate > self._limit_usd:
                return ModelDecision(
                    "deny",
                    None,
                    f"estimated cost ${estimate:.4f} would exceed the budget: "
                    f"${spent:.4f} spent of ${self._limit_usd:.4f}",
                )
        return decision

    def record_usage(
        self, principal: Principal, model: str, prompt_tokens: int, completion_tokens: int
    ) -> None:
        self._base.record_usage(principal, model, prompt_tokens, completion_tokens)
        if model not in self._pricing:
            return
        prompt_rate, completion_rate = self._pricing[model]
        cost = (prompt_tokens / 1000) * prompt_rate + (completion_tokens / 1000) * completion_rate
        self._state.add(self._key(principal.id), cost)

    def spent_by(self, principal_id: str) -> float:
        """Spend in the current period (or ever, without `period`)."""
        return self._state.add(self._key(principal_id), 0)


def _first_compliant(
    base: ModelPolicy, request: ModelCallRequest, is_compliant: "Callable[[str], bool]"
) -> list[str]:
    """Every candidate `base` already qualified this principal for — its
    top pick plus its own fallback chain, in order — filtered down to
    ones satisfying `is_compliant`. Empty if the base denies, or nothing
    qualifies.

    Shared by every wrapping `ModelPolicy` below that layers one more
    compliance constraint on top of a base's routing (`ResidencyPolicy`,
    `RetentionPolicy`): each needs the same behavior when its own
    constraint rules out the base's top pick — promote the next
    candidate the base *already* qualified this principal for, rather
    than denying outright just because the first one didn't also clear
    the new constraint. That's the same governed-substitution reasoning
    `AllowlistModelPolicy.fallback_chain` establishes for its own
    attribute gate, applied consistently to every later constraint
    stacked on top of it.

    Asks with `peek`, because this is a second look at a call that was
    already counted: without it, a rate limit underneath would charge two
    or more hits per call.
    """
    request = replace(request, peek=True)
    decision = base.resolve(request)
    if decision.outcome != "allow":
        return []
    candidates = [decision.resolved_model, *base.fallback_chain(request)]
    return [c for c in candidates if is_compliant(c)]


class ResidencyPolicy(ModelPolicyWrapper):
    """Wraps another `ModelPolicy`, keeping its routing decision unchanged
    unless the resolved model isn't a compliant deployment for the
    request's jurisdiction — answers *where* this data is allowed to be
    processed.

    Reads jurisdiction from `request.context["jurisdiction"]`,
    deliberately *not* from a principal attribute the way
    `ModelCandidate.requires_attribute` gates on identity/role. Which
    country's law governs a piece of data is a property of that data (or
    of the person it's about), not of who's asking to process it — the
    same request, on behalf of the same principal, can carry EU-governed
    data one call and India-governed data the next. That's decided once,
    at ingestion, and passed through as context; it isn't something the
    principal's own attributes should encode.

    `allowed_by_jurisdiction` maps jurisdiction -> {deployment name ->
    transfer mechanism}, e.g. `{"EU": {"eu-deployment": "hosted_in_eea"},
    "TH": {"th-deployment": "scc_2024_module2"}}`. The mechanism string
    isn't decoration: "is this transfer allowed" and "under what
    documented legal basis is it allowed" are different questions with
    different audit requirements (under GDPR Chapter V a transfer needs an
    adequacy decision, an Article 46 safeguard or an Article 49 derogation;
    India's DPDP Act s.16 instead restricts notified countries and grants
    no mechanism at all), and the mechanism is what
    lands in the audit trail's `reason` field alongside the jurisdiction
    and the resolved deployment — recording *why* a transfer was lawful,
    not just that it was allowed.

    Fails closed on two distinct conditions, not just one: jurisdiction
    missing from context entirely, or a jurisdiction that's present but
    has no compliant deployment among the base policy's candidates. Both
    deny outright. There is deliberately no silent default deployment to
    fall back to — that silent fallback is exactly the failure mode this
    class exists to close off; see `ideas.md` and the cross-border data
    transfer post this shipped alongside for the full argument.

    Optionally reads `request.context["controller"]` — an identifier for
    whichever entity is legally accountable for this data (a group
    company, a customer, a business unit) — and folds it into the audit
    reason purely for traceability. Marshal doesn't validate it against
    anything; it exists so a later audit query can be reconciled against
    the entity whose instructions `allowed_by_jurisdiction` is supposed
    to encode, per the controller/processor note below.

    One more thing this class is deliberately *not*: a substitute for the
    controller/processor legal analysis. GDPR calls the two roles
    controller and processor; India's DPDP Act calls them data fiduciary
    and data processor; Singapore's PDPA calls the processor role a data
    intermediary — different labels, same functional split in every
    regime this policy is meant to help with. Only the controller (the
    entity that decides *why* the data is being processed) has the legal
    standing to decide which destinations a transfer of that data may
    lawfully go to, and under what mechanism. `allowed_by_jurisdiction` is
    that controller's decision, expressed as config — Marshal enforces it
    deterministically at every call, it doesn't make it, and it doesn't
    verify that the mechanism string is still valid or was ever real. If
    the application calling this policy is itself a processor/data
    intermediary acting on someone else's instructions, this config
    should be populated from that controller's actual instructions
    (typically the same ones already captured in the processing
    agreement/DPA), kept in sync as those instructions change — not
    decided ad hoc, and not left stale, by whoever wires up `ModelGuard`.

    What this class deliberately does *not* attempt, because Marshal has
    no way to verify it at call time: confirming a vendor's downstream
    retention or deletion actually matches what a mechanism promises
    (see `RetentionPolicy` for the retention axis specifically), or
    enforcing sub-processor authorization chains beyond how you name
    your deployments. Name deployments by their actual processing chain
    (e.g. `"claude-bedrock-eu-west-1"` vs. `"claude-foundry-global"`) if
    that distinction matters for your compliance posture — two
    deployments of "the same model" can differ exactly in the residency
    and sub-processor guarantee that matters here.
    """

    def __init__(
        self, base: ModelPolicy, allowed_by_jurisdiction: dict[str, dict[str, str]]
    ) -> None:
        super().__init__(base)
        self._allowed_by_jurisdiction = allowed_by_jurisdiction

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        decision = self._base.resolve(request)
        if decision.outcome != "allow":
            return decision
        jurisdiction = request.context.get("jurisdiction")
        if jurisdiction is None:
            return ModelDecision(
                "deny",
                None,
                "jurisdiction not provided in context — refusing to resolve without it",
            )
        mechanisms = self._allowed_by_jurisdiction.get(jurisdiction, {})
        compliant = _first_compliant(self._base, request, lambda c: c in mechanisms)
        if not compliant:
            return ModelDecision(
                "deny",
                None,
                f"no jurisdiction-compliant deployment for {jurisdiction!r} among "
                f"candidates for {request.logical_name!r}",
            )
        chosen = compliant[0]
        controller = request.context.get("controller")
        controller_note = f", controller {controller!r}" if controller else ""
        return ModelDecision(
            "allow",
            chosen,
            f"resolved {request.logical_name!r} -> {chosen!r} for jurisdiction "
            f"{jurisdiction!r} via {mechanisms[chosen]!r}{controller_note}",
        )

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        jurisdiction = request.context.get("jurisdiction")
        if jurisdiction is None:
            return []
        mechanisms = self._allowed_by_jurisdiction.get(jurisdiction, {})
        return _first_compliant(self._base, request, lambda c: c in mechanisms)[1:]


class RetentionPolicy(ModelPolicyWrapper):
    """Wraps another `ModelPolicy`, keeping its routing decision unchanged
    unless the resolved deployment's configured retention terms exceed
    the ceiling this specific request requires — answers *how long*
    (and, implicitly, under what terms) whoever processes this data is
    allowed to keep it. A different question from `ResidencyPolicy`, and
    an independent one: a deployment can be geographically compliant and
    still retain prompts for weeks under a vendor's default
    abuse-monitoring window, which is exactly what a zero-data-retention
    (ZDR) agreement exists to rule out. A call can fail either check
    without failing the other, so stack both when both matter:
    `RetentionPolicy(ResidencyPolicy(base, ...), ...)`.

    Reads the required ceiling from
    `request.context["max_retention_days"]` — `0` means this call
    requires a zero-data-retention deployment. Same reasoning as
    `ResidencyPolicy`: what retention ceiling a piece of data requires is
    a property of the data (a trade secret, a health record, anything
    under a strict DPA), not of who's asking, so it travels in context,
    not on the principal.

    Fails closed the same way `ResidencyPolicy` does: `max_retention_days`
    missing from context, or present but met by no candidate, both deny
    outright. No silent fallback to a deployment whose retention terms
    were never actually checked.

    `deployment_retention_days` should reflect the *current*, actual
    terms of your agreement with each deployment's vendor, not an
    estimate — and needs updating when a contract is renegotiated, the
    same discipline `ResidencyPolicy.allowed_by_jurisdiction` requires
    for transfer mechanisms. Marshal enforces whatever this config says;
    it has no way to confirm a vendor is actually honoring it downstream.
    """

    def __init__(self, base: ModelPolicy, deployment_retention_days: dict[str, int]) -> None:
        super().__init__(base)
        self._deployment_retention_days = deployment_retention_days

    def _meets_ceiling(self, name: str, max_days: int) -> bool:
        days = self._deployment_retention_days.get(name)
        return days is not None and days <= max_days

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        decision = self._base.resolve(request)
        if decision.outcome != "allow":
            return decision
        max_days = request.context.get("max_retention_days")
        if max_days is None:
            return ModelDecision(
                "deny",
                None,
                "max_retention_days not provided in context — refusing to resolve without it",
            )
        compliant = _first_compliant(self._base, request, lambda c: self._meets_ceiling(c, max_days))
        if not compliant:
            return ModelDecision(
                "deny",
                None,
                f"no deployment for {request.logical_name!r} meets a {max_days}-day "
                f"retention ceiling",
            )
        chosen = compliant[0]
        return ModelDecision(
            "allow",
            chosen,
            f"resolved {request.logical_name!r} -> {chosen!r}: retains for "
            f"{self._deployment_retention_days[chosen]} day(s), within the {max_days}-day ceiling",
        )

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        max_days = request.context.get("max_retention_days")
        if max_days is None:
            return []
        return _first_compliant(self._base, request, lambda c: self._meets_ceiling(c, max_days))[1:]


class CircuitBreakerPolicy(ModelPolicyWrapper):
    """Wraps another `ModelPolicy`, keeping its routing decision unchanged
    unless the resolved deployment has been failing — answers a question
    none of `ResidencyPolicy`/`RetentionPolicy`/`BudgetPolicy` can:
    *is this deployment actually working right now*, based on what
    recently happened to real calls, not static config. The first policy
    in Marshal besides `BudgetPolicy` whose decision depends on
    accumulated runtime history rather than the current request alone.

    A deployment trips once it has `failure_threshold` or more recorded
    failures within the trailing `window_seconds` — fed by
    `record_outcome(success=False, ...)`, typically called automatically
    by `marshal_ai.integrations` when a real downstream call raises. A
    tripped deployment is skipped the same way a jurisdiction or
    retention mismatch is: `resolve`/`fallback_chain` search the base
    policy's full qualifying candidate list (top pick plus its own
    fallback chain) via the same `_first_compliant` helper
    `ResidencyPolicy`/`RetentionPolicy` already share, promoting the next
    non-tripped candidate instead of denying outright — and denying
    outright, fail-closed, only if every candidate is currently tripped.

    Deliberately *not* a textbook open/half-open/closed circuit-breaker
    state machine. A trailing time window is self-healing by
    construction: once `window_seconds` passes the last recorded failure,
    that failure ages out and the count drops back below threshold with
    no separate recovery/probe logic needed. Simpler, and sufficient —
    see `DESIGN_DECISIONS.md` for the tradeoff stated explicitly.

    What does *not* count as a failure here: a governance denial from
    this policy's own base (or any wrapped policy) — `record_outcome` is
    only ever called after a call was allowed and actually attempted,
    the same separation `record_usage` already has from routing
    decisions. A heavily-governed deployment that correctly denies most
    calls for compliance reasons must not look identical to a genuinely
    broken one.
    """

    def __init__(
        self, base: ModelPolicy, failure_threshold: int, window_seconds: float,
        state: Optional[StateStore] = None, state_name: str = "model_breaker",
    ) -> None:
        super().__init__(base)
        self._failure_threshold = failure_threshold
        self._window_seconds = window_seconds
        self._state = state if state is not None else InMemoryState()
        self._name = state_name

    def _is_healthy(self, model: str) -> bool:
        return self.recent_failure_count(model) < self._failure_threshold

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        decision = self._base.resolve(request)
        if decision.outcome != "allow":
            return decision
        compliant = _first_compliant(self._base, request, self._is_healthy)
        if not compliant:
            return ModelDecision(
                "deny",
                None,
                f"every candidate for {request.logical_name!r} has tripped its circuit "
                f"breaker ({self._failure_threshold}+ failures in the last "
                f"{self._window_seconds:.0f}s)",
            )
        chosen = compliant[0]
        if chosen == decision.resolved_model:
            return decision
        return ModelDecision(
            "allow",
            chosen,
            f"resolved {request.logical_name!r} -> {chosen!r}: base preferred "
            f"{decision.resolved_model!r}, which has tripped its circuit breaker",
        )

    def fallback_chain(self, request: ModelCallRequest) -> list[str]:
        return _first_compliant(self._base, request, self._is_healthy)[1:]

    def record_outcome(
        self,
        principal: Principal,
        model: str,
        success: bool,
        latency_ms: Optional[float] = None,
        error: Optional[str] = None,
    ) -> None:
        self._base.record_outcome(principal, model, success, latency_ms, error)
        if not success:
            self._state.hit(f"{self._name}:{model}", self._window_seconds)

    def recent_failure_count(self, model: str) -> int:
        return self._state.count(f"{self._name}:{model}", self._window_seconds)


class ModelRateLimitPolicy(ModelPolicyWrapper):
    """The model-call counterpart of `RateLimitPolicy`: denies once a
    principal has made more than `max_calls` resolutions within the
    trailing `window_seconds`. Every attempt counts, including ones the
    base policy denies anyway."""

    def __init__(
        self, base: ModelPolicy, max_calls: int, window_seconds: float,
        state: Optional[StateStore] = None, state_name: str = "model_rate_limit",
    ) -> None:
        super().__init__(base)
        self._max_calls = max_calls
        self._window_seconds = window_seconds
        self._state = state if state is not None else InMemoryState()
        self._name = state_name

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        # The window is part of the key: a per-minute and a per-hour limit on one
        # store would otherwise count each other's calls and prune each other's.
        key = f"{self._name}:{self._window_seconds:g}:{request.principal.id}"
        count = (self._state.count if request.peek else self._state.hit)(key, self._window_seconds)
        if count > self._max_calls:
            return ModelDecision(
                "deny", None,
                f"model rate limit exceeded: {count} calls within "
                f"{self._window_seconds:.0f}s (limit {self._max_calls})",
            )
        return self._base.resolve(request)


class ModelRunawayPolicy(ModelPolicyWrapper):
    """The model-call counterpart of `RunawayAgentPolicy`: trips a
    principal after `identical_call_threshold` resolutions of the same
    logical model with the same prompt within `window_seconds` — an agent
    resending one prompt in a broken retry loop. A real conversation's
    prompt changes every turn (it includes the history), so it never
    looks identical.

    "Same prompt" means the same `context["prompt_fingerprint"]` — a
    SHA-256 of the prompt text that `marshal_ai.integrations` fills in
    automatically; calls without one are never counted as identical. Like
    `RunawayAgentPolicy`, a tripped principal stays denied until
    `reset()` — a human decision, not a timeout."""

    def __init__(
        self, base: ModelPolicy, identical_call_threshold: int, window_seconds: float,
        state: Optional[StateStore] = None, state_name: str = "model_runaway",
    ) -> None:
        super().__init__(base)
        self._threshold = identical_call_threshold
        self._window_seconds = window_seconds
        self._state = state if state is not None else InMemoryState()
        self._name = state_name

    def _key(self, what: str, principal_id: str) -> str:
        return f"{self._name}:{what}:{principal_id}"

    def resolve(self, request: ModelCallRequest) -> ModelDecision:
        principal_id = request.principal.id
        if self.is_tripped(principal_id):
            return ModelDecision(
                "deny", None,
                "model runaway breaker tripped — requires a human reset()",
            )
        prompt = request.context.get("prompt_fingerprint")
        if isinstance(prompt, str) and not request.peek:
            count = self._state.hit(
                self._key("calls", principal_id), self._window_seconds, fingerprint(request.logical_name, prompt)
            )
            if count >= self._threshold:
                self._state.add_members(self._key("tripped", principal_id), ["tripped"])
                return ModelDecision(
                    "deny", None,
                    f"model runaway breaker tripped: {count} identical prompts to "
                    f"{request.logical_name!r} within {self._window_seconds:.0f}s "
                    f"(threshold {self._threshold}) — requires a human reset()",
                )
        return self._base.resolve(request)

    def reset(self, principal_id: str) -> None:
        for what in ("calls", "tripped"):
            self._state.clear(self._key(what, principal_id))

    def is_tripped(self, principal_id: str) -> bool:
        return bool(self._state.members(self._key("tripped", principal_id)))
