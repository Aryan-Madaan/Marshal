"""`ToolGuard` — enforces a `ToolPolicy` around a tool call — and its audit entries."""

from __future__ import annotations

import copy
import inspect
import logging
import time
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Callable, Optional

from marshal_ai._runctx import current_parent_run_id, current_run_id
from marshal_ai.audit import AuditSink, InMemoryAuditSink, register_entry_type
from marshal_ai.policy import GuardMode, Principal
from marshal_ai.state import StateUnavailable
from marshal_ai.tools.approval import (
    ApprovalHandler,
    ApprovalPending,
    CLIApprovalHandler,
)
from marshal_ai.tools.base import (
    ToolCallDenied,
    ToolCallRequest,
    ToolDecision,
    ToolPolicy,
    ToolResultBlocked,
)
from marshal_ai.tools.policies import (
    AllowAllTools,
)

_log = logging.getLogger("marshal_ai")


def _snapshot(arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        return copy.deepcopy(arguments)
    except Exception:
        # Un-copyable values (open handles, locks) — copy the top level,
        # which still stops keys from being added or swapped.
        return dict(arguments)


def _redacted_argument_names(raw: dict[str, Any], redacted: dict[str, Any]) -> list[str]:
    """Which argument keys `ToolPolicy.redact_arguments()` actually
    changed relative to the real, raw arguments — names only, never the
    raw or redacted values, so this is safe to audit even in shadow mode
    without leaking what a redaction rule would have hidden.
    """
    return sorted(key for key, value in raw.items() if redacted.get(key, value) != value)


@dataclass(frozen=True)
class ToolCallEntry:
    """A record of one tool-call attempt. `arguments` here are always the
    *redacted* view — see `ToolPolicy.redact_arguments` — never the raw
    ones, so the audit log itself can't leak what a redaction rule was
    meant to hide.

    `shadow` — True when this entry was written by a `ToolGuard` running
    in shadow mode: `outcome`/`reason` below are still the real policy's
    decision, computed and audited exactly as in enforce mode, but never
    acted on — the wrapped tool was called regardless of what `outcome`
    says, and no approval was ever requested even when `outcome` is
    `"require_approval"` (a value only ever seen on shadow entries;
    enforce mode always resolves it to `"approved"`/`"declined"` first).
    Because `outcome` keeps its enforce-mode vocabulary, a shadow "deny"
    entry still shows up under `AuditSink.query(denied_only=True)` and
    the CLI's `!` flag for free — exactly what shadow mode exists to
    surface, with no changes needed to either consumer.

    `would_redact_fields` — argument key names `redact_arguments()`
    would change relative to the real arguments, regardless of mode —
    names only, never values, so a reader can see *what* a redaction
    rule targets without the audit trail itself becoming a second copy
    of what it's meant to hide.

    `on_behalf_of` — the delegation chain (see `Principal.on_behalf_of`).
    `mcp_server` — set when the call went through `GovernedMCPSession`,
    naming which MCP server it was sent to.
    """

    timestamp: float
    principal_id: str
    tool_name: str
    arguments: dict[str, Any]
    risk_tier: str
    outcome: str  # "allow" | "deny" | "approved" | "declined" | "pending_approval" | "deferred_to_host" | "require_approval" (shadow only)
    reason: str
    approved_by: Optional[str] = None
    shadow: bool = False
    would_redact_fields: list[str] = field(default_factory=list)
    on_behalf_of: list[str] = field(default_factory=list)
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)
    mcp_server: Optional[str] = None
    policy_version: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "tool_call", **asdict(self)}


register_entry_type("tool_call", ToolCallEntry)


@dataclass(frozen=True)
class ToolOutcomeEntry:
    """Whether an allowed tool call actually worked, and how long it took
    — the tool-side `ModelOutcomeEntry`. `error` is the exception type
    name (e.g. `"TimeoutError"`), never its message, which could echo
    argument values."""

    timestamp: float
    principal_id: str
    tool_name: str
    success: bool
    latency_ms: Optional[float] = None
    error: Optional[str] = None
    on_behalf_of: list[str] = field(default_factory=list)
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)
    mcp_server: Optional[str] = None
    shadow: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "tool_outcome", **asdict(self)}


register_entry_type("tool_outcome", ToolOutcomeEntry)


@dataclass(frozen=True)
class ToolResultEntry:
    """A tool result that was withheld from the caller after the tool ran.
    `reason` is the policy's, or an exception *type* name — never anything
    from the result. In shadow mode nothing is withheld: the entry records
    what enforce mode would have done, `"rewritten"` when a policy would
    have changed the result."""

    timestamp: float
    principal_id: str
    tool_name: str
    action: str  # "withheld" | "rewritten" (shadow only)
    reason: str
    on_behalf_of: list[str] = field(default_factory=list)
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)
    mcp_server: Optional[str] = None
    shadow: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "tool_result", **asdict(self)}


register_entry_type("tool_result", ToolResultEntry)


Tool = Callable[..., Any]


class ToolGuard:
    """Wraps a callable tool with governance: policy-based allow / deny /
    require-approval, argument redaction in the audit trail, and an audit
    entry written to the same kind of `AuditSink` `RetrievalGuard` uses —
    share one sink between guards and `sink.query(...)` covers both
    surfaces in one place.

    `mode="enforce"` (the default) is today's behavior unchanged: a deny
    raises, a require-approval decision blocks on the approval handler.
    `mode="shadow"` still evaluates the policy and writes the identical
    audit entry, but never raises and never requests approval — the
    wrapped tool is always called with the real arguments, letting a team
    see what governance *would* have blocked before turning enforcement on.

    `tool` may be omitted when something else executes the tool — a
    framework's own dispatcher, an MCP server — and Marshal only needs to
    decide whether it may run: call `authorize()` instead of `call()`.
    `tool_name` is then required.

    Outcomes: every call that actually runs is reported to the policy's
    `record_outcome` (success/failure, latency), which reliability
    policies use. `audit_outcomes=True` additionally writes a
    `ToolOutcomeEntry` per call — off by default so existing audit trails
    keep their shape and volume.

    Results: what the tool returns goes through the policy's
    `inspect_result`, which may rewrite or withhold it — `call()` does
    this itself; `inspect_result()` is for results executed elsewhere.
    An `async def` tool is supported: `call()` then returns a coroutine,
    so `await guard.call(...)`. Generators are returned as they are, their
    items uninspected, and an exception's message is not inspected either.

    `policy_version` is recorded on every decision entry — pass
    `LoadedPolicies.version` so the trail says exactly which version of a
    policy file made each decision.
    """

    def __init__(
        self,
        tool: Optional[Tool] = None,
        policy: Optional[ToolPolicy] = None,
        audit_sink: Optional[AuditSink] = None,
        approval_handler: Optional[ApprovalHandler] = None,
        tool_name: Optional[str] = None,
        mode: GuardMode = "enforce",
        mcp_server: Optional[str] = None,
        audit_outcomes: bool = False,
        policy_version: Optional[str] = None,
    ) -> None:
        if tool is None and tool_name is None:
            raise ValueError("tool_name is required when no tool callable is given")
        self._tool = tool
        self._policy = policy if policy is not None else AllowAllTools()
        self._audit_sink = audit_sink if audit_sink is not None else InMemoryAuditSink()
        self._approval_handler = (
            approval_handler if approval_handler is not None else CLIApprovalHandler()
        )
        self._tool_name = tool_name or getattr(tool, "__name__", "tool")
        self._mode = mode
        self._mcp_server = mcp_server
        self._audit_outcomes = audit_outcomes
        self._policy_version = policy_version

    @property
    def audit_log(self) -> AuditSink:
        return self._audit_sink

    @property
    def tool_name(self) -> str:
        return self._tool_name

    def _audit(
        self,
        request: ToolCallRequest,
        redacted_arguments: dict[str, Any],
        outcome: str,
        reason: str,
        approved_by: Optional[str],
        shadow: bool = False,
        would_redact_fields: Optional[list[str]] = None,
    ) -> None:
        self._audit_sink.write(
            ToolCallEntry(
                timestamp=time.time(),
                principal_id=request.principal.id,
                tool_name=request.tool_name,
                arguments=redacted_arguments,
                risk_tier=request.risk_tier,
                outcome=outcome,
                reason=reason,
                approved_by=approved_by,
                shadow=shadow,
                would_redact_fields=would_redact_fields or [],
                on_behalf_of=request.principal.delegation_chain,
                mcp_server=self._mcp_server,
                policy_version=self._policy_version,
            )
        )

    def _context(self, context: Optional[dict[str, Any]]) -> dict[str, Any]:
        """The server a tool came from is the guard's to state, not the
        caller's: policies and grants scope by it."""
        if self._mcp_server is None:
            return context or {}
        return {**(context or {}), "mcp_server": self._mcp_server}

    def authorize(
        self,
        principal: Principal,
        arguments: dict[str, Any],
        risk_tier: str = "low",
        context: Optional[dict[str, Any]] = None,
    ) -> ToolDecision:
        """Everything `call()` does *except* invoking the tool: evaluate
        policy, redact for the audit trail, get approval if required, and
        log the outcome. Returns the policy's decision when the call may
        proceed; raises `ToolCallDenied` when it may not.

        In shadow mode this never raises and never requests approval —
        it returns the real decision (possibly "deny") for the caller to
        record, and the caller should proceed regardless.
        """
        request = ToolCallRequest(
            tool_name=self._tool_name,
            arguments=arguments,
            principal=principal,
            risk_tier=risk_tier,
            context=self._context(context),
        )
        # Fail closed: a policy that raises is a denial, never an
        # accidental allow. Audited with the exception type only — never
        # its message, which could echo argument values.
        try:
            decision = self._policy.evaluate(request)
            redacted = self._policy.redact_arguments(request)
        except Exception as exc:
            decision = ToolDecision("deny", f"policy error ({type(exc).__name__}) — failing closed")
            redacted = {key: "[UNAVAILABLE: policy error]" for key in arguments}
        would_redact_fields = _redacted_argument_names(request.arguments, redacted)

        if self._mode == "shadow":
            # decision.outcome is audited verbatim ("allow"/"deny"/
            # "require_approval") — the real policy's raw answer, not
            # translated into "approved"/"declined" the way enforce mode
            # does, since no approval flow ever runs here.
            self._audit(
                request,
                redacted,
                decision.outcome,
                decision.reason,
                approved_by=None,
                shadow=True,
                would_redact_fields=would_redact_fields,
            )
            return decision

        if decision.outcome == "deny":
            self._audit(
                request, redacted, "deny", decision.reason, approved_by=None,
                would_redact_fields=would_redact_fields,
            )
            raise ToolCallDenied(request.tool_name, decision.reason)

        if decision.outcome == "require_approval":
            request = replace(request, approval_reason=decision.reason)
            try:
                approved = self._approval_handler.request_approval(request, redacted)
            except ApprovalPending as pending:
                self._audit(
                    request, redacted, pending.audit_outcome, decision.reason, approved_by=None,
                    would_redact_fields=would_redact_fields,
                )
                raise pending
            except Exception:
                # An approval channel that errors (timeout, Slack down)
                # is a decline, never an approval.
                approved = False
            if approved is not True:
                self._audit(
                    request, redacted, "declined", decision.reason, approved_by=None,
                    would_redact_fields=would_redact_fields,
                )
                raise ToolCallDenied(request.tool_name, "approval declined")
            # The answer may have taken hours. A stop made meanwhile wins over it.
            try:
                stopped = self._policy.stopped(request)
            except Exception as exc:
                stopped = f"policy error ({type(exc).__name__}) — failing closed"
            if stopped is not None:
                self._audit(
                    request, redacted, "deny", stopped, approved_by=None,
                    would_redact_fields=would_redact_fields,
                )
                raise ToolCallDenied(request.tool_name, stopped)
            try:
                approver = self._approval_handler.approved_by(request)
            except Exception:
                approver = self._approval_handler.identity
            self._audit(
                request, redacted, "approved", decision.reason,
                approved_by=approver,
                would_redact_fields=would_redact_fields,
            )
        elif decision.outcome == "allow":
            self._audit(
                request, redacted, "allow", decision.reason, approved_by=None,
                would_redact_fields=would_redact_fields,
            )
        else:
            # An outcome outside the vocabulary (a buggy custom policy
            # returning "allowed" or "") must not fall through to the
            # allow path.
            reason = f"unknown policy outcome {decision.outcome!r} — failing closed"
            self._audit(
                request, redacted, "deny", reason, approved_by=None,
                would_redact_fields=would_redact_fields,
            )
            raise ToolCallDenied(request.tool_name, reason)
        return decision

    def record_outcome(
        self,
        principal: Principal,
        arguments: dict[str, Any],
        success: bool,
        latency_ms: Optional[float] = None,
        error: Optional[str] = None,
        risk_tier: str = "low",
        context: Optional[dict[str, Any]] = None,
    ) -> None:
        """Report what happened to a call `authorize()` allowed and
        something else executed (a framework, an MCP server). `call()`
        does this itself. Feeds the policy's `record_outcome` (which
        reliability policies use) and, with `audit_outcomes=True`, writes
        a `ToolOutcomeEntry`."""
        request = ToolCallRequest(
            tool_name=self._tool_name, arguments=arguments, principal=principal,
            risk_tier=risk_tier, context=self._context(context),
        )
        try:
            self._policy.record_outcome(request, success, latency_ms, error)
        except StateUnavailable as exc:
            # The call already ran; losing the report must not turn it into
            # an error. The next decision fails closed if this persists.
            _log.warning("outcome of tool %s not recorded: state store unavailable (%s)", self._tool_name, exc)
        finally:
            if self._audit_outcomes:
                self._write_outcome(principal, success, latency_ms, error)

    def _write_outcome(
        self, principal: Principal, success: bool, latency_ms: Optional[float], error: Optional[str]
    ) -> None:
        self._audit_sink.write(
            ToolOutcomeEntry(
                timestamp=time.time(),
                principal_id=principal.id,
                tool_name=self._tool_name,
                success=success,
                latency_ms=latency_ms,
                error=error,
                on_behalf_of=principal.delegation_chain,
                mcp_server=self._mcp_server,
                shadow=self._mode == "shadow",
            )
        )

    def inspect_result(
        self,
        principal: Principal,
        arguments: dict[str, Any],
        result: Any,
        risk_tier: str = "low",
        context: Optional[dict[str, Any]] = None,
    ) -> Any:
        """What the caller may see of a result `authorize()`'s call produced:
        the result itself, a rewritten copy, or `ToolResultBlocked`. Fails
        closed — a policy that raises anything withholds the result. In
        shadow mode the original is always returned and what would have
        happened is audited. `call()` does this itself.

        `request.context["shadow"]` tells the policy whether its rewrite
        will be used, so it doesn't audit one that won't be."""
        request = ToolCallRequest(
            tool_name=self._tool_name, arguments=arguments, principal=principal,
            risk_tier=risk_tier, context={**self._context(context), "shadow": self._mode == "shadow"},
        )
        try:
            inspected = self._policy.inspect_result(request, result)
        except ToolResultBlocked as exc:
            blocked = exc
        except Exception as exc:
            blocked = ToolResultBlocked(self._tool_name, f"result inspection failed ({type(exc).__name__})")
        else:
            if self._mode != "shadow":
                return inspected
            if inspected is not result:
                self._write_result(principal, "rewritten", "a policy would have rewritten this result")
            return result
        self._write_result(principal, "withheld", blocked.reason)
        if self._mode == "shadow":
            return result
        raise blocked

    def _write_result(self, principal: Principal, action: str, reason: str) -> None:
        self._audit_sink.write(
            ToolResultEntry(
                timestamp=time.time(),
                principal_id=principal.id,
                tool_name=self._tool_name,
                action=action,
                reason=reason,
                on_behalf_of=principal.delegation_chain,
                mcp_server=self._mcp_server,
                shadow=self._mode == "shadow",
            )
        )

    def call(
        self,
        principal: Principal,
        arguments: dict[str, Any],
        risk_tier: str = "low",
        context: Optional[dict[str, Any]] = None,
    ) -> Any:
        """Evaluate policy, redact for the audit trail, get approval if
        required, log the outcome, and — only if allowed — actually call
        the wrapped tool with the real (unredacted) arguments. The result
        is returned as `inspect_result()` leaves it. If the tool returns an
        awaitable, this returns a coroutine that awaits it and then records
        the outcome and inspects the result the same way.

        Raises `ToolCallDenied` if the policy denies outright, or if a
        required approval is declined — unless this guard is in shadow
        mode (see the class docstring), in which case the decision is
        still computed and audited but never enforced: this never raises,
        never requests approval, and always calls the wrapped tool.
        `ToolResultBlocked` (a `ToolCallDenied`) means the tool did run.
        """
        if self._tool is None:
            raise TypeError("this ToolGuard has no tool callable; use authorize() instead")
        # One frozen copy is evaluated, shown to the approver, audited and
        # executed: nothing that mutates the caller's dict (or anything
        # nested in it) while an approval is pending can change what runs.
        arguments = _snapshot(arguments)
        self.authorize(principal, arguments, risk_tier=risk_tier, context=context)
        start = time.monotonic()

        def report(error: Optional[str]) -> None:
            latency = (time.monotonic() - start) * 1000
            self.record_outcome(principal, arguments, error is None, latency, error, risk_tier, context)

        def finish(result: Any) -> Any:
            # The tool ran and worked, whatever inspection then decides.
            report(None)
            return self.inspect_result(principal, arguments, result, risk_tier, context)

        try:
            result = self._tool(**arguments)
        except Exception as exc:
            report(type(exc).__name__)
            raise
        if not inspect.isawaitable(result):
            return finish(result)

        async def finish_async() -> Any:
            # A cancellation is not an Exception, so it isn't recorded as
            # the tool failing.
            try:
                value = await result
            except Exception as exc:
                report(type(exc).__name__)
                raise
            return finish(value)

        return finish_async()
