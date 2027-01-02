"""Human-approval handlers for `require_approval` decisions."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from typing import Any

from marshal_ai.tools.base import (
    ToolCallDenied,
    ToolCallRequest,
)


class ApprovalPending(ToolCallDenied):
    """Raised (by an `ApprovalHandler`, through `ToolGuard`) when a
    decision is outstanding and the handler doesn't block waiting for it —
    e.g. `marshal_ai.approvals.QueuedApprovalHandler(wait_seconds=0)`. The
    call did not run. Make the identical call again once someone has
    decided; `approval_id` names the queued request. A subclass of
    `ToolCallDenied`, so code that only handles denials still stops."""

    audit_outcome = "pending_approval"

    def __init__(self, tool_name: str, approval_id: str) -> None:
        self.approval_id = approval_id
        super().__init__(tool_name, f"approval pending ({approval_id})")


class ApprovalDeferredToHost(ApprovalPending):
    """The approval decision was handed to the host application's own
    permission prompt (e.g. the Claude Agent SDK's "ask"), which Marshal
    doesn't see the answer to. Audited as `"deferred_to_host"` — never as
    "approved", since Marshal didn't observe an approval."""

    audit_outcome = "deferred_to_host"

    def __init__(self, tool_name: str) -> None:
        super().__init__(tool_name, "host")
        self.reason = "approval deferred to the host's own permission prompt"


class ApprovalHandler(ABC):
    """Decides whether a REQUIRE_APPROVAL call actually proceeds. Gets the
    already-redacted arguments — never the raw ones — so an approver never
    sees more than the policy says they should.

    `request_approval` must return exactly `True` to approve; anything
    else (False, None, a truthy string, an exception) is a decline. It may
    raise `ApprovalPending` to say "not decided yet"."""

    @abstractmethod
    def request_approval(
        self, request: ToolCallRequest, redacted_arguments: dict[str, Any]
    ) -> bool: ...

    identity: str = "approver"

    def approved_by(self, request: ToolCallRequest) -> str:
        """Who approved `request`, for the audit trail — called right after
        `request_approval` returned True. Default: this handler's
        `identity`. Handlers that relay a human's decision return that
        human's name."""
        return self.identity


class DeferToHostApprovalHandler(ApprovalHandler):
    """Hands every approval decision to the host (see
    `ApprovalDeferredToHost`)."""

    identity = "host"

    def request_approval(self, request: ToolCallRequest, redacted_arguments: dict[str, Any]) -> bool:
        raise ApprovalDeferredToHost(request.tool_name)


# One terminal per process: parallel calls must not share it, or a "y" typed for one prompt answers another.
_TERMINAL = threading.Lock()


class CLIApprovalHandler(ApprovalHandler):
    """Blocks the calling thread and prompts on stdin/stdout. No queue, no
    async — this is the "actually runnable today" v0.1 approval path for a
    single local script or a human sitting at the terminal. A real
    deployment (a Slack approval button, a web queue) means implementing
    `ApprovalHandler` yourself; the interface is intentionally this thin.
    """

    identity = "cli-approver"

    def request_approval(
        self, request: ToolCallRequest, redacted_arguments: dict[str, Any]
    ) -> bool:
        with _TERMINAL:
            print(
                f"[marshal] approval requested: {request.principal.id} wants to call "
                f"{request.tool_name}({redacted_arguments}) (risk tier: {request.risk_tier})"
            )
            if request.approval_reason:
                print(f"[marshal] why you are asked: {request.approval_reason}")
            answer = input("Approve? [y/N] ").strip().lower()
        return answer == "y"


class AutoApprove(ApprovalHandler):
    """Testing/scripting convenience — approves or denies every request
    without prompting. Not for production use (that's exactly the "let an
    automated system rubber-stamp risky actions" trap); use it for tests
    and local dev only."""

    identity = "auto-approve"

    def __init__(self, approve: bool = True) -> None:
        self._approve = approve

    def request_approval(
        self, request: ToolCallRequest, redacted_arguments: dict[str, Any]
    ) -> bool:
        return self._approve
