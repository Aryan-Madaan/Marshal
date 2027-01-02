"""What both gateways share: the project they decide with, strict JSON, and
the audit entry for what a gateway itself turned away."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from marshal_ai._runctx import current_parent_run_id, current_run_id
from marshal_ai.audit import AuditSink, register_entry_type
from marshal_ai.config import PolicyConfigError
from marshal_ai.models import ModelGuard, ModelPolicy
from marshal_ai.policy import Principal
from marshal_ai.project import load_project
from marshal_ai.quarantine import Quarantine, QuarantineModelPolicy
from marshal_ai.service import _finite, _unique_keys
from marshal_ai.tools import ApprovalHandler, AutoApprove, ToolCallRequest, ToolGuard, ToolPolicy

_log = logging.getLogger("marshal_ai")

MAX_DEPTH = 64
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
# Method and endpoint names come from the other side; anything odd is not copied into the record.
_RECORDABLE = re.compile(r"[A-Za-z0-9_./:-]{1,80}")
_MAX_REFUSALS_RECORDED = 200


def valid_name(value: str, what: str) -> str:
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise PolicyConfigError(f"{what} must be 1-64 characters of A-Z a-z 0-9 _ . -")
    return value


# ---- strict JSON ------------------------------------------------------------


def _check(value: Any, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise ValueError("nested too deeply")
    if isinstance(value, str):
        value.encode("utf-8")  # a lone surrogate survives json.loads and breaks later
    elif isinstance(value, dict):
        for key, item in value.items():
            _check(key, depth)
            _check(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check(item, depth + 1)


def parse_json(data: bytes) -> Any:
    """`data` as JSON with one possible reading, or ValueError: UTF-8 only, no
    repeated keys (two parsers could disagree), no NaN, bounded nesting."""
    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique_keys, parse_float=_finite, parse_constant=_finite
        )
        _check(value, 0)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    return value


def encode_json(value: Any) -> bytes:
    """One line of ASCII: what was checked is exactly what is sent, and no
    reader can split it where we did not."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def strings_in(value: Any) -> "list[str]":
    """Every string in parsed JSON, keys included, in document order."""
    found: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict):
            for key, child in reversed(list(item.items())):
                stack.append(child)
                stack.append(key)
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return found


# ---- the record -------------------------------------------------------------


@dataclass(frozen=True)
class GatewayEntry:
    """Something a gateway refused or dropped before any policy was asked:
    an unknown method, a malformed message, a wrong id. Names and a fixed
    reason only, never content."""

    timestamp: float
    principal_id: str
    gateway: str  # "mcp:<name>" | "models"
    action: str  # "refused" | "dropped"
    what: str  # method or endpoint
    reason: str
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "gateway", **asdict(self)}


register_entry_type("gateway", GatewayEntry)


# ---- the project ------------------------------------------------------------


class Governance:
    """One project as a gateway uses it: one agent id, its policies with
    quarantine on both, and one audit trail."""

    def __init__(
        self, principal: Principal, audit_sink: AuditSink, tool_policy: ToolPolicy,
        model_policy: Optional[ModelPolicy], risk_tiers: "dict[str, str]", policy_version: Optional[str],
        folder: Path, context: Optional[dict[str, Any]] = None,
    ) -> None:
        self.principal = principal
        self.audit_sink = audit_sink
        self.tool_policy = tool_policy
        self.risk_tiers = risk_tiers
        self.folder = folder
        # The operator's word on where calls belong, e.g. {"jurisdiction": "EU"}: never the agent's.
        self.context = dict(context or {})
        self.version = policy_version
        self.models = (ModelGuard(model_policy, audit_sink, policy_version=policy_version)
                       if model_policy is not None else None)
        self.model_policy = model_policy
        self._recorded = 0
        self._lock = threading.Lock()

    @classmethod
    def load(
        cls, settings_file: "str | Path", agent: str = "agent", session: str = "gateway", *,
        attributes: Iterable[str] = (), context: Optional[dict[str, Any]] = None,
        approvals: Optional[ApprovalHandler] = None,
    ) -> "Governance":
        """From marshal.yaml, as `load_project` reads it. A quarantine file is
        required: without one `marshal-ai stop` could not reach the gateway.
        `attributes` and `context` decide which layers of rules apply."""
        from marshal_ai import setup_guide

        valid_name(agent, "--agent")
        valid_name(session, "--session")
        path = Path(settings_file)
        if not path.is_file():
            raise PolicyConfigError(f"no {path}. Run `marshal-ai` in your project, or pass --project/--settings")
        settings = setup_guide.load_settings(str(path))
        if settings["quarantine"] is None:
            raise PolicyConfigError(f"{path}: add 'quarantine: quarantine.db', or `marshal-ai stop` cannot stop this")
        project = load_project(path, agent=agent, approval_handler=approvals, attributes=attributes)
        model_policy = project.policies.model_policy
        if model_policy is not None:
            quarantine = Quarantine(path.parent / settings["quarantine"], audit_sink=project.audit_sink)
            model_policy = QuarantineModelPolicy(model_policy, quarantine)
        return cls(
            Principal(f"{agent}/{session}", project.attributes), project.audit_sink, project.tool_policy, model_policy,
            project.risk_tiers, project.policies.version, path.parent.resolve(), context,
        )

    def tool_guard(
        self, name: str, mcp_server: str, approvals: Optional[ApprovalHandler], policy: Optional[ToolPolicy] = None
    ) -> ToolGuard:
        return ToolGuard(
            policy=policy if policy is not None else self.tool_policy, audit_sink=self.audit_sink,
            approval_handler=approvals if approvals is not None else AutoApprove(False),
            tool_name=name, mcp_server=mcp_server, audit_outcomes=False, policy_version=self.version,
        )

    def tier(self, tool: str) -> str:
        return self.risk_tiers.get(tool, "unlisted")

    def stopped(self, what: str) -> Optional[str]:
        """The reason this agent (or this name) is stopped right now, or None.
        Counts against no limit. Anything that fails is a stop."""
        try:
            return self.tool_policy.stopped(ToolCallRequest(what, {}, self.principal, "unlisted", self.context))
        except Exception as exc:
            return f"could not check for a stop ({type(exc).__name__}) — failing closed"

    def record(self, gateway: str, action: str, what: Any, reason: str) -> None:
        """Best effort, and capped so a hostile peer cannot fill the disk."""
        with self._lock:
            self._recorded += 1
            if self._recorded > _MAX_REFUSALS_RECORDED:
                return
        name = what if isinstance(what, str) and _RECORDABLE.fullmatch(what) else "<unusual>"
        try:
            self.audit_sink.write(GatewayEntry(time.time(), self.principal.id, gateway, action, name, reason))
        except Exception as exc:
            _log.error("gateway: could not record a refusal (%s)", type(exc).__name__)
