"""Grants: standing approvals that are time-limited, use-limited and narrow.

    from marshal_ai.grants import Grants, GrantApprovalHandler

    grants = Grants("grants.db", audit_sink=sink)
    handler = GrantApprovalHandler(grants, fallback=QueuedApprovalHandler(queue), flow=None)
    guard = ToolGuard(tool=issue_refund, policy=policy, approval_handler=handler)

    # a human, once, from any process (or the CLI):
    grants.issue("support-agent", "issue_refund", by="oncall@company", reason="refund backlog",
                 expires_in_seconds=7200, max_uses=20,
                 constraints={"amount": {"min": 0, "max": 50}, "order_id": {"any": True}})

Asking a person to click "approve" twenty times for the same kind of call
is how the twenty-first, bad one gets approved. A grant is that decision
made once, with its bounds written down. Its properties:

- **It can't widen a policy.** A grant is only an answer to
  `require_approval`; a `deny` never reaches an approval handler. It does
  answer *any* `require_approval` the policy returns for a covered call,
  whatever the policy's reason was — except the lethal trifecta, below.
- **Bounded.** One exact agent, one exact tool, an expiry (at most
  `max_expires_in_seconds`, default 24h) and a number of uses, spent
  atomically in SQLite across processes. No wildcards, nothing unlimited.
- **Only what was reviewed.** `constraints` maps argument name to rules:
  `{"max": n}`, `{"min": n}` (combinable), `{"equals": x}`,
  `{"one_of": [x, ...]}` or `{"any": True}`. Every argument of the call
  must be listed, every listed argument must be present, and types are
  exact: a bool, a numeric string, a Decimal or NaN is not a number. A
  grant for any arguments at all has to say so: `any_arguments=True`.
  Note that `max` alone admits negative numbers.
- **Delegation is explicit.** By default a grant covers the agent acting
  as itself. `on_behalf_of=["alice"]` covers exactly that delegation chain
  (nearest first); `any_subject=True` covers any chain or none.
- **No self-approval.** `by` can't be the agent or anyone in the chain,
  checked when issued and again when used.
- **Fail closed.** An unreadable store, an unknown rule, anything not
  covered: the call goes to the `fallback` handler, never to "approved".

**The lethal trifecta.** A person issuing a grant has not seen that a later
session is carrying untrusted content and private data, so a grant must not
answer that escalation. An `ApprovalHandler` isn't told why approval is
required, so pass the `FlowTracker` your `LethalTrifectaPolicy` uses as
`flow` (`LoadedPolicies.flow_tracker` for a policy file): once a session
holds every `forbidden` label, grants are ignored for it. `flow` has no
default so that leaving the gate out is a visible `flow=None`.

**MCP servers.** Two servers can offer the same tool name, so `mcp_server`
(the `server_id` of the `GovernedMCPSession`) is part of a grant's scope and
must equal the request context's `mcp_server` exactly: a grant issued
without it covers only calls that didn't come through an MCP server.
"""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from marshal_ai._runctx import current_parent_run_id, current_run_id
from marshal_ai._sqlite import enable_wal
from marshal_ai.audit import AuditSink, register_entry_type
from marshal_ai.flow import LETHAL_TRIFECTA, FlowTracker
from marshal_ai.policy import Principal
from marshal_ai.tools import ApprovalHandler, ToolCallRequest

_SCHEMA = """
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY, agent TEXT NOT NULL, tool TEXT NOT NULL, by TEXT NOT NULL, reason TEXT NOT NULL,
    constraints TEXT, on_behalf_of TEXT NOT NULL, any_subject INTEGER NOT NULL, issued_at REAL NOT NULL,
    expires_at REAL NOT NULL, max_uses INTEGER NOT NULL, uses INTEGER NOT NULL DEFAULT 0, mcp_server TEXT,
    revoked_at REAL
);
CREATE INDEX IF NOT EXISTS grants_scope ON grants (tool, agent);
CREATE TABLE IF NOT EXISTS grant_history (
    at REAL NOT NULL, action TEXT NOT NULL, grant_id TEXT NOT NULL, by TEXT NOT NULL, reason TEXT NOT NULL
);
"""
_COLUMNS = (
    "id, agent, tool, by, reason, constraints, on_behalf_of, any_subject, issued_at, expires_at, max_uses, uses, "
    "mcp_server"
)
_LIVE = "revoked_at IS NULL AND expires_at > ? AND uses < max_uses"


@dataclass(frozen=True)
class GrantEntry:
    """Argument names only: the bounds themselves can be sensitive."""

    timestamp: float
    principal_id: str  # the operator who issued or revoked; the agent, for "used"
    action: str  # "issued" | "revoked" | "used"
    grant_id: str
    grantee: str
    tool_name: str
    reason: str
    constrained_arguments: list[str]
    any_arguments: bool
    uses: int
    max_uses: int
    expires_at: float
    on_behalf_of: list[str] = field(default_factory=list)
    any_subject: bool = False
    mcp_server: Optional[str] = None
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "grant", **asdict(self)}


register_entry_type("grant", GrantEntry)


@dataclass(frozen=True)
class Grant:
    """A person's approval in advance: one tool, one agent, limited uses and time."""

    id: str
    agent: str
    tool: str
    by: str
    reason: str
    constraints: Optional[dict[str, dict[str, Any]]]  # None: any arguments
    on_behalf_of: list[str]
    any_subject: bool
    issued_at: float
    expires_at: float
    max_uses: int
    uses: int
    mcp_server: Optional[str] = None


def _grant(row: tuple) -> Grant:
    values = list(row)
    values[5] = None if values[5] is None else json.loads(values[5])
    values[6] = json.loads(values[6])
    values[7] = bool(values[7])
    return Grant(*values)


def _is_number(value: Any) -> bool:
    # Exact types: a subclass could override comparison. Ints are always
    # finite (and too big for math.isfinite to take).
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _is_scalar(value: Any) -> bool:
    return value is None or type(value) in (bool, str) or _is_number(value)


def _same(value: Any, expected: Any) -> bool:
    if _is_number(expected):
        return _is_number(value) and value == expected
    return type(value) is type(expected) and value == expected


# operator -> (is this a well-formed bound?, does the argument satisfy it?)
_OPERATORS: dict[str, tuple[Callable[[Any], bool], Callable[[Any, Any], bool]]] = {
    "max": (_is_number, lambda value, bound: _is_number(value) and value <= bound),
    "min": (_is_number, lambda value, bound: _is_number(value) and value >= bound),
    "equals": (_is_scalar, _same),
    "one_of": (
        lambda bound: isinstance(bound, list) and bool(bound) and all(map(_is_scalar, bound)),
        lambda value, bound: any(_same(value, item) for item in bound),
    ),
    "any": (lambda bound: bound is True, lambda value, bound: bound is True),
}


def _validate_constraints(constraints: Any) -> None:
    if not isinstance(constraints, dict) or not constraints:
        raise ValueError("constraints must be a non-empty mapping of argument name to rule")
    for name, rule in constraints.items():
        if not isinstance(name, str) or not isinstance(rule, dict) or not rule:
            raise ValueError("each constraint is an argument name mapped to a non-empty rule such as {'max': 50}")
        for operator, bound in rule.items():
            if operator not in _OPERATORS or not _OPERATORS[operator][0](bound):
                raise ValueError(f"constraint on {name!r}: unknown operator or unusable bound for {operator!r}")


def _within(arguments: dict[str, Any], constraints: Optional[dict[str, dict[str, Any]]]) -> bool:
    if constraints is None:
        return True
    if arguments.keys() != constraints.keys():
        return False
    return all(
        bool(rule) and all(op in _OPERATORS and _OPERATORS[op][1](arguments[name], bound) for op, bound in rule.items())
        for name, rule in constraints.items()
    )


def _is_self_approval(by: str, identities: Iterable[str]) -> bool:
    return by.strip().casefold() in {identity.strip().casefold() for identity in identities}


def _covers(grant: Grant, request: ToolCallRequest) -> bool:
    chain = request.principal.delegation_chain
    return (
        (grant.any_subject or grant.on_behalf_of == chain)
        and grant.mcp_server == request.context.get("mcp_server")
        and not _is_self_approval(grant.by, [request.principal.id, *chain])
        and _within(request.arguments, grant.constraints)
    )


class Grants:
    """The grants database: issue, revoke and use standing approvals."""

    def __init__(
        self,
        path: "str | Path",
        audit_sink: Optional[AuditSink] = None,
        clock: Callable[[], float] = time.time,
        max_expires_in_seconds: float = 86400.0,
    ) -> None:
        if not max_expires_in_seconds > 0:
            raise ValueError("max_expires_in_seconds must be positive")
        self._audit_sink = audit_sink
        self._clock = clock
        self._max_expiry = max_expires_in_seconds
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(Path(path), check_same_thread=False, isolation_level=None, timeout=10)
        enable_wal(self._conn)
        self._conn.executescript(_SCHEMA)

    def _transaction(self, work: Callable[[], Any]) -> Any:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                result = work()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return result

    def _record(self, at: float, action: str, grant: Grant, by: str, reason: str) -> None:
        self._conn.execute(
            "INSERT INTO grant_history (at, action, grant_id, by, reason) VALUES (?, ?, ?, ?, ?)",
            (at, action, grant.id, by, reason),
        )

    def _audit(
        self, at: float, action: str, grant: Grant, actor: str, reason: str, chain: Optional[list[str]] = None
    ) -> None:
        if self._audit_sink is not None:
            self._audit_sink.write(GrantEntry(
                at, actor, action, grant.id, grant.agent, grant.tool, reason,
                sorted(grant.constraints or ()), grant.constraints is None, grant.uses, grant.max_uses,
                grant.expires_at, grant.on_behalf_of if chain is None else chain, grant.any_subject, grant.mcp_server,
            ))

    def issue(
        self,
        agent: str,
        tool: str,
        by: str,
        reason: str,
        expires_in_seconds: float,
        max_uses: int,
        constraints: Optional[dict[str, dict[str, Any]]] = None,
        on_behalf_of: Optional[list[str]] = None,
        any_arguments: bool = False,
        any_subject: bool = False,
        mcp_server: Optional[str] = None,
    ) -> Grant:
        if not all(isinstance(v, str) and v.strip() for v in (agent, tool, by, reason)):
            raise ValueError("agent, tool, by and reason are all required")
        if mcp_server is not None and not (isinstance(mcp_server, str) and mcp_server.strip()):
            raise ValueError("mcp_server must be a server id, or None for calls not made through MCP")
        if any("*" in name for name in (agent, tool, mcp_server or "")):
            raise ValueError("no wildcards: a grant names one agent, one tool and at most one MCP server")
        if not _is_number(expires_in_seconds) or not 0 < expires_in_seconds <= self._max_expiry:
            raise ValueError(f"expires_in_seconds must be positive and at most {self._max_expiry:g}")
        if type(max_uses) is not int or not 0 < max_uses < 2**63:
            raise ValueError("max_uses must be a positive integer")
        if any_arguments is not (constraints is None):
            raise ValueError("give either constraints or any_arguments=True")
        if constraints is not None:
            _validate_constraints(constraints)
        if isinstance(on_behalf_of, str):
            raise ValueError("on_behalf_of is the delegation chain as a list, nearest first")
        chain = list(on_behalf_of or ())
        if any_subject and chain:
            raise ValueError("give either on_behalf_of or any_subject=True")
        if _is_self_approval(by, [agent, *chain]):
            raise ValueError("self-approval: 'by' can't be the agent or anyone it acts for")
        now = self._clock()
        grant = Grant(
            f"g-{uuid.uuid4().hex[:12]}", agent, tool, by, reason,
            # A private copy, so the caller's dict can't change it later.
            None if constraints is None else json.loads(json.dumps(constraints)),
            chain, bool(any_subject), now, now + expires_in_seconds, max_uses, 0, mcp_server,
        )

        def insert() -> None:
            self._conn.execute(
                f"INSERT INTO grants ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    grant.id, agent, tool, by, reason,
                    None if grant.constraints is None else json.dumps(grant.constraints),
                    json.dumps(chain), grant.any_subject, grant.issued_at, grant.expires_at, max_uses, 0,
                    mcp_server,
                ),
            )
            self._record(now, "issued", grant, by, reason)

        self._transaction(insert)
        self._audit(now, "issued", grant, by, reason)
        return grant

    def revoke(self, id: str, by: str, reason: str) -> None:
        if not by or not reason:
            raise ValueError("by and reason are both required")
        now = self._clock()

        def mark() -> Grant:
            cursor = self._conn.execute(
                "UPDATE grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", (now, id)
            )
            if cursor.rowcount != 1:
                raise KeyError(f"no unrevoked grant {id!r}")
            grant = _grant(self._conn.execute(f"SELECT {_COLUMNS} FROM grants WHERE id = ?", (id,)).fetchone())
            self._record(now, "revoked", grant, by, reason)
            return grant

        self._audit(now, "revoked", self._transaction(mark), by, reason)

    def claim(self, request: ToolCallRequest) -> Optional[Grant]:
        """Atomically spend one use of a live grant covering `request` (the
        one expiring soonest), or None — including when the store can't be
        read."""

        def spend() -> Optional[Grant]:
            now = self._clock()  # read under the write lock: waiting for it can outlast a grant
            rows = self._conn.execute(
                f"SELECT {_COLUMNS} FROM grants WHERE tool = ? AND agent = ? AND {_LIVE} ORDER BY expires_at",
                (request.tool_name, request.principal.id, now),
            ).fetchall()
            for row in rows:
                grant = _grant(row)
                if _covers(grant, request):
                    self._conn.execute("UPDATE grants SET uses = uses + 1 WHERE id = ?", (grant.id,))
                    self._record(now, "used", grant, request.principal.id, grant.reason)
                    return replace(grant, uses=grant.uses + 1)
            return None

        try:
            grant = self._transaction(spend)
        except Exception:
            return None
        if grant is not None:
            self._audit(
                self._clock(), "used", grant, request.principal.id, grant.reason,
                chain=request.principal.delegation_chain,
            )
        return grant

    def active(self) -> list[Grant]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_COLUMNS} FROM grants WHERE {_LIVE} ORDER BY issued_at", (self._clock(),)
            ).fetchall()
        return [_grant(row) for row in rows]

    def history(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT at, action, grant_id, by, reason FROM grant_history ORDER BY at, rowid"
            ).fetchall()
        return [dict(zip(("at", "action", "grant_id", "by", "reason"), row)) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class GrantApprovalHandler(ApprovalHandler):
    """Approves what a live grant covers, spending one use; everything else
    goes to `fallback` (whose `ApprovalPending` and other exceptions pass
    through). `flow` and `forbidden` mirror `LethalTrifectaPolicy`: see the
    module docstring."""

    def __init__(
        self,
        grants: Grants,
        fallback: ApprovalHandler,
        *,
        flow: Optional[FlowTracker],
        forbidden: Iterable[str] = LETHAL_TRIFECTA,
    ) -> None:
        self._grants = grants
        self._fallback = fallback
        self._flow = flow
        self._forbidden = frozenset(forbidden)
        self.identity = fallback.identity
        # Keyed by the request object, which the guard passes to both
        # methods: identical concurrent calls can't swap approvers.
        self._approvers: dict[int, str] = {}

    def _tainted(self, principal: Principal) -> bool:
        if self._flow is None:
            return False
        try:
            return self._forbidden <= self._flow.labels(principal)
        except Exception:
            return True  # can't tell: leave it to the fallback

    def request_approval(self, request: ToolCallRequest, redacted_arguments: dict[str, Any]) -> bool:
        self._approvers.pop(id(request), None)
        grant = None if self._tainted(request.principal) else self._grants.claim(request)
        if grant is None:
            return self._fallback.request_approval(request, redacted_arguments)
        self._approvers[id(request)] = f"{grant.by} via grant {grant.id}"
        return True

    def approved_by(self, request: ToolCallRequest) -> str:
        approver = self._approvers.pop(id(request), None)
        return approver if approver is not None else self._fallback.approved_by(request)
