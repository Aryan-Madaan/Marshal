"""The decision service: the same decisions, limits and audit trail for agents
that aren't written in Python (TypeScript, Go, a gateway).

    python -m marshal_ai.cli serve-token                      # once per client
    python -m marshal_ai.cli serve policies.yaml --clients service.yaml --audit audit.db

It decides and records. It never executes a tool or proxies a model call: the
caller asks, acts only on "allow", and reports what happened.

**Client rule: only the exact string "allow" means proceed.** Treat "deny",
"pending", any non-200 status, a timeout and an unreadable body as a refusal.

    POST /v1/tools/authorize  {principal, tool, arguments, on_behalf_of?, context?, run_id?}
         -> {decision: "allow"|"deny"|"pending", reason, approval_id?}
    POST /v1/tools/result     {principal, tool, arguments, result, on_behalf_of?, context?, run_id?}
         -> {decision: "allow"|"deny", result?, reason?}   give the agent only this `result`
    POST /v1/tools/outcome    {principal, tool, success, latency_ms?, error?, arguments?, ...}
    POST /v1/models/resolve   {principal, logical_name, on_behalf_of?, context?, run_id?}
         -> {decision: "allow"|"deny", model?, reason, fallbacks}
    POST /v1/models/usage     {principal, model, prompt_tokens, completion_tokens, on_behalf_of?, run_id?}
    POST /v1/models/outcome   {principal, model, success, latency_ms?, error?, on_behalf_of?, run_id?}
    POST /v1/approvals/list   {}                                       people only, see `marshal_ai.people`
         -> {approvals: [{approval_id, tool, principal, on_behalf_of, risk_tier, arguments, reason, ...}]}
    POST /v1/approvals/decide {approval_id, decision: "approve"|"decline", note?}   -> {approval_id, status}
    GET  /healthz             (no authentication)

The service config (YAML or JSON)::

    clients:
      support-gateway:
        token_sha256: "<64 hex chars from serve-token>"
        agent_prefix: "support/"          # or  agents: [triage-bot, billing-bot]
        attributes: [role:support]
        may_delegate: false
        requests_per_minute: 600          # optional; more new questions than this get 429
    default_tier: high                    # for every tool not listed below
    tool_tiers: {search_kb: low}
    context_keys: [jurisdiction]
    roles: {payments-lead: {approve: [issue_refund]}}         # optional: who may approve what
    people: {maria: {token_sha256: "<...>", roles: [payments-lead]}}

**Trust.** A caller proves which *client* it is with a bearer token; the server
config says which principals that client may act as and what attributes they
have. A request can't supply attributes or a risk tier, and can only supply the
context keys the config declares. With a `pending` answer, a human approves in
the `ApprovalQueue`, and the identical request then returns "allow" once.

**What it cannot check, because only the caller knows.** Plan policies with
these in mind:

- Context values are the caller's word. A policy keyed on `jurisdiction` or
  `max_retention_days` trusts the client to state it truthfully, and omitting
  `jurisdiction` skips `jurisdictional_risk_tier` as it does in-process.
- Budgets and breakers see only what is reported. A client that never reports
  usage is never charged; one that reports false failures can trip a breaker.
- Limits and flow labels are per principal (and delegation chain). A client
  with an `agent_prefix` or `may_delegate` picks those ids, so it can start a
  fresh session. Use an explicit `agents` list where limits must bind it.
- `on_behalf_of` ids are recorded, not verified. Those subjects carry no
  attributes, and tool and model policies decide on the actor's.
- An approval is bound to tool, arguments, principal chain and tier — not to
  `context`.
- The audit trail names the principal, not the client that asserted it.
- `requests_per_minute` is counted by this process. Reports are never refused
  by it, so what already ran is still recorded and its result still checked.
- It speaks plain HTTP. Beyond loopback, put a TLS proxy in front.

**Idle connections.** A connection counts as unauthenticated until its headers show a known token. Those have
their own small budget and a short deadline, and when the budget is full the oldest one is closed to let the new
one in, so holding sockets open keeps neither authenticated clients nor /healthz out. A flood of new connections
faster than a client can send its headers still can: a client refused or cut off must treat that as a refusal.

**Reused connections.** A connection stays open only after a request with a known token was answered 200, was
framed strictly (HTTP/1.1, plain CRLF header lines, one Content-Length, nothing sent beyond the body) and didn't
ask to close. Anything else closes it, so leftover bytes are never read as another request. While it waits it
counts as unauthenticated again, with the same budget and the same short deadline, and every request shows its
token again.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import re
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer
from typing import Any, Iterator, Mapping, Optional

from marshal_ai._runctx import _PARENT_RUN_ID, _RUN_ID
from marshal_ai.audit import AuditSink
from marshal_ai.config import LoadedPolicies, PolicyConfigError, _load_source
from marshal_ai.models import ModelCallDenied, ModelDecision, ModelGuard, ModelPolicy
from marshal_ai.people import Person, read_people
from marshal_ai.policy import Principal
from marshal_ai.tools import (
    ApprovalHandler,
    ApprovalPending,
    AutoApprove,
    CLIApprovalHandler,
    DeferToHostApprovalHandler,
    ToolCallDenied, ToolResultBlocked,
    ToolDecision,
    ToolGuard,
    ToolPolicy,
)

__all__ = ["DecisionService", "ServiceClient", "load_service_config", "mint_token"]

_log = logging.getLogger("marshal_ai")

MAX_BODY_BYTES = 256 * 1024
MAX_DEPTH = 32
MAX_LISTED = 200
MAX_CONNECTIONS = 64  # authenticated requests in progress
# Connections that have not shown a token. A full budget closes the oldest, never refuses the newest. The
# per-address share is what one machine can hold; behind a proxy every caller has the proxy's address.
MAX_PENDING = 128
MAX_PENDING_PER_ADDRESS = 64
HEADER_TIMEOUT_SECONDS = 2.0
# The whole time a client has to send its request, not the gap between bytes:
# a per-read timeout alone lets one byte at a time hold a slot forever.
REQUEST_TIMEOUT_SECONDS = 10.0
_MAX_TOKENS = 10**9

# What a request must look like for its connection to be reused. Stricter than what is accepted: a proxy in
# front must not be able to see the end of a request anywhere else than this server does.
_REQUEST_LINE = re.compile(rb"POST /[!-~]* HTTP/1\.1\r\n")
_HEADER_LINE = re.compile(rb"[A-Za-z0-9!#$%&'*+.^_`|~-]+:[\t -~\x80-\xff]*\r\n")
_LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
# Built in because model policies need them and they can't name a destination.
_MODEL_CONTEXT = ("estimated_prompt_tokens", "max_output_tokens", "prompt_fingerprint")


def mint_token() -> tuple[str, str]:
    """A new bearer token and the digest to put in the service config. The
    token itself is never stored by the service."""
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class ServiceClient:
    """One caller of the service: how it authenticates, which principals it
    may act as, and the attributes those principals get."""

    token_sha256: str
    agents: frozenset[str] = field(default_factory=frozenset)
    agent_prefix: Optional[str] = None
    attributes: frozenset[str] = field(default_factory=frozenset)
    may_delegate: bool = False
    requests_per_minute: Optional[int] = None

    def __post_init__(self) -> None:
        if not isinstance(self.token_sha256, str) or not _HEX64.fullmatch(self.token_sha256.lower()):
            raise ValueError("token_sha256 must be the 64-character hex SHA-256 of the client's token")
        for name in ("agents", "attributes"):
            value = getattr(self, name)
            # A bare string is iterable too, and would become a set of letters.
            if isinstance(value, str) or not all(isinstance(v, str) and v for v in value):
                raise ValueError(f"{name} must be a list of non-empty strings")
            object.__setattr__(self, name, frozenset(value))
        object.__setattr__(self, "token_sha256", self.token_sha256.lower())
        if bool(self.agents) == (self.agent_prefix is not None):
            raise ValueError("give exactly one of agents or agent_prefix")
        # Without the separator, "support" would also match "support-admin".
        if self.agent_prefix is not None and not (
            isinstance(self.agent_prefix, str) and len(self.agent_prefix) > 1 and self.agent_prefix.endswith("/")
        ):
            raise ValueError("agent_prefix must be a string ending in '/', e.g. 'support/'")
        if not isinstance(self.may_delegate, bool):
            raise ValueError("may_delegate must be true or false")
        rate = self.requests_per_minute
        if rate is not None and (type(rate) is not int or rate < 1):
            raise ValueError("requests_per_minute must be a whole number above 0")

    def may_act_as(self, principal_id: str) -> bool:
        if self.agent_prefix is None:
            return principal_id in self.agents
        return principal_id.startswith(self.agent_prefix) and len(principal_id) > len(self.agent_prefix)


def load_service_config(source: "str | Path | dict[str, Any]") -> dict[str, Any]:
    """Read a service config into keyword arguments for `DecisionService`.
    Uses the policy loader's file handling (size cap, safe YAML); raises
    `PolicyConfigError` naming the offending path."""
    raw = _load_source(source)

    def mapping(value: Any, path: str, allowed: Optional[set[str]] = None) -> dict[str, Any]:
        if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
            raise PolicyConfigError(f"{path}: expected a mapping with string keys")
        if allowed is not None and set(value) - allowed:
            raise PolicyConfigError(f"{path}: unknown key(s) {sorted(set(value) - allowed)}")
        return value

    def strings(value: Any, path: str) -> list[str]:
        if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
            raise PolicyConfigError(f"{path}: expected a list of non-empty strings")
        return value

    data = mapping(raw, "service config", {"clients", "default_tier", "tool_tiers", "context_keys", "people", "roles"})
    clients: dict[str, ServiceClient] = {}
    for name, spec in mapping(data.get("clients"), "clients").items():
        path = f"clients.{name}"
        spec = mapping(spec, path, {"token_sha256", "agents", "agent_prefix", "attributes", "may_delegate",
                                    "requests_per_minute"})
        if "token_sha256" not in spec:
            raise PolicyConfigError(f"{path}: missing required key 'token_sha256'")
        for key in ("agents", "attributes"):
            strings(spec.get(key, []), f"{path}.{key}")
        try:
            clients[name] = ServiceClient(**spec)
        except ValueError as exc:
            raise PolicyConfigError(f"{path}: {exc}") from exc
    if not clients:
        raise PolicyConfigError("clients: at least one client is required")
    if len({c.token_sha256 for c in clients.values()}) != len(clients):
        raise PolicyConfigError("clients: two clients share a token_sha256")
    try:
        people = read_people(mapping(data.get("people", {}), "people"), mapping(data.get("roles", {}), "roles"))
    except ValueError as exc:
        raise PolicyConfigError(str(exc)) from exc
    default_tier = data.get("default_tier")
    if not isinstance(default_tier, str) or not default_tier:
        raise PolicyConfigError("default_tier: required — the risk tier of any tool not in tool_tiers")
    tool_tiers = mapping(data.get("tool_tiers", {}), "tool_tiers")
    for tool, tier in tool_tiers.items():
        if not isinstance(tier, str) or not tier:
            raise PolicyConfigError(f"tool_tiers.{tool}: expected a tier name")
    return {
        "clients": clients,
        "default_tier": default_tier,
        "tool_tiers": tool_tiers,
        "context_keys": strings(data.get("context_keys", []), "context_keys"),
        "people": people,
    }


class _NoToolPolicy(ToolPolicy):
    def evaluate(self, request: Any) -> ToolDecision:
        return ToolDecision("deny", "no tool_policy configured")


class _NoModelPolicy(ModelPolicy):
    def resolve(self, request: Any) -> ModelDecision:
        return ModelDecision("deny", None, "no model_policy configured")


class _Refused(Exception):
    """A request that gets no decision. The message is fixed text: it goes
    back to the caller, so it never quotes what the caller sent."""

    def __init__(self, status: int, error: str) -> None:
        self.status = status
        self.error = error
        super().__init__(error)


# ---- request parsing -------------------------------------------------------


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _finite(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def _check(value: Any, left: int) -> None:
    """Bound the nesting, and refuse lone surrogates: they survive `json.loads`
    but can't be encoded, so they'd fail later, inside the audit write."""
    if left < 0:
        raise ValueError("nested too deeply")
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, dict):
        for key, item in value.items():
            _check(key, left)
            _check(item, left - 1)
    elif isinstance(value, list):
        for item in value:
            _check(item, left - 1)


def parse_json(data: bytes, max_depth: int = MAX_DEPTH) -> Any:
    """`data` as JSON with one possible reading, or ValueError: UTF-8 only, no
    repeated keys (two parsers could disagree), no NaN, bounded nesting."""
    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=_unique_keys, parse_float=_finite, parse_constant=_finite
        )
        _check(value, max_depth)
    except RecursionError:
        raise ValueError("nested too deeply") from None
    return value


def _parse(body: bytes) -> dict[str, Any]:
    try:
        data = parse_json(body)
    except ValueError:
        raise _Refused(400, "body is not strict JSON") from None
    if not isinstance(data, dict):
        raise _Refused(400, "body must be a JSON object")
    return data


def _name(value: Any, what: str) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= 256 or not value.isprintable():
        raise _Refused(400, f"{what} must be a printable string of 1-256 characters")
    return value


def _count(value: Any, what: str) -> int:
    # Negative counts would pay a budget back.
    if type(value) is not int or not 0 <= value <= _MAX_TOKENS:
        raise _Refused(400, f"{what} must be a non-negative integer")
    return value


def _report(data: dict[str, Any]) -> tuple[bool, Optional[float], Optional[str]]:
    success, latency, error = data.get("success"), data.get("latency_ms"), data.get("error")
    if not isinstance(success, bool):
        raise _Refused(400, "success must be true or false")
    if latency is not None and (type(latency) not in (int, float) or not 0 <= latency <= 1e12):
        raise _Refused(400, "latency_ms must be a non-negative number")
    # A category or exception type name. Free text would put content in the audit trail.
    if error is not None and not (isinstance(error, str) and _LABEL.fullmatch(error)):
        raise _Refused(400, "error must be a short type name such as 'TimeoutError', not a message")
    return success, latency, error


@contextlib.contextmanager
def _run(run_id: Any) -> Iterator[None]:
    if run_id is not None and not (isinstance(run_id, str) and _LABEL.fullmatch(run_id)):
        raise _Refused(400, "run_id must be 1-128 characters of A-Z a-z 0-9 _ . : -")
    tokens = _RUN_ID.set(run_id), _PARENT_RUN_ID.set(None)
    try:
        yield
    finally:
        _RUN_ID.reset(tokens[0])
        _PARENT_RUN_ID.reset(tokens[1])


class _Rate:
    """A token bucket: `per_minute` on average, with bursts of up to ten seconds' worth."""

    def __init__(self, per_minute: int) -> None:
        self._rate = per_minute / 60
        self._most = max(1.0, per_minute / 6)
        self._left = self._most
        self._at = time.monotonic()
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            now = time.monotonic()
            self._left = min(self._most, self._left + (now - self._at) * self._rate)
            self._at = now
            if self._left < 1:
                return False
            self._left -= 1
            return True


PERSON_REQUESTS_PER_MINUTE = 120
# Only new questions. Refusing a report would lose the record of something that already happened.
_LIMITED = ("/v1/tools/authorize", "/v1/models/resolve", "/v1/approvals/list", "/v1/approvals/decide")


class DecisionService:
    """See the module docstring. `handle()` is the whole protocol, independent
    of any transport; `serve()` puts it on a socket.

    `approval_handler` should be a non-blocking `QueuedApprovalHandler`; without
    one, a call that needs approval is denied. A surface the policy file doesn't
    configure is denied, not left open.
    """

    def __init__(
        self,
        policies: LoadedPolicies,
        clients: Mapping[str, ServiceClient],
        audit_sink: AuditSink,
        approval_handler: Optional[ApprovalHandler] = None,
        *,
        default_tier: str,
        tool_tiers: Optional[Mapping[str, str]] = None,
        context_keys: "tuple[str, ...] | list[str]" = (),
        people: Optional[Mapping[str, Person]] = None,
    ) -> None:
        if isinstance(approval_handler, (CLIApprovalHandler, DeferToHostApprovalHandler)):
            raise ValueError("a server has no terminal or host to ask — use a QueuedApprovalHandler, or none")
        self._clients = dict(clients)
        self._people = dict(people or {})
        digests = [c.token_sha256 for c in (*self._clients.values(), *self._people.values())]
        if len(set(digests)) != len(digests):
            raise ValueError("every client and every person needs a token of their own")
        self._queue = getattr(approval_handler, "queue", None)
        if self._people and self._queue is None:
            raise ValueError("people can only approve with an approval queue (--approvals)")
        self._rates: dict[str, _Rate] = {
            c.token_sha256: _Rate(c.requests_per_minute) for c in self._clients.values() if c.requests_per_minute}
        self._rates.update({p.token_sha256: _Rate(PERSON_REQUESTS_PER_MINUTE) for p in self._people.values()})
        self._default_tier = default_tier
        self._tool_tiers = dict(tool_tiers or {})
        self._context_keys = frozenset(context_keys)
        self._audit_sink = audit_sink
        self._approvals = approval_handler if approval_handler is not None else AutoApprove(False)
        self._tool_policy = policies.tool_policy if policies.tool_policy is not None else _NoToolPolicy()
        self._version = policies.version
        self._models = ModelGuard(
            policies.model_policy if policies.model_policy is not None else _NoModelPolicy(),
            audit_sink,
            policy_version=policies.version,
        )
        common = {"principal", "on_behalf_of", "run_id"}
        report = {"success", "latency_ms", "error"}
        self._routes = {
            "/v1/tools/authorize": (self._authorize, common | {"tool", "arguments", "context"}),
            "/v1/tools/result": (self._tool_result, common | {"tool", "arguments", "context", "result"}),
            "/v1/tools/outcome": (self._tool_outcome, common | report | {"tool", "arguments", "context"}),
            "/v1/models/resolve": (self._resolve, common | {"logical_name", "context"}),
            "/v1/models/usage": (self._usage, common | {"model", "prompt_tokens", "completion_tokens"}),
            "/v1/models/outcome": (self._model_outcome, common | report | {"model"}),
        }
        self._people_routes = {
            "/v1/approvals/list": (self._list_approvals, set()),
            "/v1/approvals/decide": (self._decide, {"approval_id", "decision", "note"}),
        } if self._people else {}

    # ---- protocol ----------------------------------------------------------

    def _admit(self, method: str, path: str, headers: Mapping[str, str]) -> "ServiceClient | Person | None":
        """Everything that can be refused before reading a body: route,
        browser origin, token. None for the unauthenticated health check."""
        headers = {key.lower(): value for key, value in headers.items()}
        expected = "GET" if path == "/healthz" else "POST" if path in self._routes or path in self._people_routes else None
        if expected is None:
            raise _Refused(404, "not found")
        if method != expected:
            raise _Refused(405, "method not allowed")
        # Browsers always send Origin on a cross-site or DNS-rebound POST; no
        # legitimate client of this service is a web page.
        if "origin" in headers:
            raise _Refused(403, "browser requests are not accepted")
        if path == "/healthz":
            return None
        scheme, _, token = headers.get("authorization", "").partition(" ")
        digest = hashlib.sha256(token.strip().encode("utf-8", "surrogateescape")).hexdigest()
        found: "ServiceClient | Person | None" = None
        # Every one is compared, so timing doesn't say which one matched.
        for known in (*self._clients.values(), *self._people.values()):
            if hmac.compare_digest(digest, known.token_sha256):
                found = known
        if found is None or scheme.lower() != "bearer" or not token.strip():
            raise _Refused(401, "missing or unknown bearer token")
        if isinstance(found, Person) != (path in self._people_routes):
            raise _Refused(403, "this token is not for that")
        return found

    def handle(self, method: str, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, dict[str, Any]]:
        try:
            client = self._admit(method, path, headers)
            if client is None:
                return 200, {"status": "ok"}
            if len(body) > MAX_BODY_BYTES:
                raise _Refused(413, "body too large")
            data = _parse(body)
            route, fields = (self._people_routes if isinstance(client, Person) else self._routes)[path]
            if set(data) - fields:
                raise _Refused(400, f"unknown field; this endpoint takes {', '.join(sorted(fields)) or 'none'}")
            rate = self._rates.get(client.token_sha256) if path in _LIMITED else None
            if rate is not None and not rate.take():
                raise _Refused(429, "too many requests this minute")
            if isinstance(client, Person):
                return 200, route(client, data)
            principal = self._principal(client, data)
            with _run(data.get("run_id")):
                return 200, route(principal, data)
        except _Refused as refused:
            return refused.status, {"error": refused.error}
        except Exception as exc:
            _log.error("decision service: %s while handling %s", type(exc).__name__, path)
            return 500, {"error": "internal"}

    def _principal(self, client: ServiceClient, data: dict[str, Any]) -> Principal:
        principal_id = _name(data.get("principal"), "principal")
        if not client.may_act_as(principal_id):
            raise _Refused(403, "this client may not act as that principal")
        subjects = data.get("on_behalf_of", [])
        if not isinstance(subjects, list) or len(subjects) > 8:
            raise _Refused(400, "on_behalf_of must be a list of at most 8 ids, nearest first")
        if subjects and not client.may_delegate:
            raise _Refused(403, "this client may not act on behalf of others")
        chain: Optional[Principal] = None
        for subject in reversed(subjects):
            chain = Principal(_name(subject, "on_behalf_of id"), on_behalf_of=chain)
        return Principal(principal_id, client.attributes, chain)

    def _context(self, data: dict[str, Any], builtin: tuple[str, ...] = ()) -> dict[str, Any]:
        context = data.get("context", {})
        if not isinstance(context, dict) or set(context) - self._context_keys - set(builtin):
            raise _Refused(400, "context may only hold the keys the service declares")
        for key, value in context.items():
            if key in ("estimated_prompt_tokens", "max_output_tokens"):
                _count(value, key)
            elif not isinstance(value, (str, int, float)) or (isinstance(value, str) and len(value) > 256):
                raise _Refused(400, "context values must be short strings, numbers or booleans")
        return context

    # ---- endpoints ---------------------------------------------------------

    def _tool(self, data: dict[str, Any]) -> tuple[ToolGuard, dict[str, Any], str, dict[str, Any]]:
        name = _name(data.get("tool"), "tool")
        arguments = data.get("arguments", {})
        if not isinstance(arguments, dict):
            raise _Refused(400, "arguments must be an object")
        guard = ToolGuard(
            policy=self._tool_policy, audit_sink=self._audit_sink, approval_handler=self._approvals,
            tool_name=name, audit_outcomes=True, policy_version=self._version,
        )
        return guard, arguments, self._tool_tiers.get(name, self._default_tier), self._context(data)

    def _authorize(self, principal: Principal, data: dict[str, Any]) -> dict[str, Any]:
        if "arguments" not in data:
            raise _Refused(400, "arguments is required")
        guard, arguments, tier, context = self._tool(data)
        try:
            decision = guard.authorize(principal, arguments, risk_tier=tier, context=context)
        except ApprovalPending as pending:
            return {"decision": "pending", "reason": pending.reason, "approval_id": pending.approval_id}
        except ToolCallDenied as denied:
            return {"decision": "deny", "reason": denied.reason}
        return {"decision": "allow", "reason": decision.reason}

    def _tool_result(self, principal: Principal, data: dict[str, Any]) -> dict[str, Any]:
        if "arguments" not in data or "result" not in data:
            raise _Refused(400, "arguments and result are required")
        guard, arguments, tier, context = self._tool(data)
        try:
            result = guard.inspect_result(principal, arguments, data["result"], risk_tier=tier, context=context)
        except ToolResultBlocked as blocked:
            return {"decision": "deny", "reason": blocked.reason}
        return {"decision": "allow", "result": result}

    def _tool_outcome(self, principal: Principal, data: dict[str, Any]) -> dict[str, Any]:
        success, latency, error = _report(data)
        guard, arguments, tier, context = self._tool(data)
        guard.record_outcome(principal, arguments, success, latency, error, risk_tier=tier, context=context)
        return {"recorded": True}

    def _resolve(self, principal: Principal, data: dict[str, Any]) -> dict[str, Any]:
        logical_name = _name(data.get("logical_name"), "logical_name")
        context = self._context(data, _MODEL_CONTEXT)
        try:
            model = self._models.resolve(principal, logical_name, context)
        except ModelCallDenied as denied:
            return {"decision": "deny", "reason": denied.reason, "fallbacks": []}
        try:
            fallbacks = self._models.fallback_chain(principal, logical_name, context)
        except Exception as exc:
            _log.warning("no fallbacks for %s: policy error (%s)", logical_name, type(exc).__name__)
            fallbacks = []
        return {"decision": "allow", "model": model, "reason": "allowed by model policy", "fallbacks": fallbacks}

    def _usage(self, principal: Principal, data: dict[str, Any]) -> dict[str, Any]:
        self._models.record_usage(
            principal,
            _name(data.get("model"), "model"),
            _count(data.get("prompt_tokens"), "prompt_tokens"),
            _count(data.get("completion_tokens"), "completion_tokens"),
        )
        return {"recorded": True}

    def _model_outcome(self, principal: Principal, data: dict[str, Any]) -> dict[str, Any]:
        success, latency, error = _report(data)
        self._models.record_outcome(principal, _name(data.get("model"), "model"), success, latency, error)
        return {"recorded": True}

    # ---- people ------------------------------------------------------------

    def _list_approvals(self, person: Person, data: dict[str, Any]) -> dict[str, Any]:
        return {"approvals": [
            {"approval_id": x.id, "tool": x.tool_name, "principal": x.principal_id, "on_behalf_of": x.on_behalf_of,
             "risk_tier": x.risk_tier, "arguments": x.redacted_arguments, "reason": x.reason,
             "created_at": x.created_at, "expires_at": x.expires_at, "may_decide": person.may_approve(x.tool_name)}
            for x in self._queue.pending() if person.may_view(x.tool_name)][:MAX_LISTED]}

    def _decide(self, person: Person, data: dict[str, Any]) -> dict[str, Any]:
        approval_id = _name(data.get("approval_id"), "approval_id")
        decision, note = data.get("decision"), data.get("note")
        if decision not in ("approve", "decline"):
            raise _Refused(400, "decision must be approve or decline")
        if note is not None:
            _name(note, "note")
        try:
            asked = self._queue.get(approval_id)
        except KeyError:
            asked = None
        if asked is None or not person.may_view(asked.tool_name):
            raise _Refused(404, "there is no such approval for you")
        if not person.may_approve(asked.tool_name):
            _log.warning("decision service: %r tried to decide %s without a role for it", person.name, asked.tool_name)
            raise _Refused(403, "none of your roles may decide this tool")
        try:
            decide = self._queue.approve if decision == "approve" else self._queue.decline
            done = decide(approval_id, approver=person.name, note=note)
        except ValueError as exc:
            if str(exc).startswith("self-approval"):
                raise _Refused(403, "you can't approve a call made for you") from None
            raise _Refused(409, "already decided or expired") from None
        return {"approval_id": done.id, "status": done.status}

    # ---- transport ---------------------------------------------------------

    def serve(self, host: str = "127.0.0.1", port: int = 8787, allow_remote: bool = False) -> ThreadingHTTPServer:
        """A bound HTTP server for this service; call `serve_forever()` on it,
        then `shutdown()` and `server_close()`. `port=0` picks a free port
        (read `server_address`). Refuses a non-loopback `host` unless
        `allow_remote`, because tokens and arguments travel in the clear."""
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM) if host else []
        loopback = bool(addresses) and all(ipaddress.ip_address(a[4][0]).is_loopback for a in addresses)
        if not loopback and not allow_remote:
            raise ValueError(
                f"refusing to serve plain HTTP on non-loopback address {host!r} — put a TLS proxy in front, "
                "or pass allow_remote=True (--allow-remote) if the network is already private"
            )
        family = addresses[0][0] if addresses else socket.AF_INET
        return _Server(self, family, (host, port))


class _Server(ThreadingHTTPServer):
    daemon_threads = False  # server_close() waits for requests in flight
    request_queue_size = MAX_PENDING

    def __init__(self, service: DecisionService, family: int, address: tuple[str, int]) -> None:
        self.service = service
        self.address_family = family
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        # A backstop on threads: closed connections take a moment to let go of theirs.
        self._thread_budget = threading.BoundedSemaphore(MAX_CONNECTIONS + MAX_PENDING + 16)
        self._pending: dict[Any, str] = {}  # unauthenticated socket -> address, oldest first
        self._authenticated: set[Any] = set()
        self._lock = threading.Lock()
        self.closing = False
        super().__init__(address, _Handler)

    def shutdown(self) -> None:
        self.closing = True  # or a busy client would keep its connection, and server_close() would wait for it
        super().shutdown()

    def server_close(self) -> None:
        self.closing = True
        super().server_close()

    def server_bind(self) -> None:
        TCPServer.server_bind(self)  # skips HTTPServer's reverse DNS lookup

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._thread_budget.acquire(timeout=1):
            self.shutdown_request(request)
            return
        self._admit_pending(request, client_address[0])
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release(request)
            raise

    def _admit_pending(self, request: Any, address: str) -> None:
        with self._lock:
            same = [other for other, where in self._pending.items() if where == address]
            oldest = None
            if len(same) >= MAX_PENDING_PER_ADDRESS:
                oldest = same[0]
            elif len(self._pending) >= MAX_PENDING:
                oldest = next(iter(self._pending))
            if oldest is not None:
                del self._pending[oldest]
            self._pending[request] = address
        if oldest is not None:
            with contextlib.suppress(OSError):
                oldest.shutdown(socket.SHUT_RDWR)  # wakes its thread, which then finishes

    def authenticate(self, request: Any) -> bool:
        """Move a connection out of the unauthenticated budget. False when every slot is busy."""
        if not self._slots.acquire(blocking=False):
            return False
        with self._lock:
            self._pending.pop(request, None)
            self._authenticated.add(request)
        return True

    def rest(self, request: Any, address: str) -> None:
        """Move an answered connection back to the unauthenticated budget until its next request."""
        with self._lock:
            self._authenticated.discard(request)
        self._slots.release()
        self._admit_pending(request, address)

    def _release(self, request: Any) -> None:
        with self._lock:
            self._pending.pop(request, None)
            held = request in self._authenticated
            self._authenticated.discard(request)
        if held:
            self._slots.release()
        self._thread_budget.release()

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(request)

    def handle_error(self, request: Any, client_address: Any) -> None:
        # The default prints a traceback, which can quote request data.
        _log.debug("decision service: connection dropped")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # see "Reused connections" above: closing is the default in _reply
    # A reply is two writes; with Nagle's algorithm the second can wait for the client's delayed acknowledgement.
    disable_nagle_algorithm = True
    server_version = "marshal"
    sys_version = ""
    server: _Server

    def setup(self) -> None:
        self.timeout = REQUEST_TIMEOUT_SECONDS
        super().setup()
        self._started = time.monotonic()
        self._arm(min(HEADER_TIMEOUT_SECONDS, REQUEST_TIMEOUT_SECONDS))

    def _arm(self, seconds: float) -> None:
        self._deadline = threading.Timer(max(seconds, 0.0), self._hang_up)
        self._deadline.daemon = True
        self._deadline.start()

    def parse_request(self) -> bool:
        # The stdlib's header parser forgives a lot, so the lines are checked as they arrived.
        lines = [self.raw_requestline]
        source = self.rfile

        class Recorder:
            def readline(self, limit: int = -1) -> bytes:
                lines.append(source.readline(limit))
                return lines[-1]

        self.rfile = Recorder()  # type: ignore[assignment]
        try:
            parsed = super().parse_request()
        finally:
            self.rfile = source
        self._strict = bool(
            parsed and _REQUEST_LINE.fullmatch(lines[0]) and lines[-1] == b"\r\n"
            and all(_HEADER_LINE.fullmatch(line) for line in lines[1:-1])
        )
        return parsed

    def handle_expect_100(self) -> bool:
        return True  # never invite a body before the token has been checked

    def _nothing_left_over(self) -> bool:
        """Whether the client has sent nothing beyond the request just read."""
        try:
            self.connection.settimeout(0)
            try:
                return not self.rfile.peek(1)
            finally:
                self.connection.settimeout(self.timeout)
        except OSError:
            return False

    def _hang_up(self) -> None:
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)

    def finish(self) -> None:
        self._deadline.cancel()
        super().finish()

    def log_message(self, format: str, *args: Any) -> None:
        pass  # request lines and errors can carry content and tokens

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        # The stdlib's own refusals (bad request line, unknown method): same
        # JSON shape, and without its habit of echoing the request.
        self._reply(405 if code == 501 else code, {"error": "bad request"})

    def _reply(self, status: int, body: dict[str, Any], keep: bool = False) -> None:
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if keep:
            self.send_header("Keep-Alive", f"timeout={int(HEADER_TIMEOUT_SECONDS)}")
        else:
            self.send_header("Connection", "close")  # also sets close_connection
        self.close_connection = not keep
        self.end_headers()
        self.wfile.write(payload)

    def _read_body(self) -> bytes:
        if self.headers.get_all("Transfer-Encoding"):
            raise _Refused(400, "Transfer-Encoding is not accepted; send Content-Length")
        lengths = self.headers.get_all("Content-Length") or []
        if not lengths:
            raise _Refused(411, "Content-Length is required")
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,18}", lengths[0].strip()):
            raise _Refused(400, "invalid Content-Length")
        length = int(lengths[0])
        if length > MAX_BODY_BYTES:
            raise _Refused(413, "body too large")
        body = self.rfile.read(length)
        if len(body) != length:
            raise _Refused(400, "body shorter than Content-Length")
        return body

    def do_GET(self) -> None:
        self._serve()

    def do_POST(self) -> None:
        self._serve()

    def _serve(self) -> None:
        headers = dict(self.headers.items())
        try:
            # Two of either and a proxy in front might believe the other one.
            if any(len(self.headers.get_all(n) or []) > 1 for n in ("Authorization", "Origin")):
                raise _Refused(400, "repeated header")
            client = self.server.service._admit(self.command, self.path, headers)
            if client is not None:
                if not self.server.authenticate(self.connection):
                    raise _Refused(503, "too many requests in progress")
                # The token is good: the body gets what is left of the whole deadline.
                self._deadline.cancel()
                self._arm(REQUEST_TIMEOUT_SECONDS - (time.monotonic() - self._started))
            body = self._read_body() if self.command == "POST" else b""
        except _Refused as refused:
            self._reply(refused.status, {"error": refused.error})
            self._discard()
            return
        self._deadline.cancel()
        status, answer = self.server.service.handle(self.command, self.path, headers, body)
        keep = (
            status == 200 and client is not None and self._strict and not self.close_connection
            and not self.server.closing and self._nothing_left_over()
        )
        self._reply(status, answer, keep)
        if keep:
            self.server.rest(self.connection, self.client_address[0])
            self._started = time.monotonic()
            self._arm(min(HEADER_TIMEOUT_SECONDS, REQUEST_TIMEOUT_SECONDS))

    def _discard(self) -> None:
        """Closing with unread input resets the connection, and the client
        loses the refusal it was just sent. Drain a bounded amount first;
        the deadline still applies."""
        with contextlib.suppress(OSError):
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(1)
            stop = time.monotonic() + 1
            left = 4 * MAX_BODY_BYTES
            while left > 0 and time.monotonic() < stop:
                chunk = self.connection.recv(65536)
                if not chunk:
                    break
                left -= len(chunk)
