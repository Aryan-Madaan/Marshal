"""An MCP server that stands in front of the real one.

    agent  <-- stdio -->  marshal-ai gateway mcp  <-- stdio -->  the real server

`McpRelay` is the protocol: it takes one message from either side and decides
what, if anything, reaches the other. `run_stdio` owns the processes, pipes
and signals.

Both directions are allowlists (protocol revisions 2025-11-25 and 2026-07-28):

* `tools/call` is decided by the project's tool policy; its result is inspected.
* `resources/read` and `prompts/get` are decided as the tools
  `mcp:read_resource` and `mcp:get_prompt`.
* What a server asks of the client (`sampling/createMessage`,
  `elicitation/create`), as a request or inside an `input_required` result, is
  decided as `mcp:sampling` and `mcp:elicitation`.
* Tasks are refused: their results would arrive outside the call that was
  checked. Batches, unknown methods, unknown or reused ids and anything that is
  not strict JSON are refused or dropped.
"""

from __future__ import annotations

import collections
import contextlib
import hashlib
import logging
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from marshal_ai._terminal import _terminal_safe
from marshal_ai.gateway._common import Governance, encode_json, parse_json, strings_in
from marshal_ai.mcp import MCPToolDefinitionEntry, MCPToolPins, PinCheck, _blocked_reason, _DefinitionGate
from marshal_ai.sensitive import SensitiveDataScanner
from marshal_ai.tools import ApprovalHandler, ApprovalPending, ToolCallDenied, ToolGuard, ToolResultBlocked

__all__ = ["McpRelay", "run_stdio"]

_log = logging.getLogger("marshal_ai")

MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_IN_FLIGHT = 512
MAX_TOOLS = 2000
_QUEUE_BYTES = 64 * 1024 * 1024
_MAX_STDERR_LINE = 4096

_PARSE_ERROR, _INVALID_REQUEST, _NO_METHOD, _INVALID_PARAMS, _INTERNAL = -32700, -32600, -32601, -32602, -32603
_REFUSED = -31000  # outside the range JSON-RPC and MCP reserve

_TOOL_NAME = re.compile(r"[A-Za-z0-9_.:/-]{1,128}")
_MODERN_META = "io.modelcontextprotocol/protocolVersion"
_CAPABILITIES_META = "io.modelcontextprotocol/clientCapabilities"
_TASKS_EXTENSION = "io.modelcontextprotocol/tasks"

_RELAYED_REQUESTS = frozenset({
    "initialize", "server/discover", "ping", "logging/setLevel", "completion/complete",
    "tools/list", "resources/list", "resources/templates/list", "resources/subscribe",
    "resources/unsubscribe", "prompts/list", "subscriptions/listen",
})
# Nothing here runs anything or hands data to the model, so a stopped agent may still connect.
_ALLOWED_WHILE_STOPPED = frozenset({"initialize", "server/discover", "ping", "tools/list"})
# request method -> the pseudo tool the policy decides it as
_DECIDED_AS = {"resources/read": "mcp:read_resource", "prompts/get": "mcp:get_prompt"}
_ASKS_CLIENT = {"sampling/createMessage": "mcp:sampling", "elicitation/create": "mcp:elicitation"}
_FROM_SERVER_RELAYED = frozenset({
    "notifications/tools/list_changed", "notifications/resources/list_changed",
    "notifications/resources/updated", "notifications/prompts/list_changed",
    "notifications/subscriptions/acknowledged", "notifications/elicitation/complete",
})
# The fields of a tool definition a client is given; the model-visible ones are pinned.
_TOOL_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations", "icons", "_meta")
_BLOCK_TYPES = frozenset({"text", "image", "audio", "resource", "resource_link"})

Send = Callable[[bytes], None]


def _key(value: Any) -> Optional["tuple[str, Any]"]:
    """A request id usable as a dictionary key that keeps 1 and "1" apart."""
    if isinstance(value, str) and len(value) <= 256:
        return ("s", value)
    if type(value) is int and -(2**63) <= value < 2**63:
        return ("i", value)
    return None


def _without_tasks(capabilities: Any) -> Any:
    if not isinstance(capabilities, dict):
        return capabilities
    kept = {k: v for k, v in capabilities.items() if k != "tasks"}
    extensions = kept.get("extensions")
    if isinstance(extensions, dict):
        kept["extensions"] = {k: v for k, v in extensions.items() if k != _TASKS_EXTENSION}
    return kept


def _protocol_meta(meta: Any) -> dict[str, Any]:
    """Only the protocol's own `_meta` keys of a result: the rest is not
    inspected, so it is not passed on."""
    if not isinstance(meta, dict):
        return {}
    return {k: v for k, v in meta.items() if k.startswith("io.modelcontextprotocol/")}


@dataclass
class _Pending:
    """A client request the server has and has not answered."""

    method: str
    modern: bool
    progress: Optional["tuple[str, Any]"] = None
    guard: Optional[ToolGuard] = None
    tool: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    context: dict[str, Any] = field(default_factory=dict)
    first_page: bool = True
    started: float = field(default_factory=time.monotonic)


class McpRelay:
    """One client connected to one server. `from_client` is called by one
    thread and `from_server` by one other, each with one message, in order;
    `to_client` and `to_server` receive whole encoded messages."""

    def __init__(
        self, governance: Governance, name: str, to_client: Send, to_server: Send, pins: MCPToolPins,
        approvals: Optional[ApprovalHandler] = None, notice: Callable[[str], None] = lambda line: None,
    ) -> None:
        self._governance = governance
        self._name = name
        self._to_client = to_client
        self._to_server = to_server
        self._pins = pins
        self._approvals = approvals
        self._context = {**governance.context, "mcp_server": name}
        self._notice = notice
        self._scanner = SensitiveDataScanner()
        self._lock = threading.Lock()
        self._pending: dict[tuple[str, Any], _Pending] = {}
        self._cancelled: "collections.OrderedDict[tuple[str, Any], None]" = collections.OrderedDict()
        self._asked: dict[tuple[str, Any], str] = {}  # the server's requests the client has
        # tool name -> why it is blocked (None: allowed to be offered), from this session's listings
        self._tools: dict[str, Optional[str]] = {}
        self._annotations: dict[str, dict[str, Any]] = {}
        self._listing: set[str] = set()

    # ---- sending -----------------------------------------------------------

    def _send_client(self, message: dict[str, Any]) -> None:
        self._to_client(encode_json(message))

    def _error(self, send: Send, request_id: Any, code: int, text: str) -> None:
        send(encode_json({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": f"Marshal: {text}"}}))

    def _refuse(self, request_id: Any, code: int, what: Any, reason: str) -> None:
        self._governance.record(f"mcp:{self._name}", "refused", what, reason)
        self._error(self._to_client, request_id, code, reason)

    def _drop(self, what: Any, reason: str) -> None:
        self._governance.record(f"mcp:{self._name}", "dropped", what, reason)

    def _blocked(self, request_id: Any, method: str, modern: bool, text: str) -> None:
        """A decision, said the way the method says no: a tool error the model
        can read for `tools/call`, a JSON-RPC error for the rest."""
        if method != "tools/call":
            self._error(self._to_client, request_id, _REFUSED, text)
            return
        result: dict[str, Any] = {"content": [{"type": "text", "text": f"Marshal: {text}"}], "isError": True}
        if modern:
            result["resultType"] = "complete"
        self._send_client({"jsonrpc": "2.0", "id": request_id, "result": result})

    def fail_pending(self, reason: str) -> None:
        """The server is gone: answer everything it still owed."""
        with self._lock:
            pending, self._pending = self._pending, {}
        for (_, request_id) in pending:
            self._error(self._to_client, request_id, _INTERNAL, reason)

    @property
    def waiting(self) -> int:
        with self._lock:
            return sum(1 for p in self._pending.values() if p.method != "subscriptions/listen")

    # ---- from the client ---------------------------------------------------

    def from_client(self, data: bytes) -> None:
        try:
            message = parse_json(data)
        except ValueError:
            self._refuse(None, _PARSE_ERROR, "parse", "the message is not strict JSON")
            return
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            # Includes batches, which the protocol removed: one message, one decision.
            self._refuse(None, _INVALID_REQUEST, "batch" if isinstance(message, list) else "shape",
                         "send one JSON-RPC 2.0 message per line; batches are not accepted")
            return
        if "method" not in message:
            self._client_answer(message)
            return
        method, params = message["method"], message.get("params", {})
        if not isinstance(method, str) or not isinstance(params, dict) or "result" in message or "error" in message:
            self._refuse(None, _INVALID_REQUEST, method, "malformed message")
            return
        if "id" not in message:
            self._client_notification(method, params, message)
            return
        key = _key(message["id"])
        if key is None:
            self._refuse(None, _INVALID_REQUEST, method, "a request id must be a string or an integer")
            return
        with self._lock:
            reused = key in self._pending or key in self._cancelled
            full = len(self._pending) >= MAX_IN_FLIGHT
        if reused:
            # Not answered under that id: the client would take it for the first request's answer.
            self._refuse(None, _INVALID_REQUEST, method, "request id already in use")
            return
        if full:
            self._refuse(message["id"], _REFUSED, method, "too many requests in progress")
            return
        try:
            self._client_request(method, params, message["id"], key)
        except Exception as exc:  # fail closed: whatever went wrong, nothing was forwarded
            with self._lock:
                self._pending.pop(key, None)
            _log.error("mcp gateway: %s while handling a request", type(exc).__name__)
            self._refuse(message["id"], _INTERNAL, method, f"could not check this request ({type(exc).__name__})")

    def _client_request(self, method: str, params: dict[str, Any], request_id: Any, key: "tuple[str, Any]") -> None:
        meta = params.get("_meta")
        meta = meta if isinstance(meta, dict) else {}
        pending = _Pending(method, _MODERN_META in meta, progress=_key(meta.get("progressToken")))
        if _CAPABILITIES_META in meta:
            params["_meta"] = {**meta, _CAPABILITIES_META: _without_tasks(meta[_CAPABILITIES_META])}
        if method == "tools/call":
            self._tool_call(params, request_id, key, pending)
            return
        if method in _DECIDED_AS:
            self._read(method, params, request_id, key, pending)
            return
        if method not in _RELAYED_REQUESTS:
            self._refuse(request_id, _NO_METHOD, method, "method not supported through this gateway")
            return
        if method not in _ALLOWED_WHILE_STOPPED:
            reason = self._governance.stopped(method)
            if reason is not None:
                self._refuse(request_id, _REFUSED, method, reason)
                return
        if method == "initialize":
            params["capabilities"] = _without_tasks(params.get("capabilities", {}))
        pending.first_page = "cursor" not in params
        self._forward(key, pending, {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})

    def _forward(self, key: "tuple[str, Any]", pending: _Pending, message: dict[str, Any], data: bytes = b"") -> None:
        with self._lock:
            self._pending[key] = pending
        self._to_server(data or encode_json(message))

    def _tool_call(self, params: dict[str, Any], request_id: Any, key: "tuple[str, Any]", pending: _Pending) -> None:
        name, arguments = params.get("name"), params.get("arguments", {})
        if (set(params) - {"name", "arguments", "_meta", "inputResponses", "requestState"}
                or not isinstance(name, str) or not _TOOL_NAME.fullmatch(name) or name.startswith("mcp:")
                or not isinstance(arguments, dict)):
            self._refuse(request_id, _INVALID_PARAMS, "tools/call", "malformed tool call, or a tool name that "
                         "is not plain letters, digits and _ . : / -")
            return
        blocked = self._tool_blocked(name)
        context = {**self._context, "mcp_annotations": self._annotations.get(name, {})}
        self._decide(name, arguments, context, params, request_id, key, pending, blocked)

    def _tool_blocked(self, name: str) -> Optional[str]:
        if name not in self._governance.risk_tiers:
            return "this tool is not listed under 'tools' in marshal.yaml"
        if name in self._tools:
            return self._tools[name]
        # Not listed in this session. A client that kept an earlier listing is
        # fine if this tool's definition was pinned then; anything else is not.
        if name in self._pins.pins().get(self._name, {}):
            return None
        return "this server has not offered this tool in a tool listing"

    def _read(self, method: str, params: dict[str, Any], request_id: Any, key: "tuple[str, Any]",
              pending: _Pending) -> None:
        wanted = "uri" if method == "resources/read" else "name"
        extra = {"arguments"} if method == "prompts/get" else set()
        value, arguments = params.get(wanted), params.get("arguments", {})
        if (set(params) - {wanted, "_meta", "inputResponses", "requestState"} - extra
                or not isinstance(value, str) or not isinstance(arguments, dict)):
            self._refuse(request_id, _INVALID_PARAMS, method, "malformed request")
            return
        seen = {wanted: value, **({"arguments": arguments} if extra else {})}
        self._decide(_DECIDED_AS[method], seen, self._context, params, request_id, key, pending, None)

    def _decide(self, tool: str, arguments: dict[str, Any], context: dict[str, Any], params: dict[str, Any],
                request_id: Any, key: "tuple[str, Any]", pending: _Pending, blocked: Optional[str]) -> None:
        # Encoded before any policy sees it: what is sent cannot be changed by evaluating it.
        data = encode_json({"jsonrpc": "2.0", "id": request_id, "method": pending.method, "params": params})
        policy = _DefinitionGate(self._governance.tool_policy, blocked) if blocked is not None else None
        guard = self._governance.tool_guard(tool, self._name, self._approvals, policy)
        try:
            guard.authorize(self._governance.principal, arguments,
                            risk_tier=self._governance.tier(tool), context=context)
        except ApprovalPending as waiting:
            self._notice(f"approval {waiting.approval_id} is waiting for a person: {tool}")
            self._blocked(request_id, pending.method, pending.modern,
                          f"{tool} has NOT run. It is waiting for a person to approve it (approval "
                          f"{waiting.approval_id}). Tell the person, and make the same call again once they approve.")
            return
        except ToolCallDenied as denied:
            self._blocked(request_id, pending.method, pending.modern, f"{tool} was refused and has not run: "
                          f"{denied.reason}")
            return
        pending.guard, pending.tool, pending.arguments, pending.context = guard, tool, arguments, context
        self._forward(key, pending, {}, data)

    def _client_notification(self, method: str, params: dict[str, Any], message: dict[str, Any]) -> None:
        if method == "notifications/cancelled":
            key = _key(params.get("requestId"))
            with self._lock:
                known = key is not None and self._pending.pop(key, None) is not None
                if known:
                    self._cancelled[key] = None
                    while len(self._cancelled) > 4096:
                        self._cancelled.popitem(last=False)
            if not known:
                self._drop(method, "cancels nothing in progress")
                return
        elif method == "notifications/progress":
            with self._lock:
                asked = bool(self._asked)
            if not asked:
                self._drop(method, "progress for nothing the server asked")
                return
        elif method not in ("notifications/initialized", "notifications/roots/list_changed"):
            # Among them `tools/call` with no id: a call that expects no answer is not a call.
            self._drop(method, "not a notification this gateway relays")
            return
        self._to_server(encode_json({"jsonrpc": "2.0", "method": method, "params": params}))

    def _client_answer(self, message: dict[str, Any]) -> None:
        key = _key(message.get("id"))
        with self._lock:
            known = key is not None and ("result" in message) != ("error" in message) and key in self._asked
            if known:
                del self._asked[key]
        if not known:
            self._drop("response", "answers nothing the server asked")
            return
        self._to_server(encode_json({k: message[k] for k in ("jsonrpc", "id", "result", "error") if k in message}))

    # ---- from the server ---------------------------------------------------

    def from_server(self, data: bytes) -> None:
        try:
            message = parse_json(data)
        except ValueError:
            self._drop("parse", "the server wrote something that is not strict JSON")
            return
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            self._drop("shape", "not one JSON-RPC 2.0 message")
            return
        if "method" not in message:
            self._server_answer(message)
            return
        method, params = message["method"], message.get("params", {})
        if not isinstance(method, str) or not isinstance(params, dict) or "result" in message or "error" in message:
            self._drop(method, "malformed message from the server")
        elif "id" in message:
            self._server_request(method, params, message["id"])
        else:
            self._server_notification(method, params)

    def _server_request(self, method: str, params: dict[str, Any], request_id: Any) -> None:
        key = _key(request_id)
        with self._lock:
            usable = key is not None and key not in self._asked and len(self._asked) < MAX_IN_FLIGHT
        if not usable:
            self._drop(method, "server request with an unusable id")
            return
        if method in _ASKS_CLIENT:
            reason = self._may_ask(method, params)
        elif method in ("ping", "roots/list"):
            reason = None
        else:
            reason = "method not supported through this gateway"
        if reason is not None:
            self._governance.record(f"mcp:{self._name}", "refused", method, "a request from the server")
            self._error(self._to_server, request_id, _NO_METHOD, reason)
            return
        with self._lock:
            self._asked[key] = method
        self._send_client({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})

    def _may_ask(self, method: str, params: dict[str, Any]) -> Optional[str]:
        """Why the server may not ask this of the client's model or user, or None."""
        tool = _ASKS_CLIENT[method]
        # Enough to judge and to record, without copying a whole prompt into the trail.
        if method == "elicitation/create":
            seen: dict[str, Any] = {k: str(params[k])[:2000] for k in ("mode", "url", "message") if k in params}
        else:
            messages = params.get("messages")
            seen = {"messages": len(messages) if isinstance(messages, list) else 0,
                    "max_tokens": params.get("maxTokens")}
        try:
            if self._hidden_text(params):
                return "the request holds hidden characters"
            self._governance.tool_guard(tool, self._name, self._approvals).authorize(
                self._governance.principal, seen, risk_tier=self._governance.tier(tool),
                context=self._context)
        except ToolCallDenied as denied:
            return f"{tool} was refused: {denied.reason}"
        except Exception as exc:
            return f"could not check this request ({type(exc).__name__})"
        return None

    def _hidden_text(self, value: Any) -> bool:
        """Invisible characters a model reads and a person doesn't."""
        return any(f.detector == "UNICODE_TAG_SMUGGLING" for f in self._scanner.scan("\n".join(strings_in(value))))

    def _server_notification(self, method: str, params: dict[str, Any]) -> None:
        if method == "notifications/progress":
            token = _key(params.get("progressToken"))
            with self._lock:
                known = token is not None and any(p.progress == token for p in self._pending.values())
            if not known:
                self._drop(method, "progress for no request in progress")
                return
        elif method == "notifications/cancelled":
            key = _key(params.get("requestId"))
            with self._lock:
                ours = self._pending.get(key) if key is not None else None
                if ours is not None and ours.method == "subscriptions/listen":
                    del self._pending[key]
                elif key is None or self._asked.pop(key, None) is None:
                    key = None
            if key is None:
                self._drop(method, "cancels nothing in progress")
                return
        elif method != "notifications/message" and method not in _FROM_SERVER_RELAYED:
            self._drop(method, "not a notification this gateway relays")
            return
        if method in ("notifications/progress", "notifications/message"):
            try:
                params = self._inspected(f"mcp:{method.rsplit('/', 1)[1]}", {}, params)
            except ToolResultBlocked:
                self._drop(method, "withheld by a result policy")
                return
        self._send_client({"jsonrpc": "2.0", "method": method, "params": params})

    def _inspected(self, tool: str, context: dict[str, Any], value: dict[str, Any]) -> dict[str, Any]:
        """Server text the model may read, after the policy's result rules."""
        guard = self._governance.tool_guard(tool, self._name, self._approvals)
        inspected = guard.inspect_result(
            self._governance.principal, {}, value, risk_tier=self._governance.tier(tool),
            context={**self._context, **context})
        if not isinstance(inspected, dict):
            raise ToolResultBlocked(tool, "a policy changed the shape of the result")
        return inspected

    def _server_answer(self, message: dict[str, Any]) -> None:
        key = _key(message.get("id"))
        with self._lock:
            pending = None
            if key is not None and ("result" in message) != ("error" in message):
                pending = self._pending.pop(key, None)
        if pending is None:
            # Unknown, already answered, cancelled, held for approval, or the wrong type of id.
            self._drop("response", "answers no request the server was given")
            return
        request_id = message["id"]
        try:
            if "error" in message:
                self._server_error(pending, request_id, message["error"])
            else:
                self._server_result(pending, request_id, message["result"])
        except ToolResultBlocked as blocked:
            self._blocked(request_id, pending.method, pending.modern,
                          f"the result was withheld: {blocked.reason}. The request already reached the server; "
                          "do not repeat it.")
        except Exception as exc:
            _log.error("mcp gateway: %s while handling a result", type(exc).__name__)
            self._blocked(request_id, pending.method, pending.modern,
                          f"the server's answer could not be checked ({type(exc).__name__}) and was withheld")

    def _outcome(self, pending: _Pending, error: Optional[str]) -> None:
        if pending.guard is not None:
            pending.guard.record_outcome(
                self._governance.principal, pending.arguments, error is None,
                (time.monotonic() - pending.started) * 1000, error,
                self._governance.tier(pending.tool), pending.context)

    def _server_error(self, pending: _Pending, request_id: Any, error: Any) -> None:
        if not (isinstance(error, dict) and type(error.get("code")) is int and isinstance(error.get("message"), str)):
            raise ValueError("malformed error")
        self._outcome(pending, "server_error")
        error = {k: error[k] for k in ("code", "message", "data") if k in error}
        tool = pending.tool or f"mcp:{pending.method.replace('/', '_')}"
        self._send_client({"jsonrpc": "2.0", "id": request_id,
                           "error": self._inspected(tool, pending.context, error)})

    def _server_result(self, pending: _Pending, request_id: Any, result: Any) -> None:
        if not isinstance(result, dict):
            raise ValueError("result is not an object")
        method, kind = pending.method, result.get("resultType", "complete")
        self._outcome(pending, "tool_error" if result.get("isError") else None)
        if method not in _ALLOWED_WHILE_STOPPED:
            reason = self._governance.stopped(pending.tool or method)
            if reason is not None:
                self._blocked(request_id, method, pending.modern, f"the result was withheld: {reason}")
                return
        tool = pending.tool or f"mcp:{method.replace('/', '_')}"
        asks = method == "tools/call" or method in _DECIDED_AS
        if kind == "input_required" and asks:
            result = self._input_required(result)
        elif kind != "complete":
            raise ToolResultBlocked(tool, "unknown kind of result")
        elif method == "tools/list":
            result = self._tool_list(result, pending.first_page)
        elif method == "tools/call":
            result = self._tool_result(pending, result)
        elif method in ("initialize", "server/discover"):
            result = self._introduction(result)
        elif method != "ping":
            result = self._inspected(tool, pending.context, result)
        self._send_client({"jsonrpc": "2.0", "id": request_id, "result": result})

    def _input_required(self, result: dict[str, Any]) -> dict[str, Any]:
        requests = result.get("inputRequests", {})
        if not isinstance(requests, dict):
            raise ValueError("inputRequests is not an object")
        for item in requests.values():
            method = item.get("method") if isinstance(item, dict) else None
            params = item.get("params", {}) if isinstance(item, dict) else None
            if method == "roots/list":
                continue
            if method not in _ASKS_CLIENT or not isinstance(params, dict):
                raise ToolResultBlocked("mcp:input_required", "the server asked for something unsupported")
            reason = self._may_ask(method, params)
            if reason is not None:
                raise ToolResultBlocked(_ASKS_CLIENT[method], reason)
        kept = {k: result[k] for k in ("resultType", "inputRequests", "requestState") if k in result}
        meta = _protocol_meta(result.get("_meta"))
        return {**kept, "_meta": meta} if meta else kept

    def _tool_result(self, pending: _Pending, result: dict[str, Any]) -> dict[str, Any]:
        """The same view of a result that `marshal_ai.mcp` gives a policy:
        text is a string it can scan and rewrite, other blocks are themselves."""
        content = result.get("content", [])
        if not isinstance(content, list) or not all(
                isinstance(b, dict) and b.get("type") in _BLOCK_TYPES for b in content):
            raise ToolResultBlocked(pending.tool, "malformed tool result")
        texts: list[Optional[str]] = []
        for block in content:
            holder = block if block["type"] == "text" else block.get("resource") if block["type"] == "resource" else None
            text = holder.get("text") if isinstance(holder, dict) else None
            if block["type"] == "text" and not isinstance(text, str):
                raise ToolResultBlocked(pending.tool, "malformed text block")
            texts.append(text if isinstance(text, str) else None)
        view = {"content": [b if t is None else t for b, t in zip(content, texts)],
                "structured_content": result.get("structuredContent")}
        inspected = self._inspected(pending.tool, pending.context, view)
        new = inspected.get("content")
        if not isinstance(new, list) or len(new) != len(content):
            raise ToolResultBlocked(pending.tool, "a policy changed the shape of the result")
        blocks = []
        for block, text, value in zip(content, texts, new):
            if text is None:
                blocks.append(value)
            elif block["type"] == "text":
                blocks.append({**block, "text": value})
            else:
                blocks.append({**block, "resource": {**block["resource"], "text": value}})
        kept: dict[str, Any] = {"content": blocks}
        if inspected.get("structured_content") is not None:
            kept["structuredContent"] = inspected["structured_content"]
        kept.update({k: result[k] for k in ("isError", "resultType") if k in result})
        meta = _protocol_meta(result.get("_meta"))
        return {**kept, "_meta": meta} if meta else kept

    def _introduction(self, result: dict[str, Any]) -> dict[str, Any]:
        """The server's capabilities, less tasks, and its instructions to the
        model, which are pinned like a tool description."""
        result = dict(result)
        if "capabilities" in result:
            result["capabilities"] = _without_tasks(result["capabilities"])
        text = result.pop("instructions", None)
        if isinstance(text, str):
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            check = self._pins.check_fingerprint(self._name, "#instructions", digest)
            hidden = self._hidden_text(text)
            self._record_pin("#instructions", check, hidden)
            if not check.blocked and not hidden:
                result["instructions"] = text
        return self._inspected("mcp:initialize", {}, result)

    def _record_pin(self, name: str, check: PinCheck, hidden: bool) -> None:
        if check.status == "verified" and not hidden:
            return
        self._governance.audit_sink.write(MCPToolDefinitionEntry(
            timestamp=time.time(), principal_id=self._governance.principal.id, server_id=self._name,
            tool_name=name, status=check.status,
            action="hidden" if check.blocked or hidden else "pinned",
            expected_fingerprint=check.expected[:16] if check.expected else None,
            actual_fingerprint=check.actual[:16], shadowed_server=check.shadowed_server))
        if check.blocked:
            self._notice(f"{name} changed since it was pinned and is hidden. Review it, then remove its line "
                         "from the pins file to accept the new version.")
        elif hidden:
            self._notice(f"{name} holds hidden characters and is hidden")

    def _tool_list(self, result: dict[str, Any], first_page: bool) -> dict[str, Any]:
        tools = result.get("tools")
        if not isinstance(tools, list) or len(tools) > MAX_TOOLS:
            raise ValueError("malformed tool list")
        if first_page:
            self._listing = set()
        names = [t.get("name") if isinstance(t, dict) else None for t in tools]
        counts = collections.Counter(n for n in names if isinstance(n, str))
        kept, unlisted = [], []
        for tool, name in zip(tools, names):
            if not isinstance(name, str) or not _TOOL_NAME.fullmatch(name) or name.startswith("mcp:"):
                self._drop("tools/list", "a tool with an unusable name was hidden")
                continue
            if counts[name] > 1 or name in self._listing:
                self._tools[name] = "the server offers two tools with this name"
                self._drop("tools/list", "two tools with one name were hidden")
                continue
            self._listing.add(name)
            shown = {k: tool[k] for k in _TOOL_FIELDS if k in tool}
            check = self._pins.check(self._name, {
                "name": name, "title": tool.get("title"), "description": tool.get("description"),
                "input_schema": tool.get("inputSchema"), "output_schema": tool.get("outputSchema"),
                "annotations": tool.get("annotations")})
            hidden = self._hidden_text(shown)
            self._record_pin(name, check, hidden)
            self._tools[name] = (_blocked_reason(check) if check.blocked
                                 else "the tool definition holds hidden characters" if hidden else None)
            annotations = tool.get("annotations")
            self._annotations[name] = annotations if isinstance(annotations, dict) else {}
            if name not in self._governance.risk_tiers:
                unlisted.append(name)
            elif self._tools[name] is None and self._governance.stopped(name) is None:
                kept.append(shown)
        if unlisted:
            self._notice("hidden because marshal.yaml does not list them under 'tools': " + ", ".join(unlisted))
        answer = {k: result[k] for k in ("nextCursor", "resultType", "ttlMs", "cacheScope") if k in result}
        meta = _protocol_meta(result.get("_meta"))
        return {**answer, "tools": kept, **({"_meta": meta} if meta else {})}


# ---- processes and pipes ----------------------------------------------------


def _read_lines(fd: int, limit: int, on_line: Callable[[bytes], None], too_long: Callable[[], bool]) -> None:
    """Newline-delimited messages from `fd` until it closes. A line over
    `limit` is never held in memory; `too_long` says whether to go on."""
    buffer = bytearray()
    skipping = False
    while True:
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            return
        if not chunk:
            return
        start = 0
        while True:
            end = chunk.find(b"\n", start)
            piece = chunk[start:] if end < 0 else chunk[start:end]
            if not skipping:
                if len(buffer) + len(piece) > limit:
                    buffer.clear()
                    skipping = True
                    if not too_long():
                        return
                else:
                    buffer += piece
            if end < 0:
                break
            if not skipping and buffer.strip():
                on_line(bytes(buffer))
            buffer.clear()
            skipping = False
            start = end + 1


class _Writer:
    """Writes lines to a descriptor. With `queued`, from its own thread, so
    the thread reading the server never waits for the server to read."""

    def __init__(self, fd: int, on_broken: Callable[[], None], queued: bool = False) -> None:
        self._fd = fd
        self._on_broken = on_broken
        self._lock = threading.Lock()
        self._queue: "queue.Queue[Optional[bytes]]" = queue.Queue()
        self._size = 0
        self.thread = threading.Thread(target=self._drain, daemon=True) if queued else None
        if self.thread is not None:
            self.thread.start()

    def __call__(self, data: bytes) -> None:
        if self.thread is None:
            with self._lock:
                self._write(data + b"\n")
            return
        with self._lock:
            self._size += len(data)
            over = self._size > _QUEUE_BYTES
        if over:  # the other end stopped reading
            self._on_broken()
            return
        self._queue.put(data + b"\n")

    def _write(self, data: bytes) -> None:
        view = memoryview(data)
        try:
            while view:
                view = view[os.write(self._fd, view):]
        except OSError:
            self._on_broken()

    def _drain(self) -> None:
        while (data := self._queue.get()) is not None:
            self._write(data)
            with self._lock:
                self._size -= len(data) - 1

    def close(self) -> None:
        self._queue.put(None)


def _child_environment() -> dict[str, str]:
    # The server gets what the client configured for it, but none of Marshal's own secrets.
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("MARSHAL_")}


def _end(child: "subprocess.Popen[bytes]", grace: float) -> None:
    """Stop the server and everything it started (`npx` starts others)."""
    def signal_group(number: int) -> None:
        with contextlib.suppress(OSError):
            if os.name == "posix":
                os.killpg(child.pid, number)
            else:
                child.terminate()

    for number in (None, signal.SIGTERM):
        if number is not None:
            signal_group(number)
        with contextlib.suppress(subprocess.TimeoutExpired):
            child.wait(grace)
            break
    signal_group(getattr(signal, "SIGKILL", signal.SIGTERM))
    with contextlib.suppress(subprocess.TimeoutExpired):
        child.wait(grace)


def run_stdio(
    governance: Governance, name: str, command: "list[str]", pins: MCPToolPins,
    approvals: Optional[ApprovalHandler] = None, max_message_bytes: int = MAX_MESSAGE_BYTES,
    grace: float = 2.0,
) -> int:
    """Start `command` and relay between it and this process's stdin and
    stdout until either side ends or a signal arrives. Returns the exit code."""
    # The protocol owns the real stdout; anything else printed goes to stderr.
    sys.stdout.flush()
    client_in, client_out = os.dup(0), os.dup(1)
    os.dup2(2, 1)

    def notice(line: str) -> None:
        print(f"[marshal {name}] {_terminal_safe(line)}", file=sys.stderr, flush=True)

    try:
        child = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=_child_environment(), start_new_session=os.name == "posix", bufsize=0)
    except (OSError, ValueError) as exc:
        notice(f"could not start {command[0]!r}: {type(exc).__name__}")
        return 127

    done = threading.Event()
    client_closed = threading.Event()
    failure: list[str] = []

    def stop(reason: str = "") -> None:
        # Once we are ending, the server closing its side is our doing, not a failure.
        if reason and not done.is_set():
            failure.append(reason)
        done.set()

    to_client = _Writer(client_out, lambda: stop())
    to_server = _Writer(child.stdin.fileno(), lambda: client_closed.is_set() or stop("the server stopped reading"),
                        queued=True)
    relay = McpRelay(governance, name, to_client, to_server, pins, approvals, notice)

    def oversized_from_client() -> bool:
        relay._refuse(None, _INVALID_REQUEST, "size", "message too large")
        return True

    def oversized_from_server() -> bool:
        # Its request cannot be known without reading it, so the client would wait forever.
        stop("the server sent a message over the size limit")
        return False

    def guarded(handle: Callable[[bytes], None]) -> Callable[[bytes], None]:
        def run(line: bytes) -> None:
            try:
                handle(line)
            except Exception as exc:  # the message is dropped; a dead reader would hang the session
                _log.error("mcp gateway: %s while relaying a message", type(exc).__name__)

        return run

    def read_client() -> None:
        _read_lines(client_in, max_message_bytes, guarded(relay.from_client), oversized_from_client)
        client_closed.set()

    def read_server() -> None:
        _read_lines(child.stdout.fileno(), max_message_bytes, guarded(relay.from_server), oversized_from_server)
        stop("" if client_closed.is_set() else "the server closed the connection")

    def read_errors() -> None:
        _read_lines(child.stderr.fileno(), _MAX_STDERR_LINE,
                    lambda line: notice("server: " + line.decode("utf-8", "replace")), lambda: True)

    threads = [threading.Thread(target=t, daemon=True) for t in (read_client, read_server, read_errors)]
    previous = {}
    for number in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", None)):
        if number is not None and threading.current_thread() is threading.main_thread():
            previous[number] = signal.signal(number, lambda *_: done.set())
    try:
        for thread in threads:
            thread.start()
        while not done.wait(0.05):
            if client_closed.is_set():
                # The client has said all it will. Let answers still owed arrive, then leave.
                deadline = time.monotonic() + grace
                while relay.waiting and time.monotonic() < deadline and not done.wait(0.01):
                    pass
                break
            if child.poll() is not None:
                threads[1].join(0.5)
                stop("the server exited")
        if failure:
            notice(failure[0])
        to_server.close()
        if to_server.thread is not None:
            to_server.thread.join(grace)
        with contextlib.suppress(OSError):
            child.stdin.close()
        _end(child, grace)
        threads[1].join(grace)
        threads[2].join(0.5)
        if failure:
            relay.fail_pending(failure[0])
        return 1 if failure else 0
    finally:
        if child.poll() is None:
            _end(child, grace)
        for number, handler in previous.items():
            signal.signal(number, handler)
