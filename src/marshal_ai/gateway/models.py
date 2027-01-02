"""A local reverse proxy that an agent's model SDK is pointed at.

    marshal-ai gateway models
    export OPENAI_BASE_URL=http://127.0.0.1:8788/v1 OPENAI_API_KEY=<local token>

The agent holds only the local token; the gateway holds the provider keys. For
each request it checks the token, that the endpoint and every field are ones it
understands, that no provider-run tool is enabled, that the prompt holds no
credential, and asks the model policy (allowlist, budget, residency, limits,
quarantine) which model may run. Then it forwards to a fixed upstream over
verified TLS, relays the reply as it arrives, and records the usage.

Prompts, replies and keys are never logged or recorded.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import re
import secrets
import select
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from http.server import ThreadingHTTPServer
from typing import Any, Callable, Mapping, Optional
from urllib.parse import urlsplit

from marshal_ai.gateway._common import Governance, encode_json, parse_json, strings_in
from marshal_ai.gateway._providers import (
    PROVIDERS,
    Operation,
    Provider,
    prompt_characters,
    provider_for,
    said,
)
from marshal_ai.integrations._network import PASS
from marshal_ai.models import ModelCallDenied
from marshal_ai.sensitive import DEFAULT_BLOCK_DETECTORS, DEFAULT_DETECTORS, SensitiveDataScanner, write_finding
from marshal_ai.service import _Handler, _Refused, _Server

__all__ = ["ModelGateway", "mint_local_token"]

_log = logging.getLogger("marshal_ai")

MAX_REQUEST_BYTES = 32 * 1024 * 1024
MAX_REPLY_BYTES = 64 * 1024 * 1024
MAX_EVENT_BYTES = 16 * 1024 * 1024
_MAX_SCANNED_REPLY = 2 * 1024 * 1024
_BODY_SECONDS = 60.0
_UPSTREAM_SECONDS = 600.0
_IDLE_SECONDS = 30.0

_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,199}")
_EVENT_END = re.compile(rb"\r\n\r\n|\n\n|\r\r")
# Headers passed each way. Everything else, hop-by-hop headers included, stops here.
_REQUEST_HEADERS = ("accept", "user-agent", "anthropic-version", "anthropic-beta", "openai-beta",
                    "idempotency-key", "x-goog-api-client")
_REPLY_HEADERS = re.compile(r"content-type|request-id|x-request-id|retry-after(-ms)?|x-should-retry|"
                            r"x-ratelimit-.*|anthropic-ratelimit-.*|openai-processing-ms")
_SINGLE = ("Authorization", "x-api-key", "x-goog-api-key", "Origin", "Host", "Content-Type", "Content-Encoding")


def mint_local_token() -> str:
    return "mgw-" + secrets.token_urlsafe(32)


class _ClientGone(Exception):
    """The agent stopped listening. Not the provider's failure."""


class _Upstream:
    """Where one provider's requests go: fixed when the gateway starts."""

    def __init__(self, url: str, key: Optional[str], context: ssl.SSLContext) -> None:
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.query or parts.fragment \
                or "@" in parts.netloc:
            raise ValueError("an upstream must be a plain https:// address")
        if parts.scheme == "http" and not _is_loopback(parts.hostname):
            raise ValueError("refusing to send a provider key over plain http to another machine")
        self.secure, self.host = parts.scheme == "https", parts.hostname
        self.port = parts.port
        self.prefix = parts.path.rstrip("/")
        self.key = key
        self._context = context
        self._idle: list[tuple[float, http.client.HTTPConnection]] = []
        self._lock = threading.Lock()

    def connect(self) -> http.client.HTTPConnection:
        """An open connection, reused when one is idle and still open: a new
        TLS handshake costs far more than everything else the gateway does."""
        while True:
            with self._lock:
                if not self._idle:
                    break
                since, connection = self._idle.pop()
            # Data waiting on an idle connection means the other side closed it.
            if time.monotonic() - since < _IDLE_SECONDS and connection.sock is not None \
                    and not select.select([connection.sock], [], [], 0)[0]:
                return connection
            connection.close()
        if self.secure:
            connection = http.client.HTTPSConnection(self.host, self.port, timeout=10, context=self._context)
        else:
            connection = http.client.HTTPConnection(self.host, self.port, timeout=10)
        connection.connect()
        connection.sock.settimeout(_UPSTREAM_SECONDS)
        return connection

    def keep(self, connection: http.client.HTTPConnection) -> None:
        with self._lock:
            if len(self._idle) < 8:
                self._idle.append((time.monotonic(), connection))
                return
        connection.close()

    def close(self) -> None:
        with self._lock:
            idle, self._idle = self._idle, []
        for _, connection in idle:
            connection.close()


def _is_loopback(host: str) -> bool:
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    return bool(found) and all(ipaddress.ip_address(a[4][0]).is_loopback for a in found)


class _Meter:
    """What a reply cost and said, gathered while it is relayed."""

    def __init__(self, provider: Provider, prompt_estimate: int) -> None:
        self._provider = provider
        self._estimate = prompt_estimate
        self._usage: dict[str, int] = {}
        self._text: list[str] = []
        self._characters = 0
        self.finished = False

    def add(self, event: Any) -> None:
        for kind, count in self._provider.usage(event).items():
            self._usage[kind] = max(count, self._usage.get(kind, 0))
        for text in said(event):
            if self._characters < _MAX_SCANNED_REPLY:
                self._text.append(text)
            self._characters += len(text)

    @property
    def text(self) -> str:
        return "".join(self._text)

    def usage(self) -> "tuple[int, int, bool]":
        """(prompt, completion, estimated): the provider's counts, or ours
        where it sent none, so a cut-off stream is still charged."""
        prompt = self._usage.get("prompt")
        completion = self._usage.get("completion")
        estimated = prompt is None or (completion is None and self._characters > 0) or not self.finished
        if completion is None or not self.finished:
            completion = max(completion or 0, self._characters // 4)
        return prompt if prompt is not None else self._estimate, completion, estimated


class _EventReader:
    """Server-sent events, split as they arrive."""

    def __init__(self, provider: Provider, meter: _Meter, hide_usage: bool) -> None:
        self._provider = provider
        self._meter = meter
        # True when the gateway asked for usage the client did not ask for.
        self._hide_usage = hide_usage
        self._buffer = bytearray()

    def feed(self, data: bytes) -> bytes:
        """Read `data`; return what to pass on: everything, at once, unless
        events have to be removed, then each event as soon as it is whole."""
        self._buffer += data
        out = bytearray()
        start = 0
        for end in _EVENT_END.finditer(self._buffer):
            block = bytes(self._buffer[start:end.end()])
            start = end.end()
            if self._read(block):
                out += block
        del self._buffer[:start]
        if len(self._buffer) > MAX_EVENT_BYTES:
            raise ValueError("event too large")
        return bytes(out) if self._hide_usage else data

    def rest(self) -> bytes:
        rest = bytes(self._buffer) if self._hide_usage else b""
        if self._buffer:
            self._read(bytes(self._buffer))
        self._buffer.clear()
        return rest

    def _read(self, block: bytes) -> bool:
        """Account for one event; False if the client should not see it."""
        lines = block.decode("utf-8", "replace").splitlines()
        data = "\n".join(line[5:].removeprefix(" ") for line in lines if line.startswith("data:"))
        if not data:
            return True
        try:
            event = json.loads(data)
        except (ValueError, RecursionError):
            event = None
        self._meter.add(event)
        if self._provider.ends_stream(data, event):
            self._meter.finished = True
        return not (self._hide_usage and isinstance(event, dict) and event.get("choices") == [] and event.get("usage"))


@dataclass(frozen=True)
class _Call:
    """One request that passed every check and may be forwarded."""

    provider: Provider
    operation: Operation
    path: str
    body: Optional[bytes] = None
    model: Optional[str] = None
    estimate: int = 0
    hide_usage: bool = False
    prompt: str = ""  # kept in memory only, for the record of what kinds of data it held


class ModelGateway:
    """`keys` maps provider name to its API key, `upstreams` to another address
    than the provider's own. `context` is what residency and retention rules
    read (`jurisdiction`, `max_retention_days`): the operator's word, since a
    request from the agent cannot be trusted to state it."""

    def __init__(
        self, governance: Governance, token: str, keys: Mapping[str, str],
        upstreams: Optional[Mapping[str, str]] = None, context: Optional[Mapping[str, Any]] = None,
        allowed_tools: "frozenset[str] | set[str]" = frozenset(), allowed_fields: "frozenset[str] | set[str]" = frozenset(),
        scan_prompts: bool = True, ssl_context: Optional[ssl.SSLContext] = None,
        max_request_bytes: int = MAX_REQUEST_BYTES,
    ) -> None:
        if governance.models is None:
            raise ValueError("the policy file has no model_policy, so no model call could be allowed; add one")
        if len(token) < 24 or not token.isascii() or any(c.isspace() for c in token):
            raise ValueError("the local token must be at least 24 characters without spaces")
        self._governance = governance
        self._digest = hashlib.sha256(token.encode()).digest()
        tls = ssl_context if ssl_context is not None else ssl.create_default_context()
        urls = {p.name: p.default_upstream for p in PROVIDERS} | dict(upstreams or {})
        # A key equal to the local token is the agent's environment, not a provider key.
        self._upstreams = {n: _Upstream(u, None if keys.get(n) == token else keys.get(n), tls)
                           for n, u in urls.items()}
        self._custom = frozenset(upstreams or {})
        self._context = {**governance.context, **(context or {})}
        self._allowed_tools = frozenset(allowed_tools)
        self._allowed_fields = frozenset(allowed_fields)
        # What can refuse a call is looked for before forwarding; what is only recorded, after.
        self._blocking = SensitiveDataScanner(d for d in DEFAULT_DETECTORS if d.name in DEFAULT_BLOCK_DETECTORS) \
            if scan_prompts else None
        self._recording = SensitiveDataScanner(d for d in DEFAULT_DETECTORS if d.name not in DEFAULT_BLOCK_DETECTORS)
        self._replies = SensitiveDataScanner()
        self.max_request_bytes = max_request_bytes

    def close(self) -> None:
        for upstream in self._upstreams.values():
            upstream.close()

    # ---- checks ------------------------------------------------------------

    def authorized(self, headers: Mapping[str, str]) -> bool:
        """The local token, wherever this provider's SDK puts its API key."""
        scheme, _, bearer = headers.get("authorization", "").partition(" ")
        offered = [headers.get("x-api-key"), headers.get("x-goog-api-key"), bearer if scheme.lower() == "bearer" else None]
        # Every offered value is compared; none short-circuits.
        found = [hmac.compare_digest(hashlib.sha256(v.strip().encode("utf-8", "surrogateescape")).digest(), self._digest)
                 for v in offered if v]
        return any(found)

    def _refuse(self, status: int, what: str, reason: str) -> _Refused:
        self._governance.record("models", "refused", what, reason)
        return _Refused(status, reason)

    def prepare(self, provider: Provider, method: str, path: str, query: str, raw: bytes) -> _Call:
        """Everything that happens before anything leaves this machine. Raises
        `_Refused`."""
        operation = provider.route(method, path, query)
        if operation is None:
            raise self._refuse(404, path, "this gateway cannot govern that endpoint, so it refuses it")
        upstream = self._upstreams[provider.name]
        if upstream.key is None and provider.name not in self._custom:
            raise self._refuse(403, operation.name, f"the gateway has no {provider.name} key")
        if operation.fields is None:
            reason = self._governance.stopped("models")
            if reason is not None:
                raise self._refuse(403, operation.name, reason)
            return _Call(provider, operation, path)
        try:
            body = parse_json(raw)
        except ValueError:
            raise self._refuse(400, operation.name, "the body is not strict JSON") from None
        if not isinstance(body, dict):
            raise self._refuse(400, operation.name, "the body must be a JSON object")
        unknown = sorted(set(body) - operation.fields - self._allowed_fields)
        if unknown:
            named = ", ".join(k for k in unknown if re.fullmatch(r"[A-Za-z0-9_]{1,40}", k)) or "with unusual names"
            raise self._refuse(400, operation.name, f"field(s) not governed by this gateway: {named}")
        hosted = provider.upstream_tool(body, self._allowed_tools)
        if hosted is not None:
            raise self._refuse(403, operation.name, f"a tool the provider would run itself is not allowed: {hosted}")
        requested = provider.model_of(operation, body)
        if not isinstance(requested, str) or not _MODEL.fullmatch(requested):
            raise self._refuse(400, operation.name, "no usable model name, or two different ones")
        prompt = "\n".join(strings_in(body))
        self._refuse_secrets(requested, prompt)
        model = self._resolve(provider, requested, body)
        provider.set_model(body, model)
        stream = provider.streams(operation, body)
        hide_usage = False
        if stream and operation.path in ("/v1/chat/completions", "/v1/completions"):
            options = body.get("stream_options") or {}
            if not isinstance(options, dict):
                raise self._refuse(400, operation.name, "stream_options must be an object")
            if options.get("include_usage") is not True:
                # Without it a streamed call reports nothing to charge.
                body["stream_options"] = {**options, "include_usage": True}
                hide_usage = True
        if operation.path_model is not None:
            if "/" in model:
                raise self._refuse(403, operation.name, "the policy chose a model name that cannot go in a URL")
            path = operation.path.format(model=model)
        return _Call(provider, operation, path, encode_json(body), model, prompt_characters(body) // 4,
                     hide_usage, prompt)

    def _refuse_secrets(self, model: str, prompt: str) -> None:
        if self._blocking is None:
            return
        findings = self._blocking.scan(prompt)
        if not findings:
            return
        write_finding(self._governance.audit_sink, self._governance.principal, "model_prompt", model,
                      findings, "blocked")
        names = ", ".join(sorted({f.detector for f in findings}))
        raise _Refused(403, f"blocked: sensitive data detected in the prompt ({names})")

    def _record_findings(self, call: _Call, reply: str) -> None:
        """Kinds and counts of sensitive data that went past, after the reply:
        nothing here can change the call, so the agent does not wait for it."""
        if self._blocking is None:
            return
        try:
            for surface, scanner, text in (("model_prompt", self._recording, call.prompt),
                                           ("model_completion", self._replies, reply)):
                write_finding(self._governance.audit_sink, self._governance.principal, surface, call.model,
                              scanner.scan(text), "audited_only")
        except Exception as exc:
            _log.error("model gateway: could not record findings (%s)", type(exc).__name__)

    def _resolve(self, provider: Provider, requested: str, body: dict[str, Any]) -> str:
        context = dict(self._context)
        context["estimated_prompt_tokens"] = min(prompt_characters(body) // 4, 10**9)
        limit = provider.max_output_tokens(body)
        if limit is not None:
            context["max_output_tokens"] = limit
        context["prompt_fingerprint"] = hashlib.sha256(
            encode_json({k: body[k] for k in ("messages", "input", "prompt", "contents", "system", "instructions")
                         if k in body})).hexdigest()
        try:
            model = self._governance.models.resolve(self._governance.principal, requested, context)
        except ModelCallDenied as denied:
            raise _Refused(403, denied.reason) from None
        if not _MODEL.fullmatch(model):
            raise self._refuse(403, "resolve", "the policy chose an unusable model name")
        return model

    # ---- forwarding --------------------------------------------------------

    def forward(self, call: _Call, handler: "_ModelHandler") -> None:
        upstream = self._upstreams[call.provider.name]
        headers = {name: handler.headers[name] for name in _REQUEST_HEADERS if handler.headers.get(name)}
        headers["Accept-Encoding"] = "identity"
        if call.body is not None:
            headers["Content-Type"] = "application/json"
        if upstream.key is not None:
            headers.update(call.provider.auth_headers(upstream.key))
        target = upstream.prefix + call.path + (f"?{call.operation.query}" if call.operation.query else "")
        started = time.monotonic()
        try:
            connection = upstream.connect()
            # This request has been judged: enable() in the same process mustn't refuse it.
            judged = PASS.set(True)
            try:
                connection.request(handler.command, target, body=call.body, headers=headers)
                reply = connection.getresponse()
            except BaseException:
                connection.close()
                raise
            finally:
                PASS.reset(judged)
        except (OSError, http.client.HTTPException) as exc:
            error = "timeout" if isinstance(exc, TimeoutError) else "connection_error"
            self._outcome(call, started, error)
            _log.warning("model gateway: upstream %s (%s)", error, type(exc).__name__)
            handler.refuse(call.provider, 502, "could not reach the model provider", retry=True)
            return
        held = True

        def release() -> None:
            """As soon as the reply is read, not after the record keeping: the next
            call may already be here and would open a new connection."""
            nonlocal held
            if held and reply.isclosed() and not reply.will_close:
                upstream.keep(connection)
                held = False

        try:
            if 300 <= reply.status < 400:
                self._outcome(call, started, "other")
                handler.refuse(call.provider, 502, "the provider answered with a redirect, which is not followed")
            elif reply.status >= 300 or reply.status < 200:
                self._outcome(call, started, "rate_limited" if reply.status == 429
                              else "server_error" if reply.status >= 500 else "other")
                data = reply.read(MAX_REPLY_BYTES)
                release()
                if reply.status in (401, 403) and upstream.key is not None:
                    # Providers quote part of the key they rejected.
                    handler.refuse(call.provider, reply.status, "the provider rejected the gateway's key or access")
                else:
                    handler.reply_whole(reply.status, reply.getheaders(), data)
            elif (reply.getheader("Content-Type") or "").startswith("text/event-stream"):
                self._relay_stream(call, reply, handler, started, release)
            else:
                self._relay_whole(call, reply, handler, started, release)
        finally:
            if held:
                connection.close()

    def _relay_whole(self, call: _Call, reply: http.client.HTTPResponse, handler: "_ModelHandler",
                     started: float, release: Callable[[], None]) -> None:
        try:
            data = reply.read(MAX_REPLY_BYTES + 1)
        except (OSError, http.client.HTTPException):
            data = None
        if data is None or len(data) > MAX_REPLY_BYTES:
            self._outcome(call, started, "connection_error" if data is None else "other")
            handler.refuse(call.provider, 502, "the provider's reply was cut off or too large")
            return
        release()
        meter = _Meter(call.provider, call.estimate)
        with contextlib.suppress(ValueError, RecursionError):
            meter.add(json.loads(data))
        meter.finished = True
        # Recorded before the reply is sent, so the next call sees the spend.
        self._account(call, meter, started, None)
        handler.reply_whole(reply.status, reply.getheaders(), data)
        self._record_findings(call, meter.text)

    def _relay_stream(self, call: _Call, reply: http.client.HTTPResponse, handler: "_ModelHandler",
                      started: float, release: Callable[[], None]) -> None:
        meter = _Meter(call.provider, call.estimate)
        events = _EventReader(call.provider, meter, call.hide_usage)
        first: Optional[float] = None
        error: Optional[str] = None
        check = time.monotonic() + 0.5
        try:
            handler.start_stream(reply.status, reply.getheaders())
            while True:
                data = reply.read1(65536)
                if not data:
                    break
                first = first if first is not None else (time.monotonic() - started) * 1000
                handler.send_part(events.feed(data))
                if time.monotonic() >= check:
                    check = time.monotonic() + 0.5
                    if self._governance.stopped("models") is not None:
                        self._governance.record("models", "dropped", call.operation.name, "stopped during a reply")
                        error = "stopped"
                        break
            handler.send_part(events.rest())
            # A body with a declared length that ended early, or a stream with no last event.
            if error is None and (reply.length or not meter.finished):
                error = "connection_error"
            if error is None:
                release()
        except _ClientGone:
            error = "client_left"
        except (OSError, http.client.HTTPException, ValueError) as exc:
            error = "timeout" if isinstance(exc, TimeoutError) else "connection_error"
        finally:
            if error is not None:
                meter.finished = False
                reply.close()
            # A stop or a departed agent says nothing about the provider's health.
            self._account(call, meter, started, None if error in ("stopped", "client_left") else error, first)
        if error is None:
            handler.end_stream()  # left unsent otherwise, so the client sees the reply was cut
        self._record_findings(call, meter.text)

    def _outcome(self, call: _Call, started: float, error: Optional[str], ttft: Optional[float] = None) -> None:
        if not call.operation.billed:
            return
        try:
            self._governance.models.record_outcome(
                self._governance.principal, call.model, error is None,
                (time.monotonic() - started) * 1000, error, ttft_ms=ttft)
        except Exception as exc:
            _log.error("model gateway: could not record an outcome (%s)", type(exc).__name__)

    def _account(self, call: _Call, meter: _Meter, started: float, error: Optional[str],
                 ttft: Optional[float] = None) -> None:
        self._outcome(call, started, error, ttft)
        if not call.operation.billed:
            return
        principal = self._governance.principal
        try:
            prompt, completion, estimated = meter.usage()
            self._governance.models.record_usage(principal, call.model, prompt, completion, estimated=estimated)
        except Exception as exc:
            _log.error("model gateway: could not record usage (%s)", type(exc).__name__)

    # ---- transport ---------------------------------------------------------

    def serve(self, host: str = "127.0.0.1", port: int = 8788, allow_remote: bool = False) -> ThreadingHTTPServer:
        """A bound server; call `serve_forever()`, then `shutdown()` and
        `server_close()`. Refuses a non-loopback `host` unless `allow_remote`,
        because the token and the prompts travel in the clear."""
        if not (host and _is_loopback(host)) and not allow_remote:
            raise ValueError(
                f"refusing to serve plain HTTP on non-loopback address {host!r} — put a TLS proxy in front, "
                "or pass --allow-remote if the network is already private")
        addresses = socket.getaddrinfo(host or None, port, type=socket.SOCK_STREAM)
        return _ModelServer(self, addresses[0][0], (host, port))


class _ModelHandler(_Handler):
    """`service.py`'s request handling (deadlines, strict framing, one request
    per connection) around a proxy instead of a decision."""

    protocol_version = "HTTP/1.1"  # so that a cut-off stream can be told from a finished one
    disable_nagle_algorithm = True
    server: "_ModelServer"
    _started_reply = False

    def handle_expect_100(self) -> bool:
        return True  # the body is only asked for once the token is checked

    def do_DELETE(self) -> None:
        self._serve()

    do_PUT = do_PATCH = do_DELETE

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        self._reply(405 if code == 501 else code, {"error": {"message": "bad request"}})

    def _reply(self, status: int, body: dict[str, Any], retry: bool = False) -> None:
        headers = [("Content-Type", "application/json")]
        if not retry:
            headers.append(("x-should-retry", "false"))  # a refusal will not change on a second try
        self.reply_whole(status, headers, json.dumps(body).encode())

    def refuse(self, provider: Provider, status: int, message: str, retry: bool = False) -> None:
        self._reply(status, provider.error_body(status, f"Marshal: {message}"), retry)

    def _head(self, status: int, headers: "list[tuple[str, str]]") -> None:
        self._started_reply = True
        self.close_connection = True
        self.send_response(status)
        for name, value in headers:
            if _REPLY_HEADERS.fullmatch(name.lower()):
                self.send_header(name, value)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")

    def reply_whole(self, status: int, headers: "list[tuple[str, str]]", body: bytes) -> None:
        self._head(status, headers)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def start_stream(self, status: int, headers: "list[tuple[str, str]]") -> None:
        self._head(status, headers)
        self._chunked = self.request_version == "HTTP/1.1"
        if self._chunked:
            self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

    def send_part(self, data: bytes) -> None:
        if not data:
            return
        try:
            self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data) if self._chunked else data)
        except OSError:
            raise _ClientGone from None

    def end_stream(self) -> None:
        if self._chunked:
            with contextlib.suppress(OSError):
                self.wfile.write(b"0\r\n\r\n")

    def _serve(self) -> None:
        gateway = self.server.service
        headers = {k.lower(): v for k, v in self.headers.items()}
        path, _, query = self.path.partition("?")
        provider = provider_for(path, headers)
        try:
            if any(len(self.headers.get_all(n) or []) > 1 for n in _SINGLE):
                raise _Refused(400, "repeated header")
            if "origin" in headers:
                raise _Refused(403, "browser requests are not accepted")
            if not gateway.authorized(headers):
                raise _Refused(401, "missing or unknown local token: set it as the SDK's API key")
            if headers.get("content-encoding", "identity") != "identity":
                raise _Refused(415, "a compressed body cannot be checked")
            if not self.server.authenticate(self.connection):
                raise _Refused(503, "too many requests in progress")
            body = self._body()
            call = gateway.prepare(provider, self.command, path, query, body)
        except _Refused as refused:
            self.refuse(provider, refused.status, refused.error, retry=refused.status == 503)
            self._discard()
            return
        except Exception as exc:  # fail closed: nothing has been forwarded
            _log.error("model gateway: %s while checking a request", type(exc).__name__)
            self.refuse(provider, 500, f"could not check this request ({type(exc).__name__})")
            self._discard()
            return
        self.connection.settimeout(_UPSTREAM_SECONDS)
        try:
            gateway.forward(call, self)
        except Exception as exc:
            _log.warning("model gateway: %s while relaying", type(exc).__name__)
            if not self._started_reply:
                with contextlib.suppress(OSError):
                    self.refuse(provider, 502, "the reply could not be relayed")

    def _body(self) -> bytes:
        self._deadline.cancel()
        self._arm(_BODY_SECONDS)
        try:
            if self.headers.get_all("Transfer-Encoding"):
                raise _Refused(400, "Transfer-Encoding is not accepted; send Content-Length")
            lengths = self.headers.get_all("Content-Length") or []
            if self.command != "POST":
                if lengths and lengths != ["0"]:
                    raise _Refused(400, "only POST takes a body")
                return b""
            if not lengths:
                raise _Refused(411, "Content-Length is required")
            if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,18}", lengths[0].strip()):
                raise _Refused(400, "invalid Content-Length")
            length = int(lengths[0])
            if length > self.server.service.max_request_bytes:
                raise _Refused(413, "body too large")
            if (self.headers.get("Expect") or "").lower() == "100-continue":
                self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            body = self.rfile.read(length)
            if len(body) != length:
                raise _Refused(400, "body shorter than Content-Length")
            return body
        finally:
            self._deadline.cancel()


class _ModelServer(_Server):
    """`service.py`'s server: a budget for connections without a token, and one for those with."""

    daemon_threads = True

    def __init__(self, gateway: ModelGateway, family: int, address: "tuple[str, int]") -> None:
        super().__init__(gateway, family, address)  # type: ignore[arg-type]
        self.RequestHandlerClass = _ModelHandler

    def drain(self, seconds: float) -> None:
        """Give calls in progress a moment to finish and record their usage."""
        deadline = time.monotonic() + seconds
        while self._authenticated and time.monotonic() < deadline:
            time.sleep(0.05)
