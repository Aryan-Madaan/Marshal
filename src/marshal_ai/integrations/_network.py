"""Refuse requests to model providers that don't come through a governed call.

Part of `enable()`. The places Python's HTTP and websocket libraries send a
request from are wrapped; one to a known provider host (or one of
`model_hosts`) is refused unless it happens inside a governed call, or an SDK
method Marshal lets through. Reads and deletes (GET, HEAD, OPTIONS, DELETE)
pass: they send nothing to a model. Only the host and method are audited.

This stops mistakes and ordinary library use, not code that is trying to get
out: gRPC, C HTTP libraries (pycurl, curl_cffi), subprocesses, raw sockets,
IP addresses, hosts not listed here and code that undoes the patch all go
around it. That needs a gateway and a firewall rule."""

from __future__ import annotations

import contextvars
import inspect
import re
from functools import lru_cache, wraps
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlsplit

from marshal_ai.integrations._imports import when_imported

# True while a governed call, or an SDK method Marshal lets through, is running.
PASS: contextvars.ContextVar[bool] = contextvars.ContextVar("marshal_network_pass", default=False)

_HOSTS = frozenset({
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
    "api.mistral.ai", "codestral.mistral.ai", "api.cohere.com", "api.cohere.ai", "api.groq.com", "api.together.xyz",
    "api.together.ai", "api.fireworks.ai", "openrouter.ai", "api.deepseek.com", "api.x.ai", "api.perplexity.ai",
    "api-inference.huggingface.co", "router.huggingface.co", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com",
    "dashscope-us.aliyuncs.com", "api.cerebras.ai", "api.sambanova.ai", "api.replicate.com",
    "integrate.api.nvidia.com", "api.deepinfra.com", "api.voyageai.com", "api.ai21.com", "api.moonshot.ai",
    "api.elevenlabs.io", "api.deepgram.com", "api.jina.ai",
})
_PATTERNS = re.compile("|".join((
    r".+\.api\.openai\.com",  # regional: eu., us.
    r".+\.(openai\.azure\.com|services\.ai\.azure\.com|cognitiveservices\.azure\.com)",
    r".+\.(models|inference)\.ai\.azure\.com",
    r"[a-z0-9-]+-aiplatform\.googleapis\.com",
    r"aiplatform\.[a-z0-9-]+\.rep\.googleapis\.com",
    r"bedrock(-agent)?-runtime(-fips)?\.[a-z0-9-]+\.(amazonaws\.com(\.cn)?|api\.aws)",
    r"bedrock-mantle\.[a-z0-9-]+\.api\.aws",
    r".+\.endpoints\.huggingface\.cloud",
    r"inference\.generativeai\.[a-z0-9-]+\.oci\.oraclecloud\.com",
)))
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "DELETE"})


def normalize_host(host: Any) -> str:
    """Lower case, no trailing dot or brackets, non-ASCII dots and letters as DNS would read them."""
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    host = str(host)
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    return host.strip("[]").rstrip(".").lower()


def is_provider_host(host: str) -> bool:
    name = normalize_host(host)
    return name in _HOSTS or _PATTERNS.fullmatch(name) is not None


def _entry(value: str) -> str:
    """A `model_hosts` or `host:` value as "name" or "name:port"."""
    parts = urlsplit(value if "//" in value else f"//{value}")
    if not parts.hostname:
        raise ValueError(f"not a host name: {value!r}")
    return normalize_host(parts.hostname) + (f":{parts.port}" if parts.port else "")


class _Gate:
    def __init__(self, refuse: Callable[[str, str, bool], None], model_hosts: Iterable[str],
                 opted_out: Iterable[str], in_governed_call: Callable[[], bool]) -> None:
        self.refuse = refuse  # (method, host, opted out) -> records, and raises unless let through
        self.model_hosts = frozenset(map(_entry, model_hosts))
        self.opted_out = frozenset(map(_entry, opted_out))
        self.in_governed_call = in_governed_call
        self.listed = lru_cache(maxsize=1024)(self._listed)  # every request in the process asks

    def _listed(self, host: Any, port: Any) -> Optional[tuple[str, str]]:
        """(name, name:port) if requests there are checked."""
        name = normalize_host(host)
        with_port = f"{name}:{port}"
        if is_provider_host(name) or name in self.model_hosts or with_port in self.model_hosts:
            return name, with_port
        return None

    def check(self, method: Any, host: Any, port: Any, websocket: bool = False) -> None:
        found = self.listed(host, port) if host else None
        if found is None:
            return
        name, with_port = found
        method = method.decode("ascii", "replace") if isinstance(method, bytes) else str(method)
        if method.upper() in _READ_METHODS and not websocket:
            return
        if PASS.get() or self.in_governed_call():
            return
        self.refuse("WEBSOCKET" if websocket else method.upper()[:10], name,
                    name in self.opted_out or with_port in self.opted_out)


_gate: Optional[_Gate] = None


def active() -> bool:
    return _gate is not None


def passing(original: Callable) -> Callable:
    """`original`, whose own requests are allowed."""
    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        @wraps(original)
        async def run_async(*args, **kwargs):
            token = PASS.set(True)
            try:
                return await original(*args, **kwargs)
            finally:
                PASS.reset(token)

        return run_async

    @wraps(original)
    def run(*args, **kwargs):
        token = PASS.set(True)
        try:
            return original(*args, **kwargs)
        finally:
            PASS.reset(token)

    return run


def _upgrade(headers: Any) -> bool:
    items = headers.items() if hasattr(headers, "items") else headers
    return any(k.lower() in (b"upgrade", "upgrade") and v.lower() in (b"websocket", "websocket") for k, v in items)


def _http_client(original: Callable) -> Callable:
    def putrequest(self, method, url, *args, **kwargs):
        if _gate is not None:
            if url[:7].lower() in ("http://", "https:/"):  # the absolute form, sent to a forwarding proxy
                parts = urlsplit(url)
                host, port = parts.hostname, parts.port or (443 if parts.scheme.lower() == "https" else 80)
            else:
                tunnel = getattr(self, "_tunnel_host", None)
                host, port = (tunnel, self._tunnel_port) if tunnel else (self.host, self.port)
            _gate.check(method, host, port)
        return original(self, method, url, *args, **kwargs)

    return putrequest


def _check_httpcore(request: Any) -> None:
    if _gate is not None:
        url = request.url
        port = url.port or (443 if url.scheme in (b"https", b"wss") else 80)
        _gate.check(request.method, url.host, port,
                    websocket=url.scheme in (b"ws", b"wss") or _upgrade(request.headers))


def _httpcore_sync(original: Callable) -> Callable:
    def handle_request(self, request):
        _check_httpcore(request)
        return original(self, request)

    return handle_request


def _httpcore_async(original: Callable) -> Callable:
    async def handle_async_request(self, request):
        _check_httpcore(request)
        return await original(self, request)

    return handle_async_request


def _aiohttp(original: Callable) -> Callable:
    async def send(self, *args, **kwargs):  # once per redirect hop
        if _gate is not None:
            _gate.check(self.method, self.url.host, self.url.port, websocket=_upgrade(self.headers))
        return await original(self, *args, **kwargs)

    return send


def _websockets_sync(original: Callable) -> Callable:
    # The handshake method, not the protocol's `send_request`: websockets would turn a refusal raised there
    # into "connection closed".
    def handshake(self, *args, **kwargs):
        if _gate is not None:
            _gate.check("GET", self.protocol.uri.host, self.protocol.uri.port, websocket=True)
        return original(self, *args, **kwargs)

    return handshake


def _websockets_async(original: Callable) -> Callable:
    async def handshake(self, *args, **kwargs):
        if _gate is not None:
            _gate.check("GET", self.protocol.uri.host, self.protocol.uri.port, websocket=True)
        return await original(self, *args, **kwargs)

    return handshake


def _websockets_legacy(original: Callable) -> Callable:
    async def handshake(self, wsuri, *args, **kwargs):
        if _gate is not None:
            _gate.check("GET", wsuri.host, wsuri.port, websocket=True)
        return await original(self, wsuri, *args, **kwargs)

    return handshake


def _websocket_client(original: Callable) -> Callable:
    def connect(self, url, **options):
        if _gate is not None:
            parts = urlsplit(url)
            _gate.check("GET", parts.hostname, parts.port or (443 if parts.scheme == "wss" else 80), websocket=True)
        return original(self, url, **options)

    return connect


# module -> (class, method, wrapper)
_POINTS = {
    "http.client": (("HTTPConnection", "putrequest", _http_client),),
    **{f"{name}{side}": ((cls, method, wrap),) for name in ("httpcore", "httpcore2") for side, cls, method, wrap in (
        ("._sync.connection_pool", "ConnectionPool", "handle_request", _httpcore_sync),
        ("._async.connection_pool", "AsyncConnectionPool", "handle_async_request", _httpcore_async),
    )},
    "aiohttp.client_reqrep": (("ClientRequest", "send", _aiohttp),),
    "websockets.sync.client": (("ClientConnection", "handshake", _websockets_sync),),
    "websockets.asyncio.client": (("ClientConnection", "handshake", _websockets_async),),
    "websockets.legacy.client": (("WebSocketClientProtocol", "handshake", _websockets_legacy),),
    "websocket._core": (("WebSocket", "connect", _websocket_client),),
}


def install(
    patch: Callable[..., None],
    refuse: Callable[[str, str, bool], None],
    model_hosts: Iterable[str],
    opted_out: Iterable[str],
    in_governed_call: Callable[[], bool],
) -> None:
    """Start checking. `patch` is the integration's method patcher, so that
    `disable_all()` restores these with the rest."""
    global _gate
    first = _gate is None
    _gate = _Gate(refuse, model_hosts, opted_out, in_governed_call)
    if not first:
        return
    for module_name, points in _POINTS.items():
        def apply(module: Any, points: tuple = points) -> None:
            for cls, method, wrap in points:
                patch(getattr(module, cls), method, wrap, refuses=True)

        when_imported(module_name, apply)


def uninstall() -> None:
    global _gate
    _gate = None
