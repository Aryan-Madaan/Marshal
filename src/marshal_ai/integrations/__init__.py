"""One-line, framework-agnostic model governance.

`marshal_ai.integrations.enable(guard, principal)` patches whichever of the
OpenAI, Anthropic, and Google GenAI (Gemini) Python SDK clients are
installed, so *any* framework built on top of them — LangChain, LangGraph,
CrewAI, AutoGen, or a raw script — gets model governance transparently,
without touching the framework's own code. This includes Google's Agent
Development Kit (ADK) specifically: ADK's default path for `LlmAgent`
calls Gemini through `google-genai` directly, not through LiteLLM or the
`openai`/`anthropic` clients — verified against ADK's own source and
docs, not assumed — so the Google GenAI patch below is what actually
governs a native Gemini-backed ADK agent. (ADK configured with `LiteLlm`
reaches OpenAI through that SDK's client, which is covered, but reaches
Anthropic and Gemini with LiteLLM's own HTTP client, which is not.)

    import marshal_ai.integrations as marshal_integrations
    from marshal_ai import AllowlistModelPolicy, ModelCandidate, ModelGuard, Principal

    guard = ModelGuard(policy=AllowlistModelPolicy({
        "gpt-4o": [ModelCandidate("gpt-4o-mini")],  # e.g. route down to a cheaper model
    }))
    marshal_integrations.enable(guard, Principal(id="service-account"))

    # anything below this line — including code inside a framework you
    # didn't write — is now governed:
    import openai
    openai.OpenAI().chat.completions.create(model="gpt-4o", messages=[...])
    # actually calls "gpt-4o-mini" — resolved and audited by `guard`

What this patches: every public method of every API resource in the three
SDKs (openai, anthropic including its Bedrock and Vertex clients,
google-genai; sync and async), found by walking the installed SDK. Each is
one of three things:

- governed: it names a model and Marshal can act on the request — chat,
  Responses, completions, embeddings, images, audio, moderations, video
  creation, token counting, messages, content generation and caches. A call
  that names no model is refused.
- the clients' low-level `post`, which LiteLLM calls directly: governed for
  chat, Responses, embeddings, completions and messages, otherwise refused
  (`openai.client.post` in `allow_ungoverned`).
- harmless (`_surface.HARMLESS`): it reads, cancels or deletes what is
  already yours. Left alone.
- refused: everything else — batches, files, uploads, fine-tuning,
  assistants, realtime and live sessions, agents, administration, and any
  method a newer SDK adds. It raises `ModelCallDenied` and is audited. To let
  named endpoints through unchecked, pass
  `allow_ungoverned={"openai.files.create"}`; each use is audited.

`patched_methods()` lists what's governed, so a deployment can assert
coverage at startup instead of assuming it. Not covered: your own HTTP
calls, and libraries that don't use these SDKs' clients (LiteLLM as a
library reaches Anthropic and Gemini with its own HTTP client).

`extra_body` may not carry `model`, the prompt or tools: the SDKs let it
override what was checked.

Streams (`create(stream=True)`, the `stream()` managers and
`generate_content_stream`) are governed like any other call, reported once
when the stream ends rather than when the method returns:

- chunks pass through unchanged and unbuffered; openai and anthropic
  callers still get the SDK's own stream object, helpers included.
- usage, outcome (success, or the classified error if the stream raises),
  total latency and time to first token are recorded, and the text received
  is scanned and egress-checked. Text is only retained for that if a
  scanner or egress allowlist is configured. A stream closed or dropped
  early counts as a success.
- openai chat completions only reports usage on request, so
  `stream_options={"include_usage": True}` is added when the caller didn't
  set it, and the extra usage-only chunk is withheld from the caller.
- without the provider's final count (abandoned early, or a server that
  sends none) usage is estimated at ~4 characters per token and the audit
  entry says `estimated`.
- a stream that is dropped without being read to the end or closed (and a
  Google stream that is closed early) is counted by the next governed call,
  or at exit, once Python has collected it.
- resuming a response with `responses.stream(response_id=)` isn't reported
  again: it makes no new model call.

`.with_raw_response` and `.with_streaming_response` (openai and anthropic,
`create` and `parse`) are accounted for too — frameworks such as
langchain-openai make ordinary calls through them:

- a body the SDK already read is parsed right away (`parse()` caches, so the
  caller gets the same object); if that fails, usage is estimated.
- an unread body (`stream=True`, or `.with_streaming_response`) is never read
  on the caller's behalf. It's accounted for when the caller calls `parse()`.
  Otherwise usage is an estimate, recorded when the response is closed or
  collected: the prompt, plus the size of any non-streamed body downloaded.
  So reading a stream's raw bytes yourself doesn't count its completion
  tokens, and skips completion scanning.
- `stream_options` is added for `.with_raw_response` streams, so raw lines
  include the usage-only chunk; `.with_streaming_response` requests are left
  as written, so their usage is an estimate unless you ask for it.

A `with_raw_response` wrapper taken from the SDK before `enable()` still holds
the unpatched method and isn't governed.

What gets governed on each call: the requested `model` on every
outbound call, substituted for whatever the guard resolves it to, with
usage from the real response auto-reported via `guard.record_usage`, and
the call's actual outcome — success or failure, and latency — auto-
reported via `guard.record_outcome` so reliability-tracking policies
like `CircuitBreakerPolicy` see real deployment health, not just static
routing config. A failure is classified into a short category (timeout,
rate-limited, connection error, server error) from the real SDK exception
raised, then **re-raised unchanged** — this layer only ever observes a
failure, it never swallows or alters one. It deliberately
does *not* attempt to intercept tool-call execution here — that happens
inside each framework's own dispatch code, which SDK patching can't
honestly reach. Tool calls are governed through each framework's native
hook instead (`marshal_ai.integrations.langchain`, `.claude_agent_sdk`,
`.adk`, `.openai_agents`, `.litellm`), all built on `ToolGovernor`, or
with `ToolGuard` around your own tool functions.

Known cost of this approach (documented, not hidden): monkeypatching an
SDK's client class breaks silently on breaking changes to that SDK's
internals. `enable()` patches by exact class/method reference, resolved at
call time — if a future SDK major version renames or restructures these,
`enable()` will raise ImportError/AttributeError immediately rather than
patching nothing silently, but it will need updating.

Provider-hosted tools (`hosted_tools=`): tools the *provider* executes —
OpenAI's `web_search`/`file_search`/hosted `mcp`/`code_interpreter`,
Anthropic's server tools and MCP connector, Gemini's `google_search`/
`code_execution`/`url_context` — run on the provider's infrastructure, so
no client-side wrapper (`ToolGuard`, `GovernedMCPSession`) ever sees
them execute. The one place they can be governed is the request that
enables them. Pass `hosted_tools={"web_search"}` and any request enabling
a hosted tool outside that set raises `ModelCallDenied` before it's sent;
`hosted_tools=set()` forbids them all. `None` (the default) leaves them
unchecked, for backward compatibility.

Egress (`egress_allowlist=`): a `marshal_ai.egress.EgressAllowlist`. Any
hosted MCP server URL in a request must be on it (else `ModelCallDenied`),
and completions are scanned for links/images to other hosts — audited as
`EgressEntry` records (the response already exists, so there's nothing
left to block; sanitize before rendering with `allowlist.sanitize()`).

Optional sensitive-data scanning (`scanner=`): this SDK-patch layer is the
only place in Marshal that ever sees actual prompt/completion *text*
(`RetrievalGuard`/`ToolGuard`/`ModelGuard` govern document metadata, tool
arguments, and model names — never message content). Passing a
`marshal_ai.sensitive.SensitiveDataScanner` here scans outbound prompts
*before* the network call — a blocking detector (default: hardcoded
credentials, not PII) raises `ModelCallDenied` before any request is sent,
the same exception an unrouted model would raise — and scans inbound
completions afterward, audit-only (the call already happened; there's
nothing left to block, only to flag). See `marshal_ai.sensitive` for why
detection is regex-based rather than another LLM call.
"""

from __future__ import annotations

import contextvars
import hashlib
import inspect
import re
import sys
import time
from typing import Any, Callable, Iterable, Optional, Union

from marshal_ai.egress import EgressAllowlist, host_of, write_egress_finding
from marshal_ai.integrations._governor import GovernorResult, ToolGovernor
from marshal_ai.integrations._streams import (
    CHUNK_READERS,
    GovernedStreamManager,
    StreamAccount,
    arelay,
    flush_dropped,
    instrument,
    relay,
    watch_response,
)
from marshal_ai.integrations._surface import HARMLESS, walk
from marshal_ai.models import ModelCallDenied, ModelCallEntry, ModelGuard
from marshal_ai.policy import Principal
from marshal_ai.sensitive import DEFAULT_BLOCK_DETECTORS, SensitiveDataScanner, write_finding

PrincipalSource = Union[Principal, Callable[[], Principal]]

_patched: list[tuple[object, str, Callable]] = []  # (cls, attr_name, original) for disable()

# True while a governed call is in progress in this context. SDK methods
# call each other internally — openai's `responses.stream()` ends up in
# `responses.create()` once its stream manager is entered — and that inner
# call must pass straight through: the request was already governed, and
# governing it again would re-resolve an already-resolved model name.
_IN_GOVERNED_CALL: contextvars.ContextVar[bool] = contextvars.ContextVar("marshal_in_governed_call", default=False)


def _resolve_principal(source: PrincipalSource) -> Principal:
    if isinstance(source, Principal):
        return source
    return source()


def _extract_text_from_messages(messages) -> str:
    """Best-effort text extraction covering both providers' message shapes:
    OpenAI's `content` is a string or a list of `{"type": "text", "text":
    ...}` blocks; Anthropic's is the same list-of-blocks shape. Non-text
    blocks (images, tool calls) are skipped, not guessed at."""
    if not messages:
        return ""
    parts = []
    for message in messages:
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict):
                    text = block.get("text")
                    if isinstance(text, str):
                        parts.append(text)
    return "\n".join(parts)


def _extract_text_from_google_contents(contents) -> str:
    """`google-genai`'s `contents=` kwarg has a different shape from
    `messages=`: a plain string, a `Content`/`ContentDict` (`{"parts":
    [...], "role": ...}`), a `Part`/`PartDict`, or a list of any of
    those — verified against `google.genai.types.Content`/`Part`'s real
    fields (`Content.parts: list[Part]`, `Part.text: Optional[str]`), not
    guessed. Non-text parts (images, function calls) are skipped."""
    if contents is None:
        return ""
    if isinstance(contents, str):
        return contents
    if isinstance(contents, list):
        return "\n".join(_extract_text_from_google_contents(c) for c in contents)
    if isinstance(contents, dict):
        parts = contents.get("parts")
    else:
        parts = getattr(contents, "parts", None)
    if not parts:
        return ""
    texts = []
    for part in parts:
        if isinstance(part, str):
            texts.append(part)
        elif isinstance(part, dict):
            text = part.get("text")
            if isinstance(text, str):
                texts.append(text)
        else:
            text = getattr(part, "text", None)
            if isinstance(text, str):
                texts.append(text)
    return "\n".join(texts)


def _extract_openai_prompt_text(kwargs: dict) -> str:
    return _extract_text_from_messages(kwargs.get("messages"))


def _extract_anthropic_prompt_text(kwargs: dict) -> str:
    return _extract_text_from_messages(kwargs.get("messages"))


def _extract_openai_responses_prompt_text(kwargs: dict) -> str:
    """Responses API `input=` is a string or a list of items: messages
    (`{"role", "content": str | [{"type": "input_text", "text": ...}]}`)
    and tool results fed back in (`{"type": "function_call_output",
    "output": ...}`) — the latter are exactly where untrusted content
    re-enters a conversation, so they're scanned too. `instructions=` is
    the system prompt."""
    parts = []
    instructions = kwargs.get("instructions")
    if isinstance(instructions, str):
        parts.append(instructions)
    value = kwargs.get("input")
    if isinstance(value, str):
        parts.append(value)
    elif isinstance(value, list):
        parts.append(_extract_text_from_messages(value))
        for item in value:
            output = item.get("output") if isinstance(item, dict) else getattr(item, "output", None)
            if isinstance(output, str):
                parts.append(output)
    return "\n".join(p for p in parts if p)


def _extract_google_prompt_text(kwargs: dict) -> str:
    return _extract_text_from_google_contents(kwargs.get("contents"))


def _extract_openai_completion_text(response) -> str:
    choices = getattr(response, "choices", None) or []
    parts = []
    for choice in choices:
        message = getattr(choice, "message", None)
        text = getattr(message, "content", None) if message is not None else None
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def _extract_openai_responses_completion_text(response) -> str:
    # `Response.output_text` is the SDK's own property concatenating every
    # output_text part — verified, not reimplemented.
    text = getattr(response, "output_text", None)
    return text if isinstance(text, str) else ""


def _extract_anthropic_completion_text(response) -> str:
    blocks = getattr(response, "content", None) or []
    parts = []
    for block in blocks:
        text = getattr(block, "text", None)
        if isinstance(text, str):
            parts.append(text)
    return "\n".join(parts)


def _extract_google_completion_text(response) -> str:
    # `GenerateContentResponse.text` is a real, documented property —
    # "the concatenation of all text parts in the response" — verified
    # directly, not reimplemented by guessing at `.candidates` ourselves.
    text = getattr(response, "text", None)
    return text if isinstance(text, str) else ""


# Keys of a request's dicts and objects that hold text the model will read.
_TEXT_KEYS = ("text", "content", "contents", "parts", "prompt", "output", "instructions", "system_instruction")


def _strings(value: Any, depth: int = 0) -> list[str]:
    if isinstance(value, str):
        return [value]
    if depth >= 6 or value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [s for item in value for s in _strings(item, depth + 1)]
    return [s for key in _TEXT_KEYS for s in _strings(_field(value, key), depth + 1)]


def _extract_openai_other_prompt_text(kwargs: dict) -> str:
    return "\n".join(s for key in ("instructions", "input", "prompt", "questions") for s in _strings(kwargs.get(key)))


def _extract_google_other_prompt_text(kwargs: dict) -> str:
    return "\n".join(s for key in ("contents", "prompt", "source", "config") for s in _strings(kwargs.get(key)))


def _extract_openai_other_completion_text(response) -> str:
    choices = getattr(response, "choices", None)
    if choices:  # legacy completions
        return "\n".join(t for c in choices if isinstance(t := getattr(c, "text", None), str))
    # Only a parsed model: a binary (audio) response has a `.text` that decodes the bytes.
    text = getattr(response, "text", None) if hasattr(response, "model_dump") else None
    return text if isinstance(text, str) else ""


def _scan_prompt_or_raise(
    scanner: Optional[SensitiveDataScanner],
    block_detectors: frozenset[str],
    guard: ModelGuard,
    principal: Principal,
    requested_model: Optional[str],
    kwargs: dict,
    extract_prompt_text: Callable[[dict], str],
) -> None:
    if scanner is None:
        return
    text = extract_prompt_text(kwargs)
    findings = scanner.scan(text)
    blocking = [f for f in findings if f.detector in block_detectors]
    location = requested_model or "?"
    if blocking:
        write_finding(guard.audit_log, principal, "model_prompt", location, blocking, "blocked")
        names = ", ".join(sorted({f.detector for f in blocking}))
        raise ModelCallDenied(location, f"blocked: sensitive data detected in prompt ({names})")
    non_blocking = [f for f in findings if f.detector not in block_detectors]
    if non_blocking:
        write_finding(guard.audit_log, principal, "model_prompt", location, non_blocking, "audited_only")


def _scan_completion(
    scanner: Optional[SensitiveDataScanner],
    guard: ModelGuard,
    principal: Principal,
    model: Optional[str],
    text: str,
) -> None:
    if scanner is None or not text:
        return
    findings = scanner.scan(text)
    if findings:
        write_finding(guard.audit_log, principal, "model_completion", model or "?", findings, "audited_only")


def _classify_openai_or_anthropic_error(exc: BaseException, provider: str) -> str:
    """openai and anthropic expose identical exception class names
    (verified directly, not assumed) — one branch covers both. Order
    matters: their own hierarchy has APITimeoutError as a subclass of
    APIConnectionError, and RateLimitError/InternalServerError as
    subclasses of APIStatusError, so the more specific checks run first."""
    try:
        sdk = __import__(provider)
    except ImportError:
        return "other"
    if isinstance(exc, sdk.APITimeoutError):
        return "timeout"
    if isinstance(exc, sdk.RateLimitError):
        return "rate_limited"
    if isinstance(exc, sdk.APIConnectionError):
        return "connection_error"
    if isinstance(exc, sdk.APIStatusError):
        status = getattr(exc, "status_code", None) or 0
        return "server_error" if status >= 500 else "other"
    return _classify_transport_error(exc)


def _classify_transport_error(exc: BaseException) -> str:
    """A connection lost mid-stream can surface as the HTTP library's own
    exception, unwrapped by the SDK."""
    for name in ("httpx2", "httpx"):
        transport = sys.modules.get(name)
        if transport is not None and isinstance(exc, transport.TimeoutException):
            return "timeout"
        if transport is not None and isinstance(exc, transport.TransportError):
            return "connection_error"
    return "other"


def _classify_google_error(exc: BaseException) -> str:
    """`google-genai` has a genuinely different exception shape from
    openai/anthropic (verified directly, not assumed): no
    APITimeoutError/RateLimitError/APIConnectionError class names at
    all — `APIError`/`ClientError`/`ServerError` carry a `.code` (the
    HTTP status), and network-level failures surface as the underlying
    transport's own exceptions (`google-genai` uses `httpx` for its
    async client and `requests` for its sync client — verified in
    `_api_client.py` — both are hard dependencies of `google-genai`
    itself, not optional)."""
    import httpx
    import requests
    from google.genai import errors as google_errors

    if isinstance(exc, (httpx.TimeoutException, requests.exceptions.Timeout)):
        return "timeout"
    if isinstance(exc, (httpx.ConnectError, requests.exceptions.ConnectionError)):
        return "connection_error"
    if isinstance(exc, google_errors.APIError):
        code = getattr(exc, "code", None) or 0
        if code == 429:
            return "rate_limited"
        if code >= 500:
            return "server_error"
    return _classify_transport_error(exc)


def _classify_error(exc: BaseException, provider: str) -> str:
    """Best-effort classification of a real downstream call failure into a
    short, audit-safe category — never guessed from the exception's
    message text, which could embed request details that shouldn't land
    in an audit trail."""
    if provider == "google":
        try:
            return _classify_google_error(exc)
        except ImportError:
            return "other"
    return _classify_openai_or_anthropic_error(exc, provider)


ExtractPromptText = Callable[[dict], str]
ExtractText = Callable[[object], str]
ReportUsage = Callable[[ModelGuard, Principal, object], None]


def _report_openai_usage(guard: ModelGuard, principal: Principal, response) -> None:
    usage = getattr(response, "usage", None)
    model = getattr(response, "model", None)
    if usage is not None and model is not None:
        guard.record_usage(
            principal,
            model,
            prompt_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            completion_tokens=getattr(usage, "completion_tokens", 0) or 0,
        )


def _report_openai_responses_usage(guard: ModelGuard, principal: Principal, response) -> None:
    usage = getattr(response, "usage", None)
    model = getattr(response, "model", None)
    if usage is not None and model is not None:
        guard.record_usage(
            principal,
            model,
            prompt_tokens=getattr(usage, "input_tokens", 0) or 0,
            completion_tokens=getattr(usage, "output_tokens", 0) or 0,
        )


def _report_anthropic_usage(guard: ModelGuard, principal: Principal, response) -> None:
    usage = getattr(response, "usage", None)
    model = getattr(response, "model", None)
    if usage is not None and model is not None:
        guard.record_usage(
            principal,
            model,
            prompt_tokens=getattr(usage, "input_tokens", 0) or 0,
            completion_tokens=getattr(usage, "output_tokens", 0) or 0,
        )


def _usage_counts(usage: Any) -> Optional[tuple[int, int]]:
    """(prompt, completion) tokens under either of the names openai uses."""
    counts = [
        next((v for name in names if isinstance(v := getattr(usage, name, None), int)), None)
        for names in (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens"))
    ]
    return None if counts == [None, None] else (counts[0] or 0, counts[1] or 0)


def _report_token_usage(guard: ModelGuard, principal: Principal, response) -> None:
    counts = _usage_counts(getattr(response, "usage", None))
    model = getattr(response, "model", None)
    if counts is not None and model is not None:
        guard.record_usage(principal, model, prompt_tokens=counts[0], completion_tokens=counts[1])


def _report_google_usage(guard: ModelGuard, principal: Principal, response) -> None:
    # `GenerateContentResponseUsageMetadata` field names verified directly
    # against the installed SDK, not guessed — no `.usage`/`.model` at the
    # top level the way openai/anthropic have; it's `.usage_metadata` and
    # `.model_version`.
    usage = getattr(response, "usage_metadata", None)
    model = getattr(response, "model_version", None)
    if usage is not None and model is not None:
        guard.record_usage(
            principal,
            model,
            prompt_tokens=getattr(usage, "prompt_token_count", 0) or 0,
            completion_tokens=getattr(usage, "candidates_token_count", 0) or 0,
        )


def _field(obj: Any, name: str) -> Any:
    return obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)


# Tool types the *client* executes; everything else in a request's tool
# list is run by the provider.
_CLIENT_TOOL_TYPES = {None, "function", "custom"}


def _openai_hosted_tools(kwargs: dict) -> tuple[set[str], list[str]]:
    names: set[str] = set()
    urls: list[str] = []
    for tool in kwargs.get("tools") or []:
        tool_type = _field(tool, "type")
        if tool_type in _CLIENT_TOOL_TYPES:
            continue
        names.add(str(tool_type))
        if tool_type == "mcp":
            url = _field(tool, "server_url")
            if isinstance(url, str):
                urls.append(url)
    return names, urls


_DATED_SUFFIX = re.compile(r"_\d{8}$")


def _anthropic_hosted_tools(kwargs: dict) -> tuple[set[str], list[str]]:
    names: set[str] = set()
    urls: list[str] = []
    for tool in kwargs.get("tools") or []:
        tool_type = _field(tool, "type")
        if tool_type in _CLIENT_TOOL_TYPES:
            continue
        # "web_search_20250305" -> "web_search": allowlists name the tool,
        # not the dated revision.
        names.add(_DATED_SUFFIX.sub("", str(tool_type)))
    for server in kwargs.get("mcp_servers") or []:
        names.add("mcp")
        url = _field(server, "url")
        if isinstance(url, str):
            urls.append(url)
    return names, urls


_GOOGLE_HOSTED_FIELDS = (
    "google_search", "google_search_retrieval", "code_execution", "url_context",
    "enterprise_web_search", "google_maps", "computer_use", "file_search",
)


def _google_hosted_tools(kwargs: dict) -> tuple[set[str], list[str]]:
    config = kwargs.get("config")
    tools = _field(config, "tools") if config is not None else None
    names: set[str] = set()
    for tool in tools or []:
        for name in _GOOGLE_HOSTED_FIELDS:
            if _field(tool, name) is not None:
                names.add(name)
    return names, []


ExtractHostedTools = Callable[[dict], tuple[set[str], list[str]]]


# What actually differs between providers at this layer: how to pull
# prompt text out of the request kwargs (`messages=` vs. `contents=`),
# how to pull completion text out of the (differently-shaped) response
# object, and which usage field names each one uses. Everything else —
# principal resolution, prompt scanning, model substitution, calling
# `original` sync or async, completion scanning — is identical, so it
# lives once in `_make_wrapper` below instead of once per provider.
# Adding a fourth provider means adding one entry here, not copy-pasting
# a wrapper.
_PROVIDER_ADAPTERS: dict[str, tuple[ExtractPromptText, ExtractText, ReportUsage, ExtractHostedTools]] = {
    "openai": (
        _extract_openai_prompt_text, _extract_openai_completion_text, _report_openai_usage,
        _openai_hosted_tools,
    ),
    "openai_responses": (
        _extract_openai_responses_prompt_text, _extract_openai_responses_completion_text,
        _report_openai_responses_usage, _openai_hosted_tools,
    ),
    "anthropic": (
        _extract_anthropic_prompt_text, _extract_anthropic_completion_text, _report_anthropic_usage,
        _anthropic_hosted_tools,
    ),
    "google": (
        _extract_google_prompt_text, _extract_google_completion_text, _report_google_usage,
        _google_hosted_tools,
    ),
    # Completions, embeddings, images, audio and the rest of openai's model calls.
    "openai_other": (
        _extract_openai_other_prompt_text, _extract_openai_other_completion_text, _report_token_usage,
        _openai_hosted_tools,
    ),
    "google_other": (
        _extract_google_other_prompt_text, _extract_google_completion_text, _report_google_usage,
        _google_hosted_tools,
    ),
}
# Counting tokens costs nothing, so no usage is recorded (the model is still checked).
for _provider, _base in (("openai", "openai_other"), ("anthropic", "anthropic"), ("google", "google_other")):
    _PROVIDER_ADAPTERS[f"{_provider}_count"] = _PROVIDER_ADAPTERS[_base]

# endpoint -> (adapter, mode) for every method that is governed. "full" = the
# method returns the response (or, with `stream=True`, the stream); "stream" =
# it returns a stream manager or lazy generator, whose real request happens
# later, inside the returned object.
_GOVERNED: dict[str, tuple[str, str]] = {
    **{
        f"{api}.{method}": (adapter, mode)
        for api, adapter in (
            ("openai.chat.completions", "openai"), ("openai.responses", "openai_responses"),
            ("anthropic.messages", "anthropic"), ("anthropic.beta.messages", "anthropic"),
        )
        for method, mode in (("create", "full"), ("parse", "full"), ("stream", "stream"))
    },
    **{f"openai.{name}": ("openai_responses", "full") for name in (
        "beta.responses.create", "responses.compact", "beta.responses.compact")},
    **{f"openai.{name}": ("openai_other", "full") for name in (
        "completions.create", "embeddings.create", "images.generate", "images.edit", "images.create_variation",
        "audio.speech.create", "audio.transcriptions.create", "audio.translations.create", "moderations.create",
        "videos.create", "decisions.create")},
    **{f"{api}.count_tokens": ("anthropic_count", "full") for api in ("anthropic.messages", "anthropic.beta.messages")},
    **{f"openai.{name}.count": ("openai_count", "full") for name in (
        "responses.input_tokens", "beta.responses.input_tokens")},
    "google.models.generate_content": ("google", "full"),
    "google.models.generate_content_stream": ("google", "stream"),
    **{f"google.{name}": ("google_other", "full") for name in (
        "models.embed_content", "models.generate_images", "models.edit_image", "models.upscale_image",
        "models.recontext_image", "models.segment_image", "models.generate_videos", "caches.create")},
    **{f"google.models.{name}": ("google_count", "full") for name in ("count_tokens", "compute_tokens")},
}


def _max_output_tokens(kwargs: dict) -> Optional[int]:
    for key in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
        value = kwargs.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    config = kwargs.get("config")
    value = _field(config, "max_output_tokens") if config is not None else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _request_context(kwargs: dict, extract_prompt_text: "ExtractPromptText") -> dict[str, Any]:
    """What model policies can use about this request without seeing its
    content: a fingerprint of the prompt (for runaway-loop detection) and
    rough token estimates (for estimate-before-call budgets). The prompt
    text itself never leaves this function."""
    text = extract_prompt_text(kwargs)
    context: dict[str, Any] = {
        "prompt_fingerprint": hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(),
        "estimated_prompt_tokens": (len(text) + 3) // 4,
    }
    max_output = _max_output_tokens(kwargs)
    if max_output is not None:
        context["max_output_tokens"] = max_output
    return context


def _deny_hosted(guard: ModelGuard, principal: Principal, requested: Optional[str], reason: str) -> None:
    location = requested or "?"
    guard.audit_log.write(
        ModelCallEntry(
            timestamp=time.time(),
            principal_id=principal.id,
            logical_name=location,
            resolved_model=None,
            outcome="deny",
            reason=reason,
            on_behalf_of=principal.delegation_chain,
        )
    )
    raise ModelCallDenied(location, reason)


def _check_hosted_tools(
    guard: ModelGuard,
    principal: Principal,
    requested: Optional[str],
    kwargs: dict,
    extract_hosted: ExtractHostedTools,
    hosted_tools: Optional[frozenset[str]],
    egress: Optional[EgressAllowlist],
) -> None:
    if hosted_tools is None and egress is None:
        return
    names, urls = extract_hosted(kwargs)
    if hosted_tools is not None:
        refused = sorted(names - hosted_tools)
        if refused:
            _deny_hosted(guard, principal, requested, f"provider-hosted tool(s) not allowed: {', '.join(refused)}")
    if egress is not None:
        refused_hosts = sorted({host for host in map(host_of, urls) if not egress.is_allowed(host)})
        if refused_hosts:
            _deny_hosted(
                guard, principal, requested,
                f"hosted MCP server host(s) not on the egress allowlist: {', '.join(refused_hosts)}",
            )


def _refuse(guard: ModelGuard, principal: Principal, endpoint: str, reason: str) -> None:
    """Refuse something Marshal can't check (in shadow mode: record it and let it through)."""
    shadow = guard._mode == "shadow"
    _audit_endpoint(guard, principal, endpoint, "deny", reason, shadow)
    if not shadow:
        raise ModelCallDenied(endpoint, reason)


def _audit_endpoint(
    guard: ModelGuard, principal: Principal, endpoint: str, outcome: str, reason: str, shadow: bool = False
) -> None:
    guard.audit_log.write(
        ModelCallEntry(
            timestamp=time.time(), principal_id=principal.id, logical_name=endpoint, resolved_model=None,
            outcome=outcome, reason=reason, shadow=shadow, on_behalf_of=principal.delegation_chain,
        )
    )


def _let_through_or_refuse(
    guard: ModelGuard, principal: Principal, endpoint: str, allowed: frozenset[str], why: str
) -> None:
    if endpoint in allowed:
        _audit_endpoint(guard, principal, endpoint, "allow", "not governed: let through by allow_ungoverned")
    else:
        _refuse(guard, principal, endpoint,
                f"{why}; to let it through unchecked, pass allow_ungoverned={{'{endpoint}'}} to enable()")


# Request fields that `extra_body` would silently override after they were checked.
_CHECKED_FIELDS = frozenset({
    "model", "messages", "input", "prompt", "instructions", "system", "contents", "tools", "mcp_servers",
})


def _overrides(kwargs: dict) -> set[str]:
    options = _field(kwargs.get("config"), "http_options") if kwargs.get("config") is not None else None
    found: set[str] = set()
    for extra in (kwargs.get("extra_body"), _field(options, "extra_body") if options is not None else None):
        if isinstance(extra, dict):
            found |= _CHECKED_FIELDS & extra.keys()
    return found


def _make_refusal(guard: ModelGuard, principal_source: PrincipalSource, original, endpoint: str,
                  allowed: frozenset[str]):
    def check() -> None:
        if not _IN_GOVERNED_CALL.get():  # the SDK's own inner call was already judged
            _let_through_or_refuse(guard, _resolve_principal(principal_source), endpoint, allowed,
                                   "Marshal cannot govern this endpoint")

    if inspect.iscoroutinefunction(inspect.unwrap(original)):
        async def async_refusal(self, *args, **kwargs):
            check()
            return await original(self, *args, **kwargs)

        return async_refusal

    def refusal(self, *args, **kwargs):
        check()
        return original(self, *args, **kwargs)

    return refusal


# The clients' own `post` goes around every method above, and LiteLLM's OpenAI routes use it.
# Paths that can be governed there: the model and the prompt are in the body.
_DIRECT_PATHS = {
    "openai": {
        "/chat/completions": "openai.chat.completions.create", "/responses": "openai.responses.create",
        "/embeddings": "openai.embeddings.create", "/completions": "openai.completions.create",
    },
    "anthropic": {"/v1/messages": "anthropic.messages.create"},
}


def _make_direct(
    guard: ModelGuard,
    principal_source: PrincipalSource,
    original,
    provider: str,
    allowed: frozenset[str],
    govern: Callable[[Callable, str], Callable],
):
    """Wraps a client's `post`/`put`/`patch`. The SDK's own calls pass; anyone
    else's is governed (the paths above) or refused."""
    name = f"{provider}.client.{original.__name__}"

    def from_sdk(module: str) -> bool:
        return _IN_GOVERNED_CALL.get() or module == provider or module.startswith(f"{provider}.")

    def governed(send: Callable, path: Any, kwargs: dict) -> Optional[tuple[Callable, dict]]:
        """(the governed form of `send`, the body it takes), or None to send as is."""
        endpoint = _DIRECT_PATHS[provider].get(path) if original.__name__ == "post" else None
        body, options = kwargs.get("body"), kwargs.get("options") or {}
        if endpoint is None or not isinstance(body, dict) or options.get("extra_json"):
            _let_through_or_refuse(guard, _resolve_principal(principal_source), name, allowed,
                                   f"Marshal cannot govern a direct request to {str(path)[:80]}")
            return None
        return govern(send, endpoint), {**body, "extra_headers": options.get("headers")}

    if inspect.iscoroutinefunction(original):
        async def async_direct(self, path, **kwargs):
            if from_sdk(sys._getframe(1).f_globals.get("__name__", "")):
                return await original(self, path, **kwargs)

            async def send(client, **body):
                body.pop("extra_headers", None)
                return await original(client, path, **{**kwargs, "body": body})

            found = governed(send, path, kwargs)
            if found is None:
                return await original(self, path, **kwargs)
            return await found[0](self, **found[1])

        return async_direct

    def direct(self, path, **kwargs):
        if from_sdk(sys._getframe(1).f_globals.get("__name__", "")):
            return original(self, path, **kwargs)

        def send(client, **body):
            body.pop("extra_headers", None)
            return original(client, path, **{**kwargs, "body": body})

        found = governed(send, path, kwargs)
        if found is None:
            return original(self, path, **kwargs)
        return found[0](self, **found[1])

    return direct


def _make_wrapper(
    guard: ModelGuard,
    principal_source: PrincipalSource,
    original,
    scanner: Optional[SensitiveDataScanner],
    block_detectors: frozenset[str],
    adapter: str,
    mode: str,
    hosted_tools: Optional[frozenset[str]],
    egress: Optional[EgressAllowlist],
    endpoint: str,
    allowed: frozenset[str],
):
    extract_prompt_text, extract_completion_text, report_usage, extract_hosted = _PROVIDER_ADAPTERS[adapter]
    provider = adapter.split("_")[0]

    def _before(kwargs: dict) -> Principal:
        flush_dropped()  # so budgets see what abandoned streams spent
        principal = _resolve_principal(principal_source)
        requested = kwargs.get("model")
        requested = requested if isinstance(requested, str) else None  # openai's `omit` is not a model
        if found := _overrides(kwargs):
            _refuse(guard, principal, endpoint,
                    f"extra_body would override what Marshal checked: {', '.join(sorted(found))}")
        _scan_prompt_or_raise(
            scanner, block_detectors, guard, principal, requested, kwargs, extract_prompt_text
        )
        _check_hosted_tools(guard, principal, requested, kwargs, extract_hosted, hosted_tools, egress)
        if requested is not None:
            kwargs["model"] = guard.resolve(principal, requested, _request_context(kwargs, extract_prompt_text))
        # `responses.stream(response_id=...)` re-reads an existing response: no new model call.
        elif not (mode == "stream" and isinstance(kwargs.get("response_id"), str)):
            _let_through_or_refuse(guard, principal, endpoint, allowed, "the call names no model to check")
        return principal

    def _check_completion(principal: Principal, model: Optional[str], text: str) -> None:
        _scan_completion(scanner, guard, principal, model, text)
        if egress is not None and text:
            findings = egress.check(text)
            write_egress_finding(guard.audit_log, principal, "model_completion", model or "?", findings, "audited_only")

    def _after(principal: Principal, response, kwargs: dict) -> None:
        text = extract_completion_text(response)
        usage = getattr(response, "usage_metadata" if provider == "google" else "usage", None)
        served = getattr(response, "model_version" if provider == "google" else "model", None)
        model = served or kwargs.get("model")
        if adapter.endswith("_count"):
            pass
        elif usage is not None and served is not None:
            report_usage(guard, principal, response)
        elif isinstance(model, str):
            if counts := _usage_counts(usage):  # images and the like report usage without naming the model
                guard.record_usage(principal, model, *counts)
            else:
                # Some servers and endpoints send no usage: estimate, or budgets would never see the call.
                prompt_tokens = _request_context(kwargs, extract_prompt_text)["estimated_prompt_tokens"]
                guard.record_usage(principal, model, prompt_tokens, (len(text or "") + 3) // 4, estimated=True)
        _check_completion(principal, kwargs.get("model"), text)

    def _record(principal: Principal, resolved_model, start: float, exc: Optional[BaseException]) -> None:
        if resolved_model is None:
            return
        latency_ms = (time.monotonic() - start) * 1000
        if exc is None:
            guard.record_outcome(principal, resolved_model, success=True, latency_ms=latency_ms)
        else:
            guard.record_outcome(
                principal, resolved_model, success=False,
                latency_ms=latency_ms, error=_classify_error(exc, provider),
            )

    def _account(principal: Principal, kwargs: dict, start: Optional[float], ask_usage: bool) -> StreamAccount:
        """For a response not in hand when the method returns. Call before the
        request is made: `ask_usage` may add `stream_options`."""
        hide_usage_chunk = False
        if ask_usage and (adapter == "openai" or endpoint == "openai.completions.create"):
            options = kwargs.get("stream_options") or {}
            if "include_usage" not in options:
                kwargs["stream_options"] = {**options, "include_usage": True}
                hide_usage_chunk = True

        def report(account: StreamAccount) -> None:
            model = account.model or account.resolved_model
            whole = account.response
            if getattr(whole, "usage", None) is not None and getattr(whole, "model", None) is not None:
                report_usage(guard, principal, whole)
            # A stream that failed before its first chunk consumed nothing.
            elif model is not None and (account.received or account.error is None):
                prompt_tokens, completion_tokens, estimated = account.usage()
                guard.record_usage(principal, model, prompt_tokens, completion_tokens, estimated=estimated)
            if account.resolved_model is not None:
                guard.record_outcome(
                    principal, account.resolved_model, success=account.error is None,
                    latency_ms=account.latency_ms, error=account.error, ttft_ms=account.ttft_ms,
                )
            separator = "" if adapter == "openai_responses" else "\n"
            text = account.text(separator) if whole is None else extract_completion_text(whole)
            _check_completion(principal, account.resolved_model or account.model, text)

        return StreamAccount(
            read=CHUNK_READERS[adapter],
            report=report,
            classify=lambda exc: _classify_error(exc, provider),
            resolved_model=kwargs.get("model"),
            estimated_prompt_tokens=_request_context(kwargs, extract_prompt_text)["estimated_prompt_tokens"],
            keep_text=scanner is not None or egress is not None,
            hide_usage_chunk=hide_usage_chunk,
            start=start,
        )

    def _stream_types() -> tuple[type, ...]:
        sdk = sys.modules.get(provider)
        return (sdk.Stream, sdk.AsyncStream) if provider != "google" and sdk is not None else ()

    def _pending(principal: Principal, kwargs: dict, start: float) -> tuple[Optional[str], Optional[StreamAccount]]:
        """(raw-response mode, account) — both None for an ordinary call."""
        # Set by `.with_raw_response` ("true"/"raw") and
        # `.with_streaming_response` ("stream"), whose body is often forwarded
        # as-is: that one's request is left as the caller made it.
        raw = (kwargs.get("extra_headers") or {}).get("X-Stainless-Raw-Response")
        streamed = bool(kwargs.get("stream"))
        if not raw and not streamed:
            return None, None
        return raw, _account(principal, kwargs, start, streamed and raw != "stream")

    def _deferred(response: Any, account: Optional[StreamAccount], raw: Optional[str], kwargs: dict) -> bool:
        """True if `account` will report this response once it's been read."""
        if account is None:
            return False
        if raw is None:
            if not isinstance(response, _stream_types()):
                return False
            instrument(response, account)
        elif raw == "stream" or kwargs.get("stream"):
            watch_response(response, account, _stream_types(), bool(kwargs.get("stream")))
        else:
            return False
        return True

    def _read_raw(account: StreamAccount, response: Any, parsed: Any) -> None:
        """A raw response whose body the SDK has already read."""
        account.response = parsed
        if parsed is None:  # unparseable: estimate from its size, never nothing
            account.chars = len(response.http_response.content)
        account.received = True
        account.finish()

    # Decided from the real method, not from which class it's on: e.g.
    # openai's AsyncCompletions.stream is a plain function returning an
    # async stream manager, not a coroutine function. Unwrapped, because the
    # SDKs' argument-checking decorator hides that `create` is one.
    is_async = inspect.iscoroutinefunction(inspect.unwrap(original))

    # Reports every real call *attempt* (success or failure) — what lets
    # CircuitBreakerPolicy see actual deployment health. A call denied
    # during `_before` reports nothing: a governance denial isn't a
    # deployment failure.
    if mode == "stream":
        def _opening(kwargs: dict) -> Optional[StreamAccount]:
            principal = _before(kwargs)
            # `responses.stream(response_id=...)` re-reads an existing response.
            return None if "response_id" in kwargs else _account(principal, kwargs, None, True)

        def _governed(result: Any, account: Optional[StreamAccount]) -> Any:
            if provider == "google":  # a generator: nothing is sent until it's read
                return (arelay if hasattr(result, "__anext__") else relay)(result, account)
            if hasattr(result, "__enter__") or hasattr(result, "__aenter__"):
                return GovernedStreamManager(result, _IN_GOVERNED_CALL, account)
            return result

        if is_async:
            async def async_stream_wrapper(self, *args, **kwargs):
                if _IN_GOVERNED_CALL.get():
                    return await original(self, *args, **kwargs)
                account = _opening(kwargs)
                token = _IN_GOVERNED_CALL.set(True)
                try:
                    result = await original(self, *args, **kwargs)
                except Exception as exc:
                    if account is not None:
                        account.finish(exc)
                    raise
                finally:
                    _IN_GOVERNED_CALL.reset(token)
                return _governed(result, account)

            return async_stream_wrapper

        def stream_wrapper(self, *args, **kwargs):
            if _IN_GOVERNED_CALL.get():
                return original(self, *args, **kwargs)
            account = _opening(kwargs)
            token = _IN_GOVERNED_CALL.set(True)
            try:
                result = original(self, *args, **kwargs)
            finally:
                _IN_GOVERNED_CALL.reset(token)
            return _governed(result, account)

        return stream_wrapper

    if is_async:
        async def wrapper(self, *args, **kwargs):
            if _IN_GOVERNED_CALL.get():
                return await original(self, *args, **kwargs)
            principal = _before(kwargs)
            resolved_model = kwargs.get("model")
            start = time.monotonic()
            raw, account = _pending(principal, kwargs, start)
            token = _IN_GOVERNED_CALL.set(True)
            try:
                response = await original(self, *args, **kwargs)
            except Exception as exc:
                _record(principal, resolved_model, start, exc)
                raise
            finally:
                _IN_GOVERNED_CALL.reset(token)
            if _deferred(response, account, raw, kwargs):
                return response
            if account is not None and raw:
                try:
                    parsed = response.parse()  # cached: the caller's parse() gets this object
                    if inspect.isawaitable(parsed):
                        parsed = await parsed
                except Exception:
                    parsed = None
                _read_raw(account, response, parsed)
                return response
            _record(principal, resolved_model, start, None)
            _after(principal, response, kwargs)
            return response

        return wrapper

    def sync_wrapper(self, *args, **kwargs):
        if _IN_GOVERNED_CALL.get():
            return original(self, *args, **kwargs)
        principal = _before(kwargs)
        resolved_model = kwargs.get("model")
        start = time.monotonic()
        raw, account = _pending(principal, kwargs, start)
        token = _IN_GOVERNED_CALL.set(True)
        try:
            response = original(self, *args, **kwargs)
        except Exception as exc:
            _record(principal, resolved_model, start, exc)
            raise
        finally:
            _IN_GOVERNED_CALL.reset(token)
        if _deferred(response, account, raw, kwargs):
            return response
        if account is not None and raw:
            try:
                parsed = response.parse()  # cached: the caller's parse() gets this object
            except Exception:
                parsed = None
            _read_raw(account, response, parsed)
            return response
        _record(principal, resolved_model, start, None)
        _after(principal, response, kwargs)
        return response

    return sync_wrapper


def _enable_provider(
    provider: str,
    guard: ModelGuard,
    principal: PrincipalSource,
    scanner: Optional[SensitiveDataScanner],
    block_detectors: frozenset[str],
    hosted_tools: Optional[Iterable[str]],
    egress_allowlist: Optional[EgressAllowlist],
    allow_ungoverned: Iterable[str],
) -> bool:
    """Patch the provider's whole API surface: govern, leave alone or refuse.
    Returns False if its SDK isn't installed. If it *is* installed but a
    method Marshal governs is missing (a breaking SDK change), this raises
    rather than silently patching only part of the surface."""
    try:
        # __import__ (not importlib.import_module) so an import hook that
        # hides the SDK is honored.
        __import__("google.genai" if provider == "google" else provider, fromlist=["_"])
    except ImportError:
        return False
    targets = list(walk(provider))
    found = {endpoint for _, _, endpoint in targets}
    missing = sorted(e for e in _GOVERNED if e.startswith(f"{provider}.") and e not in found)
    if missing:
        raise AttributeError(f"{', '.join(missing)} not found — unsupported {provider} SDK version")
    allowed = frozenset(e for e in allow_ungoverned if e.startswith(f"{provider}."))
    low_level = {f"{provider}.client.{name}" for name in ("post", "put", "patch")} if provider in _DIRECT_PATHS else set()
    if unknown := sorted(allowed - found - low_level):
        raise ValueError(f"allow_ungoverned names no such endpoint: {', '.join(unknown)}")
    hosted = frozenset(hosted_tools) if hosted_tools is not None else None
    for cls, method, endpoint in targets:
        if endpoint in _GOVERNED:
            adapter, mode = _GOVERNED[endpoint]
            _patch_method(cls, method, lambda original: _make_wrapper(
                guard, principal, original, scanner, block_detectors, adapter, mode, hosted, egress_allowlist,
                endpoint, allowed,
            ))
        elif endpoint not in HARMLESS:
            _patch_method(cls, method, lambda original: _make_refusal(guard, principal, original, endpoint, allowed),
                          refuses=True)
    if provider in _DIRECT_PATHS:
        def govern(send: Callable, endpoint: str) -> Callable:
            adapter, mode = _GOVERNED[endpoint]
            return _make_wrapper(guard, principal, send, scanner, block_detectors, adapter, mode, hosted,
                                 egress_allowlist, endpoint, allowed)

        client = __import__(f"{provider}._base_client", fromlist=["_"])
        for cls in (client.SyncAPIClient, client.AsyncAPIClient):
            for method in ("post", "put", "patch"):
                _patch_method(cls, method, lambda original: _make_direct(
                    guard, principal, original, provider, allowed, govern), refuses=True)
    return True


def enable_openai(
    guard: ModelGuard,
    principal: PrincipalSource,
    scanner: Optional[SensitiveDataScanner] = None,
    block_detectors: frozenset[str] = DEFAULT_BLOCK_DETECTORS,
    hosted_tools: Optional[Iterable[str]] = None,
    egress_allowlist: Optional[EgressAllowlist] = None,
    allow_ungoverned: Iterable[str] = (),
) -> bool:
    """Patch every API method of the OpenAI SDK (sync + async), if installed
    (see the module docstring). Returns True if patching happened, False if
    `openai` isn't importable — never raises just because it's absent."""
    return _enable_provider(
        "openai", guard, principal, scanner, block_detectors, hosted_tools, egress_allowlist, allow_ungoverned)


def enable_anthropic(
    guard: ModelGuard,
    principal: PrincipalSource,
    scanner: Optional[SensitiveDataScanner] = None,
    block_detectors: frozenset[str] = DEFAULT_BLOCK_DETECTORS,
    hosted_tools: Optional[Iterable[str]] = None,
    egress_allowlist: Optional[EgressAllowlist] = None,
    allow_ungoverned: Iterable[str] = (),
) -> bool:
    """Patch every API method of the Anthropic SDK, including its Bedrock and
    Vertex clients, if installed. Returns True if patching happened, False if
    `anthropic` isn't importable."""
    return _enable_provider(
        "anthropic", guard, principal, scanner, block_detectors, hosted_tools, egress_allowlist, allow_ungoverned)


def enable_google(
    guard: ModelGuard,
    principal: PrincipalSource,
    scanner: Optional[SensitiveDataScanner] = None,
    block_detectors: frozenset[str] = DEFAULT_BLOCK_DETECTORS,
    hosted_tools: Optional[Iterable[str]] = None,
    egress_allowlist: Optional[EgressAllowlist] = None,
    allow_ungoverned: Iterable[str] = (),
) -> bool:
    """Patch every API method of the Google GenAI SDK, if installed —
    `generate_content` is what ADK's `LlmAgent` calls for a native Gemini
    model (verified against ADK's own source). Returns True if patching
    happened, False if `google-genai` isn't importable."""
    return _enable_provider(
        "google", guard, principal, scanner, block_detectors, hosted_tools, egress_allowlist, allow_ungoverned)


def _patch_method(cls, attr_name: str, wrap: Callable[[Callable], Callable], refuses: bool = False) -> None:
    original = cls.__dict__.get(attr_name, getattr(cls, attr_name))
    # Never wrap a wrapper: a second enable() would otherwise govern each
    # call twice (two audit entries, two budget charges).
    while hasattr(original, "__marshal_original__"):
        original = original.__marshal_original__
    wrapped = wrap(original)
    wrapped.__marshal_original__ = original  # type: ignore[attr-defined]
    wrapped.__marshal_refuses__ = refuses  # type: ignore[attr-defined]
    wrapped.__name__ = getattr(original, "__name__", attr_name)
    wrapped.__qualname__ = getattr(original, "__qualname__", attr_name)
    wrapped.__doc__ = getattr(original, "__doc__", None)
    _patched.append((cls, attr_name, cls.__dict__.get(attr_name, original)))
    setattr(cls, attr_name, wrapped)


def enable(
    guard: ModelGuard,
    principal: PrincipalSource,
    scanner: Optional[SensitiveDataScanner] = None,
    block_detectors: frozenset[str] = DEFAULT_BLOCK_DETECTORS,
    hosted_tools: Optional[Iterable[str]] = None,
    egress_allowlist: Optional[EgressAllowlist] = None,
    allow_ungoverned: Iterable[str] = (),
) -> list[str]:
    """Patch every installed, supported SDK. Returns the names of what
    actually got patched (e.g. ["openai", "anthropic", "google"]) so you
    can confirm what's actually governed rather than assuming — see
    `patched_methods()` for the method-level list."""
    patched = []
    allow_ungoverned = frozenset(allow_ungoverned)
    if stray := sorted(e for e in allow_ungoverned if e.split(".")[0] not in ("openai", "anthropic", "google")):
        raise ValueError(f"allow_ungoverned names start with openai., anthropic. or google.: {', '.join(stray)}")
    for provider, fn in (("openai", enable_openai), ("anthropic", enable_anthropic), ("google", enable_google)):
        if fn(guard, principal, scanner, block_detectors, hosted_tools, egress_allowlist, allow_ungoverned):
            patched.append(provider)
    return patched


def patched_methods() -> list[str]:
    """Every SDK method currently governed, as "module.Class.method" —
    for asserting coverage at startup."""
    seen = []
    for cls, attr_name, _ in _patched:
        name = f"{cls.__module__}.{cls.__qualname__}.{attr_name}"
        current = getattr(cls, attr_name, None)
        if name not in seen and getattr(current, "__marshal_refuses__", None) is False:
            seen.append(name)
    return seen


def disable_all() -> None:
    """Restore every method `enable()`/`enable_openai()`/`enable_anthropic()`/
    `enable_google()` patched, in reverse order. Mainly for tests — most
    processes that call `enable()` want it on for the process lifetime."""
    flush_dropped()
    while _patched:
        cls, attr_name, original = _patched.pop()
        setattr(cls, attr_name, original)


__all__ = [
    "ModelCallDenied",
    "enable",
    "enable_openai",
    "enable_anthropic",
    "enable_google",
    "disable_all",
    "patched_methods",
    "ToolGovernor",
    "GovernorResult",
]
