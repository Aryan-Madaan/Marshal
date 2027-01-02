"""Govern LiteLLM used as a library, as a fourth provider of `enable()`.

LiteLLM's public functions carry its `@client` decorator, whose wrapper holds
the real function in a closure and calls it at call time. Marshal swaps what
the closure holds, so a `from litellm import completion` taken before
`enable()`, the Router and google.adk's `LiteLlm` all reach the governed form.
Functions decorated later get it from a patched decorator. Models are judged
as written in LiteLLM ("anthropic/claude-x").

LiteLLM is not imported here: if the application hasn't, its import is hooked."""

from __future__ import annotations

import gc
import hashlib
import inspect
import json
import time
import types
import weakref
from contextvars import ContextVar
from functools import wraps
from typing import Any, Callable, Optional

from marshal_ai.integrations._imports import when_imported
from marshal_ai.integrations._streams import Chunk, StreamAccount, flush_dropped

# Call types that only read, cancel or delete what already exists, so they name no model.
_READS = ("get_", "list_", "retrieve_", "cancel_", "delete_", "file_retrieve", "file_content", "file_delete",
          "file_list", "video_status", "video_content", "video_list", "video_get_", "vector_store_retrieve",
          "vector_store_list", "vector_store_delete", "vector_store_file_retrieve", "vector_store_file_list",
          "vector_store_file_content", "vector_store_file_delete")
_BARE_READS = frozenset({"get", "list", "retrieve", "delete", "cancel"})


def reads_only(name: str) -> bool:
    plain = name.removeprefix("a")
    return name in _BARE_READS or plain in _BARE_READS or name.startswith(_READS) or plain.startswith(_READS)


def _both(*names: str) -> frozenset[str]:
    return frozenset(f"{prefix}{name}" for name in names for prefix in ("", "a"))


# These name a model, and what they send can be read.
GOVERNED = _both(
    "completion", "text_completion", "embedding", "responses", "compact_responses", "generate_content",
    "generate_content_stream", "image_generation", "image_edit", "image_variation", "speech", "transcription",
    "moderation", "rerank", "decisions", "extraction", "video_generation", "video_edit", "video_extension",
    "video_remix",
) | {"anthropic_messages", "anthropic_messages_handler"}
# Refused like anything new; listed so a test notices what an upgrade adds.
REFUSED = _both(
    "create_batch", "create_file", "create_fine_tuning_job", "create_eval", "create_run", "update_eval",
    "create_container", "upload_container_file", "create_skill", "create", "update", "search", "ingest", "query",
    "llm_passthrough_route", "allm_passthrough_route", "video_create_character", "systemone", "send_message",
) | {
    "_aresponses_websocket", "call_mcp_tool", "acode_interpreter_tool", "acreate_sandbox",
    "arun_code", "endpoint_func", "async_endpoint_func",
}
_AMBIGUOUS = _both("create", "update", "search", "get", "list", "delete", "retrieve", "cancel")

# Arguments that send the request to a model other than the one checked.
_SWAPS = ("fallbacks", "context_window_fallback_dict", "model_list", "deployment_id", "prompt_id")
_PROMPT_KEYS = ("input", "prompt", "instructions", "system", "query", "documents", "contents", "text", "questions")

# Set by the proxy guardrail: (litellm_call_id, model) it has already judged.
PROXY_JUDGED: ContextVar[Optional[tuple]] = ContextVar("marshal_proxy_judged", default=None)

_undo: list[Callable[[], None]] = []
_settings: Optional["Settings"] = None


class Settings:
    """What `enable()` was called with, and the pieces of the integrations package used here."""

    def __init__(self, **values: Any) -> None:
        self.__dict__.update(values)


def install(settings: Settings) -> None:
    global _settings
    first = _settings is None
    _settings = settings
    if first:
        when_imported("litellm", _patch)


def uninstall() -> None:
    global _settings
    _settings = None
    while _undo:
        _undo.pop()()


def _patch(litellm: Any) -> None:
    utils = litellm.utils
    decorate = utils.client
    codes = {code for code in _code_objects(decorate.__code__)
             if code.co_name.startswith("wrapper") and "original_function" in code.co_freevars}
    wrappers = [f for f in gc.get_objects() if type(f) is types.FunctionType and f.__code__ in codes]
    if not wrappers:
        raise AttributeError("litellm's @client wrappers not found — unsupported litellm version")
    for wrapper in wrappers:
        cell = wrapper.__closure__[wrapper.__code__.co_freevars.index("original_function")]
        original = cell.cell_contents
        cell.cell_contents = _govern(original)
        _undo.append(lambda cell=cell, original=original: setattr(cell, "cell_contents", original))

    def client(original_function):
        return decorate(_govern(original_function))

    for module in (utils, litellm):  # for modules litellm loads later
        if getattr(module, "client", None) is decorate:
            module.client = client
            _undo.append(lambda module=module: setattr(module, "client", decorate))
    when_imported("litellm.messages.dispatch", _patch_messages)


def _code_objects(code: types.CodeType):
    yield code
    for constant in code.co_consts:
        if isinstance(constant, types.CodeType):
            yield from _code_objects(constant)


class _Dispatch:
    """`litellm.anthropic_messages` isn't decorated; it looks its dispatcher up at call time."""

    def __init__(self, inner: Any, name: str, signature: inspect.Signature) -> None:
        self._inner, self._name, self._names = inner, name, list(signature.parameters)

    def __getattr__(self, item: str) -> Any:
        return getattr(self._inner, item)

    def run(self, args: tuple, kwargs: dict, **rest: Any) -> Any:
        return _call(self._name, "messages", self._names, lambda *a, **k: self._inner.run(a, k, **rest),
                     args, dict(kwargs))

    async def arun(self, args: tuple, kwargs: dict, **rest: Any) -> Any:
        async def send(*a, **k):
            return await self._inner.arun(a, k, **rest)

        return await _call(self._name, "messages", self._names, send, args, dict(kwargs), is_async=True)


def _patch_messages(dispatch: Any) -> None:
    for attr, name, signature in (("_DISPATCH", "anthropic_messages_handler", "_MESSAGES"),
                                  ("_ADISPATCH", "anthropic_messages", "_AMESSAGES")):
        inner = getattr(dispatch, attr)
        setattr(dispatch, attr, _Dispatch(inner, name, getattr(dispatch, signature)))
        _undo.append(lambda attr=attr, inner=inner: setattr(dispatch, attr, inner))


def _govern(original: Callable) -> Callable:
    name = original.__name__
    package = (original.__module__ or "").removeprefix("litellm.").removesuffix(".main")
    package = f"{package}." if name in _AMBIGUOUS else ""
    parameters = inspect.signature(original).parameters.values()
    # LiteLLM's `(*args, **kwargs)` functions take the model as `args[0]`.
    names = ["model"] if next(iter(parameters)).kind is inspect.Parameter.VAR_POSITIONAL else [p.name for p in parameters]
    if inspect.iscoroutinefunction(original):
        @wraps(original)
        async def governed_async(*args, **kwargs):
            return await _call(name, package, names, original, args, kwargs, is_async=True)

        return governed_async

    @wraps(original)
    def governed(*args, **kwargs):
        return _call(name, package, names, original, args, kwargs)

    return governed


def _call(name: str, package: str, names: list, original: Callable, args: tuple, kwargs: dict,
          is_async: bool = False) -> Any:
    """Judge one LiteLLM call and run it. With `is_async`, returns a coroutine that does both."""
    if is_async:
        async def run():
            if _settings is None or _settings.in_governed_call.get():
                return await original(*args, **kwargs)
            call = _Call(name, package, names, args, kwargs)
            with call.sending():
                try:
                    response = await original(*call.args, **call.kwargs)
                except Exception as exc:
                    call.failed(exc)
                    raise
            return call.finish(response)

        return run()
    if _settings is None or _settings.in_governed_call.get():
        return original(*args, **kwargs)
    call = _Call(name, package, names, args, kwargs)
    with call.sending():
        try:
            response = original(*call.args, **call.kwargs)
        except Exception as exc:
            call.failed(exc)
            raise
    if inspect.isawaitable(response):  # completion(acompletion=True): sent when awaited
        async def later():
            with call.sending():
                try:
                    result = await response
                except Exception as exc:
                    call.failed(exc)
                    raise
            return call.finish(result)

        return later()
    return call.finish(response)


class _Held:
    """Sets a context variable for the length of a `with` block."""

    def __init__(self, variable: ContextVar) -> None:
        self._variable = variable

    def __enter__(self) -> None:
        self._token = self._variable.set(True)

    def __exit__(self, *exc: Any) -> None:
        self._variable.reset(self._token)


class _Call:
    """One call: judged when built, accounted for when it ends."""

    def __init__(self, name: str, package: str, names: list, args: tuple, kwargs: dict) -> None:
        s = self.settings = _settings
        flush_dropped()
        self.args, self.kwargs = list(args), dict(kwargs)
        self.model: Optional[str] = None
        self.prompt = ""
        self.governed = False
        self.start = time.monotonic()
        if reads_only(name):
            return
        principal = self.principal = s.resolve_principal(s.principal)
        endpoint = f"litellm.{package}{name}"
        if name not in GOVERNED:
            s.let_through_or_refuse(s.guard, principal, endpoint, s.allowed, "Marshal cannot govern this function")
            return
        self.governed = True
        view = {**dict(zip(names, self.args)), **self.kwargs}
        metadata = view.get("metadata") or view.get("litellm_metadata")
        judged_by_proxy = PROXY_JUDGED.get()
        if judged_by_proxy is not None and isinstance(metadata, dict) and judged_by_proxy == (
            view.get("litellm_call_id"), metadata.get("model_group")
        ):
            self.model = view.get("model")  # the proxy guardrail checked this request; only account for it
            self.prompt = _prompt_text(s, view)
            return
        self._judge(endpoint, names, view)

    def _judge(self, endpoint: str, names: list, view: dict) -> None:
        s, principal = self.settings, self.principal
        litellm = __import__("litellm")
        swaps = [key for key in _SWAPS if view.get(key)] + sorted(s.overrides(view))
        if litellm.model_fallbacks and "fallbacks" not in swaps:
            swaps.append("litellm.model_fallbacks")
        if swaps:
            s.refuse(s.guard, principal, endpoint,
                     f"these would send the request past the model check: {', '.join(swaps)}")
        written = view.get("model")
        written = written if isinstance(written, str) and written else None
        sent = litellm.model_alias_map.get(written, written) if written else None  # as litellm would
        provider = view.get("custom_llm_provider")
        judged = sent
        if sent and provider and provider != "openai" and not sent.startswith(f"{provider}/"):
            judged = f"{provider}/{sent}"
        s.scan(s.scanner, s.block_detectors, s.guard, principal, judged, view, lambda v: _prompt_text(s, v))
        s.check_hosted_tools(s.guard, principal, judged, view, s.hosted_extractor, s.hosted_tools, s.egress)
        self.prompt = _prompt_text(s, view)
        if judged is None:
            s.let_through_or_refuse(s.guard, principal, endpoint, s.allowed, "the call names no model to check")
            return
        context = {
            "prompt_fingerprint": hashlib.sha256(self.prompt.encode("utf-8", "surrogatepass")).hexdigest(),
            "estimated_prompt_tokens": (len(self.prompt) + 3) // 4,
        }
        if (limit := s.max_output_tokens(view)) is not None:
            context["max_output_tokens"] = limit
        self.model = s.guard.resolve(principal, judged, context)
        if self.model != judged:
            sent = self.model
            if "/" in self.model:
                self.kwargs.pop("custom_llm_provider", None)
        if sent != written:
            index = names.index("model") if "model" in names else len(self.args)
            if index < len(self.args):
                self.args[index] = sent
            else:
                self.kwargs["model"] = sent

    def sending(self) -> _Held:
        """While LiteLLM builds and sends the request, its own calls aren't judged again."""
        return _Held(self.settings.in_governed_call)

    def _outcome(self, success: bool, error: Optional[str] = None) -> None:
        if self.model is not None:
            self.settings.guard.record_outcome(
                self.principal, self.model, success=success,
                latency_ms=(time.monotonic() - self.start) * 1000, error=error,
            )

    def failed(self, exc: BaseException) -> None:
        if self.governed:
            self._outcome(False, self.settings.classify(exc, "openai"))  # litellm raises openai's exception types

    def _check_completion(self, text: str) -> None:
        s = self.settings
        s.scan_completion(s.scanner, s.guard, self.principal, self.model, text)
        if s.egress is not None and text:
            s.write_egress(s.guard.audit_log, self.principal, "model_completion", self.model or "?",
                           s.egress.check(text), "audited_only")

    def finish(self, response: Any) -> Any:
        if not self.governed:
            return response
        if hasattr(response, "__next__") or hasattr(response, "__anext__"):
            return _watch(response, self, self._account())
        s = self.settings
        text = _completion_text(response)
        self._outcome(True)
        if self.model is not None:
            if counts := s.usage_counts(_field(response, "usage") or _field(response, "usage_metadata")):
                s.guard.record_usage(self.principal, self.model, *counts)
            else:
                s.guard.record_usage(self.principal, self.model, (len(self.prompt) + 3) // 4,
                                     (len(text) + 3) // 4, estimated=True)
        self._check_completion(text)
        return response

    def _account(self) -> StreamAccount:
        s = self.settings

        def report(account: StreamAccount) -> None:
            if self.model is not None and (account.received or account.error is None):
                prompt, completion, estimated = account.usage()
                s.guard.record_usage(self.principal, self.model, prompt, completion, estimated=estimated)
                s.guard.record_outcome(
                    self.principal, self.model, success=account.error is None,
                    latency_ms=account.latency_ms, error=account.error, ttft_ms=account.ttft_ms,
                )
            self._check_completion(account.text(""))

        return StreamAccount(
            read=_chunk, report=report, classify=lambda exc: s.classify(exc, "openai"), resolved_model=self.model,
            estimated_prompt_tokens=(len(self.prompt) + 3) // 4,
            keep_text=s.scanner is not None or s.egress is not None, hide_usage_chunk=False, start=self.start,
        )


def _field(obj: Any, name: str) -> Any:
    return obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)


def _prompt_text(settings: Settings, view: dict) -> str:
    texts = [settings.message_text(view.get("messages"))]
    texts += [t for key in _PROMPT_KEYS for t in settings.strings(view.get(key))]
    return "\n".join(filter(None, texts))


def _completion_text(response: Any) -> str:
    if choices := _field(response, "choices"):
        parts = [_field(_field(c, "message"), "content") or _field(c, "text") for c in choices]
    elif blocks := _field(response, "content"):  # anthropic messages
        parts = [_field(b, "text") for b in blocks] if isinstance(blocks, list) else []
    else:
        parts = [_field(response, "output_text")]
        if parts == [None] and hasattr(response, "model_dump"):
            parts = [getattr(response, "text", None)]
    return "\n".join(p for p in parts if isinstance(p, str))


def _chunk(event: Any) -> Chunk:
    """One chunk of any of LiteLLM's streams: chat, text, Responses events,
    Anthropic events (also as server-sent bytes) and Gemini responses."""
    out = Chunk()
    if isinstance(event, (bytes, str)):
        for line in (event.decode("utf-8", "replace") if isinstance(event, bytes) else event).splitlines():
            if line.startswith("data:"):
                try:
                    data = json.loads(line[5:])
                except ValueError:
                    continue
                if isinstance(data, dict):
                    _read_event(data, out)
        return out
    _read_event(event, out)
    return out


def _read_event(event: Any, out: Chunk) -> None:
    texts = []
    for choice in _field(event, "choices") or []:
        texts.append(_field(_field(choice, "delta"), "content") or _field(choice, "text"))
    delta = _field(event, "delta")
    texts.append(delta if isinstance(delta, str) else _field(delta, "text"))
    for candidate in _field(event, "candidates") or []:
        texts.extend(_field(p, "text") for p in _field(_field(candidate, "content"), "parts") or [])
    for index, text in enumerate(t for t in texts if isinstance(t, str) and t):
        out.chars += len(text)
        out.text.append((index, text))
    for holder in (event, _field(event, "response"), _field(event, "message")):
        usage = _field(holder, "usage") or _field(holder, "usage_metadata")
        if usage is not None:
            counts = [next((v for n in names if isinstance(v := _field(usage, n), int)), None) for names in (
                ("prompt_tokens", "input_tokens", "prompt_token_count"),
                ("completion_tokens", "output_tokens", "candidates_token_count"),
            )]
            if counts != [None, None]:
                # Anthropic's first event has the input count and a placeholder output count.
                out.usage = ("", counts[0], counts[1], _field(event, "type") != "message_start")


_watched: dict[type, type] = {}


def _watch(stream: Any, call: _Call, account: StreamAccount) -> Any:
    """Account for a stream as it's read. Some providers send the request at the
    first read, so each read counts as part of the governed call."""
    if isinstance(stream, (types.GeneratorType, types.AsyncGeneratorType)):
        return (_relay_async if hasattr(stream, "__anext__") else _relay)(stream, call, account)
    # Changed in place, so it stays the type the application and the Router look for.
    cls = type(stream)
    if cls not in _watched:
        _watched[cls] = _subclass(cls)
    stream.__class__ = _watched[cls]
    stream._marshal_watch = (call, account)
    weakref.finalize(stream, account.drop)
    return stream


def _subclass(cls: type) -> type:
    body: dict[str, Any] = {}
    if hasattr(cls, "__next__"):
        def __next__(self):
            call, account = self._marshal_watch
            with call.sending():
                try:
                    chunk = cls.__next__(self)
                except StopIteration:
                    account.finish()
                    raise
                except Exception as exc:
                    account.finish(exc)
                    raise
            account.see(chunk)
            return chunk

        body["__next__"] = __next__
    if hasattr(cls, "__anext__"):
        async def __anext__(self):
            call, account = self._marshal_watch
            with call.sending():
                try:
                    chunk = await cls.__anext__(self)
                except StopAsyncIteration:
                    account.finish()
                    raise
                except Exception as exc:
                    account.finish(exc)
                    raise
            account.see(chunk)
            return chunk

        body["__anext__"] = __anext__
    return type(cls.__name__, (cls,), body)


def _relay(inner: Any, call: _Call, account: StreamAccount):
    try:
        while True:
            with call.sending():
                try:
                    chunk = next(inner)
                except StopIteration:
                    break
                except Exception as exc:
                    account.finish(exc)
                    raise
            account.see(chunk)
            yield chunk
        account.finish()
    except BaseException:
        account.drop()
        raise


async def _relay_async(inner: Any, call: _Call, account: StreamAccount):
    try:
        while True:
            with call.sending():
                try:
                    chunk = await inner.__anext__()
                except StopAsyncIteration:
                    break
                except Exception as exc:
                    account.finish(exc)
                    raise
            account.see(chunk)
            yield chunk
        account.finish()
    except BaseException:
        account.drop()
        raise
