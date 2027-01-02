"""Accounting for model responses that aren't in hand when the SDK method
returns: streams and raw-response wrappers (used by `marshal_ai.integrations`).

A streamed call has no usage, outcome or completion text when the SDK
method returns, so they're gathered while the caller reads and reported
exactly once, when the stream ends. Where the SDK has a stream object
(openai, anthropic) it is instrumented in place, not replaced: every helper
(`text_stream`, `get_final_message`, ...) reads through the same iterator,
and the caller still holds the SDK's own type. Google returns plain
generators, which are wrapped in another generator.

A stream that is dropped rather than read or closed is found by the garbage
collector, which can interrupt code holding an audit sink's or state store's
lock. Reporting from there could deadlock, so it is only queued, and
reported by the next governed call (or at exit)."""

from __future__ import annotations

import atexit
import contextvars
import inspect
import time
import weakref
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from marshal_ai.integrations._network import PASS


@dataclass
class Chunk:
    """What one streamed chunk adds to the call, in provider-neutral form."""

    model: Optional[str] = None
    # (response id, prompt tokens, completion tokens, is it the final count)
    usage: Optional[tuple[str, Optional[int], Optional[int], bool]] = None
    chars: int = 0  # output characters, for time-to-first-token and estimates
    text: list[tuple[int, str]] = field(default_factory=list)  # (block index, completion text) to scan
    error: Optional[str] = None  # the provider reported failure inside the stream
    hidden: bool = False  # a usage-only chunk the caller didn't ask for


def _openai_chunk(chunk: Any) -> Chunk:
    out = Chunk(model=getattr(chunk, "model", None))
    choices = getattr(chunk, "choices", None) or []
    finished = not choices
    for choice in choices:
        finished = finished or bool(getattr(choice, "finish_reason", None))
        delta = getattr(choice, "delta", None)
        content = getattr(delta, "content", None)
        if content:
            out.chars += len(content)
            out.text.append((getattr(choice, "index", 0), content))
        out.chars += len(getattr(delta, "refusal", None) or "")
        for call in getattr(delta, "tool_calls", None) or []:
            out.chars += len(getattr(getattr(call, "function", None), "arguments", None) or "")
    usage = getattr(chunk, "usage", None)
    if usage is not None:
        out.usage = ("", usage.prompt_tokens, usage.completion_tokens, finished)
    return out


def _openai_responses_chunk(event: Any) -> Chunk:
    kind = getattr(event, "type", None) or ""
    response = getattr(event, "response", None)
    out = Chunk(model=getattr(response, "model", None))
    usage = getattr(response, "usage", None)
    if usage is not None:
        out.usage = ("", usage.input_tokens, usage.output_tokens, True)
    delta = getattr(event, "delta", None)
    if kind.endswith(".delta") and "audio" not in kind and isinstance(delta, str):
        out.chars = len(delta)
        if kind == "response.output_text.delta":
            out.text.append((0, delta))
    if kind in ("response.failed", "error"):
        error = getattr(response, "error", None) or event
        out.error = "rate_limited" if getattr(error, "code", None) == "rate_limit_exceeded" else "server_error"
    return out


def _anthropic_chunk(event: Any) -> Chunk:
    kind = getattr(event, "type", None)
    out = Chunk()
    if kind == "message_start":
        message = event.message
        out.model = message.model
        # output_tokens here is a placeholder, not the final count
        out.usage = ("", message.usage.input_tokens, message.usage.output_tokens, False)
    elif kind == "message_delta":
        usage = event.usage
        out.usage = ("", getattr(usage, "input_tokens", None), usage.output_tokens, True)
    elif kind == "content_block_delta":
        text = getattr(event.delta, "text", None)
        if text:
            out.text.append((event.index, text))
        for name in ("text", "partial_json", "thinking"):
            out.chars += len(getattr(event.delta, name, None) or "")
    return out


def _google_chunk(response: Any) -> Chunk:
    out = Chunk(model=getattr(response, "model_version", None))
    finished = False
    # `.text` isn't used: it warns on every chunk that carries a function call.
    for index, candidate in enumerate(getattr(response, "candidates", None) or []):
        finished = finished or bool(getattr(candidate, "finish_reason", None))
        for part in getattr(getattr(candidate, "content", None), "parts", None) or []:
            text = getattr(part, "text", None)
            if text:
                out.chars += len(text)
                if not getattr(part, "thought", None):
                    out.text.append((index, text))
            call = getattr(part, "function_call", None)
            if call is not None:
                out.chars += len(str(getattr(call, "args", None) or ""))
    usage = getattr(response, "usage_metadata", None)
    if usage is not None:
        # Keyed by response id: automatic function calling makes several
        # model requests within one stream, each with its own counts.
        out.usage = (
            getattr(response, "response_id", None) or "",
            usage.prompt_token_count, usage.candidates_token_count, finished,
        )
    return out


def _openai_other_chunk(event: Any) -> Chunk:
    """Legacy completions chunks, and the events of image and transcription streams."""
    out = Chunk(model=getattr(event, "model", None))
    choices = getattr(event, "choices", None) or []
    finished = not choices
    for choice in choices:
        finished = finished or bool(getattr(choice, "finish_reason", None))
        text = getattr(choice, "text", None)
        if text:
            out.chars += len(text)
            out.text.append((getattr(choice, "index", 0), text))
    delta = getattr(event, "delta", None)
    if isinstance(delta, str):
        out.chars = len(delta)
        out.text.append((0, delta))
    usage = getattr(event, "usage", None)
    prompt = getattr(usage, "prompt_tokens", getattr(usage, "input_tokens", None))
    if prompt is not None:
        completion = getattr(usage, "completion_tokens", getattr(usage, "output_tokens", None))
        out.usage = ("", prompt, completion, finished)
    return out


CHUNK_READERS: dict[str, Callable[[Any], Chunk]] = {
    "openai": _openai_chunk,
    "openai_responses": _openai_responses_chunk,
    "anthropic": _anthropic_chunk,
    "google": _google_chunk,
    "openai_other": _openai_other_chunk,
}


_DROPPED: deque["StreamAccount"] = deque()


def flush_dropped() -> None:
    """Report the streams that were dropped without being read or closed."""
    while _DROPPED:
        _DROPPED.popleft().report()


atexit.register(flush_dropped)


class StreamAccount:
    """One streamed call's running totals, reported once, in the context the
    call was made in — a stream may end after the caller's `agent_run` has
    exited."""

    def __init__(
        self,
        *,
        read: Callable[[Any], Chunk],
        report: Callable[["StreamAccount"], None],
        classify: Callable[[BaseException], str],
        resolved_model: Optional[str],
        estimated_prompt_tokens: int,
        keep_text: bool,
        hide_usage_chunk: bool,
        start: Optional[float],
    ) -> None:
        self._read = read
        self._report = report
        self._classify = classify
        self._hide_usage_chunk = hide_usage_chunk
        self._context = contextvars.copy_context()
        self.resolved_model = resolved_model
        self.model: Optional[str] = None
        self.start = start  # None until the request is actually sent
        self.ttft_ms: Optional[float] = None
        self.latency_ms: Optional[float] = None
        self.error: Optional[str] = None
        self.received = False
        self.chars = 0
        self.response: Any = None  # the whole parsed response, when there is one
        self.claimed = False  # a raw response that was parsed or closed
        self._estimated_prompt = estimated_prompt_tokens
        self._usage: dict[str, tuple[int, int, bool]] = {}
        self._text: Optional[dict[int, list[str]]] = {} if keep_text else None
        self._done = False

    def see(self, raw: Any) -> bool:
        """Count one chunk. False means: don't pass it to the caller."""
        chunk = self._read(raw)
        self.received = True
        self.model = chunk.model or self.model
        self.error = chunk.error or self.error
        if chunk.usage is not None:
            key, prompt, completion, final = chunk.usage
            before = self._usage.get(key, (0, 0, False))
            self._usage[key] = (
                before[0] if prompt is None else prompt,
                before[1] if completion is None else completion,
                before[2] or final,
            )
        if chunk.chars and self.ttft_ms is None and self.start is not None:
            self.ttft_ms = (time.monotonic() - self.start) * 1000
        self.chars += chunk.chars
        if self._text is not None:
            for index, text in chunk.text:
                self._text.setdefault(index, []).append(text)
        return not (self._hide_usage_chunk and _is_usage_only(raw))

    def usage(self) -> tuple[int, int, bool]:
        """(prompt tokens, completion tokens, estimated). Without the
        provider's final count — abandoned early, or a server that never
        sends usage — charge ~4 characters per token rather than nothing."""
        prompt = sum(u[0] for u in self._usage.values())
        completion = sum(u[1] for u in self._usage.values())
        if self._usage and all(u[2] for u in self._usage.values()):
            return prompt, completion, False
        return prompt or self._estimated_prompt, max(completion, (self.chars + 3) // 4), True

    def text(self, separator: str) -> str:
        return separator.join("".join(parts) for _, parts in sorted((self._text or {}).items()))

    def _end(self) -> bool:
        if self._done:
            return False
        self._done = True
        if self.start is not None:
            self.latency_ms = (time.monotonic() - self.start) * 1000
        return True

    def finish(self, exc: Optional[BaseException] = None) -> None:
        """The stream ended, failed or was closed: report now."""
        if self._end():
            if exc is not None:
                self.error = self._classify(exc)
            self.report()

    def drop(self) -> None:
        """The stream was abandoned unclosed: report later. Takes no locks."""
        if self._end():
            _DROPPED.append(self)

    def drop_unclaimed(self) -> None:
        if not self.claimed:
            self.drop()

    def report(self) -> None:
        self._context.run(self._report, self)


def _is_usage_only(chunk: Any) -> bool:
    return not getattr(chunk, "choices", None) and getattr(chunk, "usage", None) is not None


def relay(inner: Any, account: StreamAccount):
    """Pass `inner`'s chunks through, unbuffered, and account for however
    the stream ends."""
    if account.start is None:
        account.start = time.monotonic()
    try:
        while True:
            token = PASS.set(True)  # google sends its request at the first read
            try:
                chunk = next(inner)
            except StopIteration:
                break
            except Exception as exc:
                account.finish(exc)
                raise
            finally:
                PASS.reset(token)
            if account.see(chunk):
                yield chunk
        account.finish()
    except BaseException:  # closed or collected mid-stream, or cancelled
        account.drop()
        raise


async def arelay(inner: Any, account: StreamAccount):
    if account.start is None:
        account.start = time.monotonic()
    try:
        while True:
            token = PASS.set(True)
            try:
                chunk = await inner.__anext__()
            except StopAsyncIteration:
                break
            except Exception as exc:
                account.finish(exc)
                raise
            finally:
                PASS.reset(token)
            if account.see(chunk):
                yield chunk
        account.finish()
    except BaseException:
        account.drop()
        raise


def _hook_close(obj: Any, on_close: Callable[[Any], Any]) -> None:
    """Call `on_close(obj)` before `obj` closes. The method is wrapped on the
    class, once, so no object refers to itself and `make().close()` on a
    temporary still works."""
    obj._marshal_on_close = on_close
    cls = type(obj)
    close = cls.close
    if getattr(close, "_marshal_hooked", False):
        return

    if inspect.iscoroutinefunction(close):
        async def closing(self) -> None:
            hook = self.__dict__.get("_marshal_on_close")
            if hook is not None and inspect.isawaitable(pending := hook(self)):
                await pending
            await close(self)
    else:
        def closing(self) -> None:
            hook = self.__dict__.get("_marshal_on_close")
            if hook is not None:
                hook(self)
            close(self)

    closing._marshal_hooked = True  # type: ignore[attr-defined]
    cls.close = closing


def _hook_parse(raw: Any, account: StreamAccount, stream_types: tuple[type, ...]) -> None:
    raw._marshal_parsed = (account, stream_types)
    cls = type(raw)
    parse = cls.parse
    if getattr(parse, "_marshal_hooked", False):
        return

    def parsed(self, result: Any) -> None:
        if "_marshal_parsed" not in self.__dict__:
            return
        account, stream_types = self._marshal_parsed
        if account.claimed:
            return
        account.claimed = True
        if isinstance(result, stream_types):
            instrument(result, account)
        else:
            account.response = result
            account.received = True
            account.finish()

    def failed(self, exc: Exception) -> None:
        # A lost connection is the deployment's failure; a validation error isn't.
        if "_marshal_parsed" in self.__dict__:
            account = self._marshal_parsed[0]
            if account._classify(exc) != "other":
                account.claimed = account.received = True
                account.finish(exc)

    if inspect.iscoroutinefunction(parse):
        async def parsing(self, *args, **kwargs):
            try:
                result = await parse(self, *args, **kwargs)
            except Exception as exc:
                failed(self, exc)
                raise
            parsed(self, result)
            return result
    else:
        def parsing(self, *args, **kwargs):
            try:
                result = parse(self, *args, **kwargs)
            except Exception as exc:
                failed(self, exc)
                raise
            parsed(self, result)
            return result

    parsing._marshal_hooked = True  # type: ignore[attr-defined]
    parsing.__wrapped__ = parse  # type: ignore[attr-defined]
    cls.parse = parsing


def watch_response(raw: Any, account: StreamAccount, stream_types: tuple[type, ...], streamed: bool) -> None:
    """Account for a raw response whose body the SDK hasn't read: when the
    caller parses it; otherwise when it is closed or dropped, as an estimate."""
    _hook_parse(raw, account, stream_types)
    weakref.finalize(raw, account.drop_unclaimed)
    if not hasattr(type(raw), "close"):
        return

    def closed(raw: Any) -> Any:
        if account.claimed:
            account.finish()  # a parsed stream closed with its response
            return None
        account.claimed = account.received = True
        try:
            body = raw.http_response.content
        except Exception:  # unread; read nothing on the caller's behalf
            # The bytes of an event stream are mostly framing, not completion.
            account.chars = 0 if streamed else raw.http_response.num_bytes_downloaded
            account.finish()
            return None
        if streamed:
            account.finish()
            return None
        account.chars = len(body)
        # The caller read the body itself, so parsing it consumes nothing.
        parse = type(raw).parse.__wrapped__
        if not inspect.iscoroutinefunction(parse):
            try:
                account.response = parse(raw)
            finally:
                account.finish()
            return None

        async def settle() -> None:
            try:
                account.response = await parse(raw)
            finally:
                account.finish()

        return settle()

    _hook_close(raw, closed)


def instrument(stream: Any, account: StreamAccount) -> None:
    """Account for an openai/anthropic `Stream`/`AsyncStream`, in place."""
    inner = stream._iterator
    stream._iterator = (arelay if hasattr(inner, "__anext__") else relay)(inner, account)
    _hook_close(stream, lambda _: account.finish())
    # Never read to the end nor closed: still counted once it's collected.
    weakref.finalize(stream, account.drop)


class GovernedStreamManager:
    """Wraps the stream manager a governed `stream()` call returns, so the
    SDK's own deferred request (made when the manager is entered) runs inside
    the governed context and the stream it opens is accounted for.
    Everything else is forwarded to the real object."""

    def __init__(self, inner: Any, governed: contextvars.ContextVar[bool], account: Optional[StreamAccount]) -> None:
        self._inner = inner
        self._governed = governed
        self._account = account

    def __getattr__(self, item: str) -> Any:
        return getattr(self._inner, item)

    def _attach(self, helper: Any) -> Any:
        if self._account is not None:
            # Every helper the manager hands out reads from this raw stream.
            instrument(helper._raw_stream, self._account)
            account = self._account
            _hook_close(helper, lambda _: account.finish())  # openai's helpers close the response themselves
        return helper

    def _failed(self, exc: BaseException) -> None:
        if self._account is not None:
            self._account.finish(exc)

    def __enter__(self):
        token = self._governed.set(True)
        if self._account is not None:
            self._account.start = time.monotonic()
        try:
            helper = self._inner.__enter__()
        except Exception as exc:
            self._failed(exc)
            raise
        finally:
            self._governed.reset(token)
        return self._attach(helper)

    def __exit__(self, *exc):
        return self._inner.__exit__(*exc)

    async def __aenter__(self):
        token = self._governed.set(True)
        if self._account is not None:
            self._account.start = time.monotonic()
        try:
            helper = await self._inner.__aenter__()
        except Exception as exc:
            self._failed(exc)
            raise
        finally:
            self._governed.reset(token)
        return self._attach(helper)

    async def __aexit__(self, *exc):
        return await self._inner.__aexit__(*exc)
