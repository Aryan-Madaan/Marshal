"""What the model gateway knows about each provider: which endpoints it can
govern, which request fields it understands, and where the model, the limits
and the usage are. Anything not written down here is refused."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Optional

# Ids that go into a URL path must start with a letter or digit, so "." and ".." can't.
_ID = r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}"
# Content that is not text the model reads as tokens: left out of the size estimate.
_NOT_TEXT = frozenset({"data", "image_url", "url", "file_data", "fileData", "inlineData", "source"})


@dataclass(frozen=True)
class Operation:
    """One governed or relayed endpoint, as a request arrived for it."""

    name: str  # for the record
    path: str  # upstream path, with {model} where the model is part of it
    query: str = ""
    fields: Optional[frozenset[str]] = None  # allowed top-level fields; None: a GET, no body
    billed: bool = False
    path_model: Optional[str] = None


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


def _count(value: Any) -> Optional[int]:
    return value if type(value) is int and 0 <= value <= 10**9 else None


def _usage(source: Any, prompt: "tuple[str, ...]", completion: "tuple[str, ...]") -> "dict[str, int]":
    found: dict[str, int] = {}
    if isinstance(source, dict):
        for kind, names in (("prompt", prompt), ("completion", completion)):
            counts = [c for c in (_count(source.get(n)) for n in names) if c is not None]
            if counts:
                found[kind] = sum(counts)
    return found


def _tool_types(body: dict[str, Any]) -> "list[Any]":
    tools = body.get("tools")
    if tools is None:
        return []
    if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
        return ["<malformed>"]
    return tools


class Provider(ABC):
    name: str
    default_upstream: str
    key_variables: "tuple[str, ...]"

    @abstractmethod
    def route(self, method: str, path: str, query: str) -> Optional[Operation]: ...

    @abstractmethod
    def auth_headers(self, key: str) -> "dict[str, str]": ...

    @abstractmethod
    def error_body(self, status: int, message: str) -> "dict[str, Any]":
        """A refusal in the shape this provider's SDK turns into an exception."""

    def upstream_tool(self, body: dict[str, Any], allowed: frozenset[str]) -> Optional[str]:
        """The first tool the provider would run itself, where nothing here
        can see it, unless the operator allowed that kind."""
        return None

    def max_output_tokens(self, body: dict[str, Any]) -> Optional[int]:
        return None

    def streams(self, operation: Operation, body: dict[str, Any]) -> bool:
        return body.get("stream") is True

    def set_model(self, body: dict[str, Any], model: str) -> None:
        body["model"] = model

    def model_of(self, operation: Operation, body: dict[str, Any]) -> Any:
        return body.get("model")

    @abstractmethod
    def usage(self, event: Any) -> "dict[str, int]":
        """`{"prompt": n, "completion": n}`, or the part this message reports."""

    @abstractmethod
    def ends_stream(self, data: str, event: Any) -> bool: ...


class OpenAI(Provider):
    name = "openai"
    default_upstream = "https://api.openai.com"
    key_variables = ("OPENAI_API_KEY",)

    _POSTS = {
        "/v1/chat/completions": _words(
            "messages model audio frequency_penalty function_call functions logit_bias logprobs "
            "max_completion_tokens max_tokens metadata modalities moderation n parallel_tool_calls prediction "
            "presence_penalty prompt_cache_key prompt_cache_options prompt_cache_retention reasoning_effort "
            "response_format safety_identifier seed service_tier stop store stream stream_options temperature "
            "tool_choice tools top_logprobs top_p user verbosity"),
        # Not here: `background` (answered later, unmetered), `prompt` (text kept by the provider).
        "/v1/responses": _words(
            "context_management conversation include input instructions max_output_tokens max_tool_calls "
            "metadata model moderation parallel_tool_calls previous_response_id prompt_cache_key "
            "prompt_cache_options prompt_cache_retention reasoning safety_identifier service_tier store stream "
            "stream_options temperature text tool_choice tools top_logprobs top_p truncation user"),
        "/v1/embeddings": _words("input model dimensions encoding_format user"),
        "/v1/completions": _words(
            "model prompt best_of echo frequency_penalty logit_bias logprobs max_tokens n presence_penalty seed "
            "stop stream stream_options suffix temperature top_p user"),
    }

    def route(self, method: str, path: str, query: str) -> Optional[Operation]:
        if method == "POST" and path in self._POSTS and not query:
            return Operation(path[4:], path, fields=self._POSTS[path], billed=True)
        if method == "GET" and not query and re.fullmatch(rf"/v1/models(/{_ID})?", path):
            return Operation("models", path)
        return None

    def auth_headers(self, key: str) -> "dict[str, str]":
        return {"Authorization": f"Bearer {key}"}

    def error_body(self, status: int, message: str) -> "dict[str, Any]":
        return {"error": {"message": message, "type": "marshal_refused", "code": "marshal_refused", "param": None}}

    def upstream_tool(self, body: dict[str, Any], allowed: frozenset[str]) -> Optional[str]:
        for tool in _tool_types(body):
            kind = tool.get("type") if isinstance(tool, dict) else tool
            if kind not in ("function", "custom") and not (isinstance(kind, str) and kind in allowed):
                return str(kind)[:40]
        return None

    def max_output_tokens(self, body: dict[str, Any]) -> Optional[int]:
        limit = next((c for c in (_count(body.get(k)) for k in
                                  ("max_completion_tokens", "max_output_tokens", "max_tokens")) if c is not None), None)
        choices = _count(body.get("n")) or 1
        return None if limit is None else min(limit * choices, 10**9)

    def usage(self, event: Any) -> "dict[str, int]":
        if not isinstance(event, dict):
            return {}
        # The Responses API reports on the response inside its last event.
        holder = event.get("response") if isinstance(event.get("response"), dict) else event
        return _usage(holder.get("usage"), ("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens"))

    def ends_stream(self, data: str, event: Any) -> bool:
        return data == "[DONE]" or (isinstance(event, dict) and event.get("type") in (
            "response.completed", "response.incomplete", "response.failed", "error"))


class Anthropic(Provider):
    name = "anthropic"
    default_upstream = "https://api.anthropic.com"
    key_variables = ("ANTHROPIC_API_KEY",)

    # Not here: `mcp_servers`, `container` (run by the provider), `fallbacks` (another model
    # than the one decided), `inference_geo` (where it runs is the operator's choice).
    _MESSAGES = _words(
        "model messages max_tokens system stream stop_sequences temperature top_p top_k tools tool_choice "
        "metadata thinking output_config output_format service_tier cache_control context_management speed "
        "diagnostics")
    _CLIENT_TOOLS = ("bash_", "text_editor_", "computer_", "memory_")

    def route(self, method: str, path: str, query: str) -> Optional[Operation]:
        if query not in ("", "beta=true"):
            return None
        if method == "POST" and path == "/v1/messages":
            return Operation("messages", path, query, self._MESSAGES, billed=True)
        if method == "POST" and path == "/v1/messages/count_tokens":
            return Operation("messages/count_tokens", path, query, self._MESSAGES)
        if method == "GET" and re.fullmatch(rf"/v1/models(/{_ID})?", path):
            return Operation("models", path, query)
        return None

    def auth_headers(self, key: str) -> "dict[str, str]":
        return {"x-api-key": key}

    def error_body(self, status: int, message: str) -> "dict[str, Any]":
        kind = "permission_error" if status == 403 else "invalid_request_error"
        return {"type": "error", "error": {"type": kind, "message": message}}

    def upstream_tool(self, body: dict[str, Any], allowed: frozenset[str]) -> Optional[str]:
        for tool in _tool_types(body):
            kind = tool.get("type") if isinstance(tool, dict) else tool
            if kind in (None, "custom") or (isinstance(kind, str) and (
                    kind.startswith(self._CLIENT_TOOLS) or kind in allowed)):
                continue
            return str(kind)[:40]
        return None

    def max_output_tokens(self, body: dict[str, Any]) -> Optional[int]:
        return _count(body.get("max_tokens"))

    def usage(self, event: Any) -> "dict[str, int]":
        if not isinstance(event, dict):
            return {}
        holder = event.get("message") if isinstance(event.get("message"), dict) else event
        # Cached input is billed too, and reported apart from input_tokens.
        return _usage(holder.get("usage"),
                      ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"), ("output_tokens",))

    def ends_stream(self, data: str, event: Any) -> bool:
        return isinstance(event, dict) and event.get("type") in ("message_stop", "error")


class Gemini(Provider):
    name = "gemini"
    default_upstream = "https://generativelanguage.googleapis.com"
    key_variables = ("GEMINI_API_KEY", "GOOGLE_API_KEY")

    # Not here: `cachedContent` (text kept by the provider).
    _GENERATE = _words("contents tools toolConfig safetySettings systemInstruction generationConfig labels")
    _FIELDS = {
        "generateContent": _GENERATE,
        "streamGenerateContent": _GENERATE,
        "countTokens": _words("contents"),
        "embedContent": _words("model content taskType title outputDimensionality"),
        "batchEmbedContents": _words("requests"),
    }

    def route(self, method: str, path: str, query: str) -> Optional[Operation]:
        if method == "GET" and not query and re.fullmatch(rf"/v1(beta)?/models(/{_ID})?", path):
            return Operation("models", path)
        found = re.fullmatch(r"/(v1|v1beta)/models/([A-Za-z0-9][A-Za-z0-9_.-]{0,199}):([A-Za-z]+)", path)
        if method != "POST" or not found or found[3] not in self._FIELDS:
            return None
        version, model, action = found.groups()
        if query != ("alt=sse" if action == "streamGenerateContent" else ""):
            return None
        return Operation(action, f"/{version}/models/{{model}}:{action}", query, self._FIELDS[action],
                         billed=action != "countTokens", path_model=model)

    def auth_headers(self, key: str) -> "dict[str, str]":
        return {"x-goog-api-key": key}

    def error_body(self, status: int, message: str) -> "dict[str, Any]":
        word = "PERMISSION_DENIED" if status == 403 else "INVALID_ARGUMENT"
        return {"error": {"code": status, "message": message, "status": word}}

    def upstream_tool(self, body: dict[str, Any], allowed: frozenset[str]) -> Optional[str]:
        for tool in _tool_types(body):
            if not isinstance(tool, dict):
                return str(tool)[:40]
            for key in tool:
                if key != "functionDeclarations" and key not in allowed:
                    return key[:40]
        return None

    def max_output_tokens(self, body: dict[str, Any]) -> Optional[int]:
        config = body.get("generationConfig")
        if not isinstance(config, dict):
            return None
        limit = _count(config.get("maxOutputTokens"))
        return None if limit is None else min(limit * (_count(config.get("candidateCount")) or 1), 10**9)

    def streams(self, operation: Operation, body: dict[str, Any]) -> bool:
        return operation.name == "streamGenerateContent"

    def model_of(self, operation: Operation, body: dict[str, Any]) -> Any:
        # A body that names another model than the path would be decided as one and run as the other.
        expected = f"models/{operation.path_model}"
        requests = body.get("requests", [])
        if not isinstance(requests, list) or not all(isinstance(r, dict) for r in requests):
            return None
        if any(holder.get("model", expected) != expected for holder in [body, *requests]):
            return None
        return operation.path_model

    def set_model(self, body: dict[str, Any], model: str) -> None:
        for holder in [body, *body.get("requests", [])]:
            if isinstance(holder, dict) and "model" in holder:
                holder["model"] = f"models/{model}"

    def usage(self, event: Any) -> "dict[str, int]":
        if not isinstance(event, dict):
            return {}
        return _usage(event.get("usageMetadata"), ("promptTokenCount",),
                      ("candidatesTokenCount", "thoughtsTokenCount"))

    def ends_stream(self, data: str, event: Any) -> bool:
        candidates = event.get("candidates") if isinstance(event, dict) else None
        return isinstance(candidates, list) and any(
            isinstance(c, dict) and c.get("finishReason") for c in candidates)


OPENAI, ANTHROPIC, GEMINI = OpenAI(), Anthropic(), Gemini()
PROVIDERS: "tuple[Provider, ...]" = (OPENAI, ANTHROPIC, GEMINI)


def provider_for(path: str, headers: "dict[str, str]") -> Provider:
    """Which provider a request is meant for, from its path and, where two
    share a path, the header only that provider's clients send."""
    if path.startswith("/v1beta/") or (path.startswith("/v1/models") and "x-goog-api-key" in headers):
        return GEMINI
    if path.startswith("/v1/messages") or (path.startswith("/v1/models") and "anthropic-version" in headers):
        return ANTHROPIC
    return OPENAI


def prompt_characters(body: Any) -> int:
    """Roughly how much text the model will read, without images and files."""
    total = 0
    stack = [body]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            total += len(item)
        elif isinstance(item, dict):
            stack.extend(v for k, v in item.items() if k not in _NOT_TEXT)
        elif isinstance(item, list):
            stack.extend(item)
    return total


_SAID = frozenset({"content", "text", "delta", "arguments", "partial_json"})


def said(event: Any) -> "list[str]":
    """The text a reply, or one event of it, carries."""
    found: list[str] = []
    stack = [event]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if key in _SAID and isinstance(value, str):
                    found.append(value)
                else:
                    stack.append(value)
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return found
