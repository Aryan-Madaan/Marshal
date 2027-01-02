"""The two ways past patched SDKs: LiteLLM used as a library, and requests sent
straight to a model provider. Every request goes to a local counting server."""

import asyncio
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import urllib.request

import pytest

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

import aiohttp
import httpx
import litellm
import openai
import requests
import websockets

import marshal_ai.integrations as marshal_integrations
from marshal_ai import SensitiveDataScanner
from marshal_ai.audit import InMemoryAuditSink
from marshal_ai.integrations import _litellm_library, _network
from marshal_ai.models import AllowlistModelPolicy, ModelCallDenied, ModelCandidate, ModelGuard
from marshal_ai.policy import Principal

ALICE = Principal(id="alice")
MESSAGES = [{"role": "user", "content": "hi"}]
CHAT = {"id": "c", "object": "chat.completion", "created": 1, "model": "gpt-4o",
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}}
MESSAGE = {"id": "m", "type": "message", "role": "assistant", "model": "claude-x", "stop_reason": "end_turn",
           "content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 3, "output_tokens": 2}}
GEMINI = {"candidates": [{"content": {"parts": [{"text": "ok"}], "role": "model"}, "finishReason": "STOP"}],
          "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 2}}
BATCH = {"id": "b", "object": "batch", "status": "validating", "endpoint": "/v1/chat/completions",
         "input_file_id": "f", "completion_window": "24h", "created_at": 1}


def _events(*events):
    return "".join(f"data: {json.dumps(e) if isinstance(e, dict) else e}\n\n" for e in events)


CHAT_STREAM = _events(
    {"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "gpt-4o",
     "choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"}]},
    "[DONE]",
)
MESSAGE_STREAM = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in (
    {"type": "message_start", "message": {**MESSAGE, "content": []}},
    {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
    {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}},
    {"type": "content_block_stop", "index": 0},
    {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 2}},
    {"type": "message_stop"},
))


class Server(http.server.ThreadingHTTPServer):
    def __init__(self):
        self.hits = []
        self.upgrades = 0
        super().__init__(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()
        self.address = f"127.0.0.1:{self.server_address[1]}"
        self.url = f"http://{self.address}"


class _Handler(http.server.BaseHTTPRequestHandler):
    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.headers.get("Upgrade"):
            self.server.upgrades += 1
            self.send_error(403)
            return
        self.server.hits.append(f"{self.command} {self.path}")
        if self.path.startswith("/redirect"):
            self.send_response(307)
            self.send_header("Location", f"http://api.openai.com{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if "batches" in self.path:
            self._send("application/json", json.dumps(BATCH))
            return
        stream = b'"stream": true' in body or b'"stream":true' in body
        kind = "text/event-stream" if stream or "streamGenerate" in self.path else "application/json"
        if "streamGenerate" in self.path:
            out = _events(GEMINI)
        elif "generateContent" in self.path:
            out = json.dumps(GEMINI)
        elif "messages" in self.path:
            out = MESSAGE_STREAM if stream else json.dumps(MESSAGE)
        else:
            out = CHAT_STREAM if stream else json.dumps(CHAT)
        self._send(kind, out)

    def _send(self, kind, out):
        data = out.encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = _answer

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def server():
    server = Server()
    yield server
    server.shutdown()


@pytest.fixture(autouse=True)
def restore(server):
    server.hits.clear()
    yield
    marshal_integrations.disable_all()


def _enable(server, allow=(), sink=None, guard_mode=None, **kwargs):
    sink = sink if sink is not None else InMemoryAuditSink()
    policy = AllowlistModelPolicy({
        name: [ModelCandidate(target)] for name, target in (allow.items() if isinstance(allow, dict)
                                                            else ((n, n) for n in allow))
    })
    guard = ModelGuard(policy=policy, audit_sink=sink, **({"mode": guard_mode} if guard_mode else {}))
    marshal_integrations.enable(guard, ALICE, model_hosts={server.address}, **kwargs)
    return sink


def _model_entries(sink):
    return [(e.logical_name, e.outcome) for e in sink.query() if e.to_dict()["kind"] == "model_call"]


def _args(server):
    return {"messages": MESSAGES, "api_key": "k", "api_base": server.url, "num_retries": 0}


def _read(server, model, **extra):
    return list(litellm.completion(model, stream=True, **_args(server), **extra))


async def _aread(call):
    return [chunk async for chunk in await call]


def _router(server):
    params = {"model": "anthropic/claude-x", "api_base": server.url, "api_key": "k"}
    return litellm.Router(model_list=[{"model_name": "chat", "litellm_params": params}], num_retries=0)


def _adk(server):
    from google.adk.models.lite_llm import LiteLlm
    from google.adk.models.llm_request import LlmRequest
    from google.genai import types

    async def run():
        request = LlmRequest(contents=[types.Content(role="user", parts=[types.Part(text="hi")])],
                             config=types.GenerateContentConfig())
        model = LiteLlm(model="anthropic/claude-x", api_base=server.url, api_key="k")
        return [r async for r in model.generate_content_async(request)]

    return asyncio.run(run())


async def _sync_entry_point_awaited(server):
    return await litellm.completion("anthropic/claude-x", acompletion=True, **_args(server))


# name -> (the model Marshal judges, the call)
LITELLM_ROUTES = {
    "openai": ("openai/gpt-4o", lambda s: litellm.completion("openai/gpt-4o", **_args(s))),
    "anthropic": ("anthropic/claude-x", lambda s: litellm.completion("anthropic/claude-x", **_args(s))),
    "anthropic async": ("anthropic/claude-x",
                        lambda s: asyncio.run(litellm.acompletion("anthropic/claude-x", **_args(s)))),
    "anthropic stream": ("anthropic/claude-x", lambda s: _read(s, "anthropic/claude-x")),
    "anthropic async stream": ("anthropic/claude-x", lambda s: asyncio.run(_aread(
        litellm.acompletion("anthropic/claude-x", stream=True, **_args(s))))),
    "acompletion=True": ("anthropic/claude-x", lambda s: asyncio.run(_sync_entry_point_awaited(s))),
    "gemini": ("gemini/gemini-x", lambda s: litellm.completion("gemini/gemini-x", **_args(s))),
    "mistral": ("mistral/m", lambda s: litellm.completion("mistral/m", **_args(s))),
    "anthropic messages": ("anthropic/claude-x", lambda s: asyncio.run(litellm.anthropic.messages.acreate(
        model="anthropic/claude-x", messages=MESSAGES, max_tokens=5, api_base=s.url, api_key="k"))),
    "generate_content": ("gemini/gemini-x", lambda s: litellm.google_genai.generate_content(
        model="gemini/gemini-x", contents={"role": "user", "parts": [{"text": "hi"}]}, api_base=s.url, api_key="k")),
    "router": ("anthropic/claude-x", lambda s: _router(s).completion("chat", messages=MESSAGES)),
    "router async stream": ("anthropic/claude-x", lambda s: asyncio.run(_aread(
        _router(s).acompletion("chat", messages=MESSAGES, stream=True)))),
    "adk LiteLlm": ("anthropic/claude-x", _adk),
}


@pytest.mark.filterwarnings("ignore")
@pytest.mark.parametrize("route", LITELLM_ROUTES)
def test_every_litellm_route_is_refused_or_sent_once(server, route):
    model, call = LITELLM_ROUTES[route]
    sink = _enable(server)
    with pytest.raises(Exception, match="denied"):
        call(server)
    assert server.hits == [] and (model, "deny") in _model_entries(sink)

    marshal_integrations.disable_all()
    sink = _enable(server, allow=[model])
    call(server)
    assert len(server.hits) == 1
    assert _model_entries(sink) == [(model, "allow")]  # once: the inner SDK call isn't judged again


@pytest.mark.filterwarnings("ignore")
def test_a_reference_taken_before_enable_is_governed_and_restored(server):
    from litellm import acompletion, completion

    _enable(server)
    with pytest.raises(ModelCallDenied):
        completion("anthropic/claude-x", **_args(server))
    with pytest.raises(ModelCallDenied):
        asyncio.run(acompletion("anthropic/claude-x", **_args(server)))
    assert server.hits == []
    marshal_integrations.disable_all()
    completion("anthropic/claude-x", **_args(server))
    assert len(server.hits) == 1


def test_litellm_imported_after_enable_is_governed():
    script = (
        "import sys\n"
        "from marshal_ai import AllowlistModelPolicy, ModelGuard, Principal\n"
        "import marshal_ai.integrations as i\n"
        "i.enable(ModelGuard(policy=AllowlistModelPolicy({})), Principal('a'))\n"
        "assert 'litellm' not in sys.modules\n"
        "from litellm import completion\n"
        "try:\n"
        "    completion('anthropic/claude-x', messages=[{'role': 'user', 'content': 'hi'}], api_key='k',\n"
        "               api_base='http://127.0.0.1:9')\n"
        "except i.ModelCallDenied:\n"
        "    print('refused')\n"
    )
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=120)
    assert done.stdout.strip() == "refused", done.stderr


@pytest.mark.filterwarnings("ignore")
@pytest.mark.parametrize("swap", [
    {"fallbacks": ["anthropic/claude-big"]},
    {"context_window_fallback_dict": {"anthropic/claude-x": "anthropic/claude-big"}},
    {"model_list": [{"model_name": "anthropic/claude-x", "litellm_params": {"model": "anthropic/claude-big"}}]},
    {"extra_body": {"model": "claude-big"}},
    {"deployment_id": "big"},
    {"prompt_id": "p"},
])
def test_arguments_that_swap_the_model_are_refused(server, swap):
    _enable(server, allow=["anthropic/claude-x"])
    with pytest.raises(ModelCallDenied, match="past the model check"):
        litellm.completion("anthropic/claude-x", **_args(server), **swap)
    assert server.hits == []


@pytest.mark.filterwarnings("ignore")
def test_global_fallbacks_aliases_and_providers_are_checked(server, monkeypatch):
    _enable(server, allow=["anthropic/claude-x", "gpt-4o"])
    monkeypatch.setattr(litellm, "model_alias_map", {"anthropic/claude-x": "anthropic/claude-big"})
    with pytest.raises(ModelCallDenied, match="claude-big"):
        litellm.completion("anthropic/claude-x", **_args(server))
    monkeypatch.setattr(litellm, "model_alias_map", {})
    with pytest.raises(ModelCallDenied, match="bedrock/gpt-4o"):
        litellm.completion("gpt-4o", custom_llm_provider="bedrock", **_args(server))
    monkeypatch.setattr(litellm, "model_fallbacks", ["anthropic/claude-big"])
    with pytest.raises(ModelCallDenied, match="model_fallbacks"):
        litellm.completion("anthropic/claude-x", **_args(server))
    assert server.hits == []


@pytest.mark.filterwarnings("ignore")
@pytest.mark.parametrize("positionally", [True, False])
def test_the_resolved_model_is_the_one_sent_and_billed(server, positionally):
    sink = _enable(server, allow={"fast": "openai/gpt-4o"})
    args = _args(server)
    if positionally:
        litellm.completion("fast", **args)
        asyncio.run(litellm.aembedding("fast", input=["x"], api_key="k", api_base=server.url))
    else:
        litellm.completion(model="fast", **args)
    usage = [e for e in sink.query() if e.to_dict()["kind"] == "model_usage"]
    assert usage and usage[0].model == "openai/gpt-4o" and usage[0].prompt_tokens == 3


@pytest.mark.filterwarnings("ignore")
def test_streams_are_accounted_and_prompts_scanned(server):
    sink = _enable(server, allow=["anthropic/claude-x"], scanner=SensitiveDataScanner())
    chunks = _read(server, "anthropic/claude-x")
    assert chunks and [e.model for e in sink.query() if e.to_dict()["kind"] == "model_usage"] == ["anthropic/claude-x"]
    with pytest.raises(ModelCallDenied, match="sensitive data"):
        litellm.completion("anthropic/claude-x", **{**_args(server),
                           "messages": [{"role": "user", "content": "AKIAIOSFODNN7EXAMPLE"}]})
    assert len(server.hits) == 1


def test_other_litellm_functions_are_refused_unless_named_and_reads_pass(server):
    sink = _enable(server, allow=["openai/gpt-4o"])
    with pytest.raises(ModelCallDenied, match="cannot govern"):  # an approved model name doesn't make it checkable
        litellm.create_batch(completion_window="24h", endpoint="/v1/chat/completions", input_file_id="f",
                             api_base=server.url, api_key="k", model="openai/gpt-4o")
    with pytest.raises(ModelCallDenied, match="litellm.create_batch"):
        litellm.create_batch(completion_window="24h", endpoint="/v1/chat/completions", input_file_id="f",
                             api_base=server.url, api_key="k")
    assert server.hits == []
    litellm.retrieve_batch("b", api_base=server.url, api_key="k", custom_llm_provider="openai")
    assert len(server.hits) == 1

    marshal_integrations.disable_all()
    sink = _enable(server, allow_ungoverned={"litellm.create_batch"})
    litellm.create_batch(completion_window="24h", endpoint="/v1/chat/completions", input_file_id="f",
                         api_base=server.url, api_key="k", custom_llm_provider="openai")
    assert len(server.hits) == 2 and ("litellm.create_batch", "allow") in _model_entries(sink)


def test_every_decorated_litellm_function_has_been_judged():
    """Fails when an upgrade adds a function nobody has looked at."""
    import ast
    import pathlib

    names = set()
    for path in pathlib.Path(litellm.__file__).parent.rglob("*.py"):
        if "proxy" in path.parts[-3:-1]:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                isinstance(d, ast.Name) and d.id == "client" for d in node.decorator_list
            ):
                names.add(node.name)
    assert len(names) > 100
    unjudged = sorted(n for n in names if n not in _litellm_library.GOVERNED | _litellm_library.REFUSED
                      and not _litellm_library.reads_only(n))
    assert not unjudged, f"add each to GOVERNED or REFUSED in _litellm_library.py: {unjudged}"


def test_a_function_litellm_decorates_later_is_refused_until_judged(server):
    _enable(server)

    @litellm.utils.client
    def brand_new_endpoint(**kwargs):
        raise AssertionError("ran")

    with pytest.raises(ModelCallDenied, match="litellm.brand_new_endpoint"):
        brand_new_endpoint(model="openai/gpt-4o")


def test_the_proxy_guardrail_and_the_library_judge_a_request_once(server):
    from marshal_ai.integrations.litellm import MarshalGuardrail

    sink = _enable(server, allow={"chat": "openai/gpt-4o"})
    guard = ModelGuard(policy=AllowlistModelPolicy({"chat": [ModelCandidate("chat-deployment")]}), audit_sink=sink)
    guardrail = MarshalGuardrail(model_guard=guard)

    async def proxied():
        data = {"model": "chat", "litellm_call_id": "id-1", "messages": MESSAGES}
        await guardrail.async_pre_call_hook({}, None, data, "acompletion")
        # as the proxy's router calls on: the deployment's own model, under the group the guardrail resolved
        await litellm.acompletion("openai/gpt-4o", metadata={"model_group": data["model"]},
                                  litellm_call_id="id-1", **_args(server))
        with pytest.raises(ModelCallDenied):  # another model group, such as a fallback, is judged
            await litellm.acompletion("openai/gpt-big", metadata={"model_group": "other"},
                                      litellm_call_id="id-1", **_args(server))

    asyncio.run(proxied())
    assert _model_entries(sink) == [("chat", "allow"), ("openai/gpt-big", "deny")]
    assert len(server.hits) == 1


# --- requests sent straight to a provider -----------------------------------


async def _aiohttp_post(url):
    async with aiohttp.ClientSession() as session:
        async with session.post(url, json={}) as response:
            await response.read()


async def _httpx_async_post(url):
    async with httpx.AsyncClient() as client:
        await client.post(url, json={})


DIRECT = {
    "httpx": lambda url: httpx.post(url, json={}),
    "httpx async": lambda url: asyncio.run(_httpx_async_post(url)),
    "requests": lambda url: requests.post(url, json={}),
    "urllib": lambda url: urllib.request.urlopen(url, b"{}"),
    "aiohttp": lambda url: asyncio.run(_aiohttp_post(url)),
}


@pytest.mark.parametrize("library", DIRECT)
def test_a_direct_request_to_a_model_host_is_refused(server, library):
    sink = _enable(server)
    with pytest.raises(ModelCallDenied):
        DIRECT[library](server.url + "/v1/messages?key=secret")
    assert server.hits == []
    assert _model_entries(sink) == [("POST 127.0.0.1", "deny")]  # no path, query or body

    marshal_integrations.disable_all()
    DIRECT[library](server.url + "/v1/messages")
    assert len(server.hits) == 1


@pytest.mark.parametrize("library", DIRECT)
def test_other_hosts_reads_and_opted_out_hosts_pass(server, library):
    marshal_integrations.enable(ModelGuard(), ALICE)  # the server is not a model host here
    DIRECT[library](server.url + "/v1/messages")
    assert len(server.hits) == 1
    marshal_integrations.disable_all()
    sink = _enable(server, allow_ungoverned={f"host:{server.address}"})
    DIRECT[library](server.url + "/v1/messages")
    assert len(server.hits) == 2 and _model_entries(sink) == [("POST 127.0.0.1", "allow")]


def test_reads_and_deletes_pass_and_shadow_mode_only_records(server):
    sink = _enable(server)
    httpx.get(server.url + "/v1/models")
    requests.delete(server.url + "/v1/files/f")
    assert len(server.hits) == 2
    marshal_integrations.disable_all()
    sink = _enable(server, guard_mode="shadow")
    httpx.post(server.url + "/v1/messages", json={})
    assert len(server.hits) == 3 and _model_entries(sink) == [("POST 127.0.0.1", "deny")]


def test_sdk_methods_that_only_cancel_still_reach_their_host(server):
    _enable(server)
    client = openai.OpenAI(base_url=server.url, api_key="k", max_retries=0)
    client.batches.cancel("b")
    asyncio.run(openai.AsyncOpenAI(base_url=server.url, api_key="k", max_retries=0).batches.cancel("b"))
    assert server.hits == ["POST /batches/b/cancel"] * 2


def test_a_google_stream_sends_when_read(server):
    from google import genai

    _enable(server, allow=["gemini-x"])
    client = genai.Client(api_key="k", http_options={"base_url": server.url})
    assert list(client.models.generate_content_stream(model="gemini-x", contents="hi"))
    assert len(server.hits) == 1


def test_a_redirect_to_a_provider_is_caught(server):
    _enable(server)
    marshal_integrations.disable_all()
    marshal_integrations.enable(ModelGuard(), ALICE)
    for follow in (lambda url: requests.post(url, json={}, proxies={}),
                   lambda url: httpx.post(url, json={}, follow_redirects=True),
                   lambda url: asyncio.run(_aiohttp_post(url))):
        with pytest.raises(ModelCallDenied, match="api.openai.com"):
            follow(server.url + "/redirect")


def test_websockets_to_a_model_host_are_refused(server):
    from websockets.sync.client import connect

    _enable(server)
    url = f"ws://{server.address}/v1/realtime"

    async def open_async():
        async with websockets.connect(url):
            pass

    async def open_aiohttp():
        async with aiohttp.ClientSession() as session:
            await session.ws_connect(url)

    for opening in (lambda: connect(url), lambda: asyncio.run(open_async()), lambda: asyncio.run(open_aiohttp())):
        with pytest.raises(ModelCallDenied, match="127.0.0.1"):
            opening()
    assert server.hits == []


def test_websocket_client_to_a_model_host_is_refused(server):
    websocket = pytest.importorskip("websocket", reason="comes with chromadb, which has no builds for every Python")
    _enable(server)
    with pytest.raises(ModelCallDenied, match="127.0.0.1"):
        websocket.create_connection(f"ws://{server.address}/v1/realtime")
    assert server.hits == []


def test_a_realtime_connection_named_in_allow_ungoverned_can_open(server):
    client = openai.OpenAI(api_key="k", websocket_base_url=f"ws://{server.address}", base_url=server.url)
    _enable(server)
    with pytest.raises(ModelCallDenied, match="openai.realtime.connect"):
        client.realtime.connect(model="m")
    marshal_integrations.disable_all()
    _enable(server, allow_ungoverned={"openai.realtime.connect"})
    with pytest.raises(websockets.exceptions.InvalidMessage):  # the server isn't a websocket one, but was reached
        client.realtime.connect(model="m").__enter__()
    assert server.hits == []  # a GET
    assert server.upgrades == 1


def test_a_request_through_a_forwarding_proxy_or_tunnel_is_judged_by_its_target(server):
    _enable(server)
    marshal_integrations.disable_all()
    marshal_integrations.enable(ModelGuard(), ALICE)
    with pytest.raises(ModelCallDenied, match="api.openai.com"):
        requests.post("http://api.openai.com/v1/responses", json={}, proxies={"http": server.url})
    assert server.hits == []


@pytest.mark.parametrize("host", [
    "api.openai.com", "API.OpenAI.com.", "eu.api.openai.com", "x.openai.azure.com", "us-central1-aiplatform.googleapis.com",
    "aiplatform.eu.rep.googleapis.com", "bedrock-runtime.eu-west-1.amazonaws.com", "api。openai。com",
    "bedrock-agent-runtime.us-east-1.amazonaws.com", "inference.generativeai.us-chicago-1.oci.oraclecloud.com",
])
def test_provider_hosts(host):
    assert _network.is_provider_host(host)


@pytest.mark.parametrize("host", [
    "api.openai.com.evil.com", "evilapi.openai.com.example", "notapi.openai.co", "example.com", "openai.azure.com.evil.io",
    "s3.us-east-1.amazonaws.com", "oauth2.googleapis.com", "x.openai.azure.com.evil.io", "аpi.openai.com",  # a Cyrillic letter: another domain
])
def test_other_hosts(host):
    assert not _network.is_provider_host(host)


def test_userinfo_and_ports_do_not_confuse_the_host_list(server):
    sink = InMemoryAuditSink()
    marshal_integrations.enable(ModelGuard(audit_sink=sink), ALICE,
                                model_hosts={"user@LLM.internal.:8443", "llm.other"})
    for url in ("http://llm.internal:8443/x", "http://llm.other:1234/x"):
        with pytest.raises(ModelCallDenied):
            httpx.post(url)
    with pytest.raises(httpx.ConnectError):  # another port on the first host is not listed: it just fails to resolve
        httpx.post("http://llm.internal:9999/x")


def test_raw_sockets_are_not_covered(server):
    """Stated in the docs: this check is not a firewall."""
    _enable(server)
    with socket.create_connection(server.server_address) as connection:
        connection.sendall(b"GET /raw HTTP/1.0\r\n\r\n")
        assert connection.recv(12).startswith(b"HTTP/")
