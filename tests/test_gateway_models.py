"""`marshal-ai gateway models`, between the real provider SDKs and a fake
provider, over real sockets."""

from __future__ import annotations

import contextlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from gateway_fakes import FAKE_KEY, POLICIES, make_project
from gateway_provider import provider, send

from marshal_ai.gateway._common import Governance
from marshal_ai.gateway.models import ModelGateway, mint_local_token
from marshal_ai.models import ModelCallDenied
from marshal_ai.quarantine import Quarantine
from marshal_ai.sinks import SQLiteAuditSink

SRC = str(Path(__file__).resolve().parent.parent / "src")
TOKEN = mint_local_token()
REAL = {"openai": "real-openai-value", "anthropic": "real-anthropic-value", "gemini": "real-gemini-value"}


@contextlib.contextmanager
def gateway(folder: Path, policies=None, **options):
    make_project(folder, policies)
    with provider() as upstream:
        url = f"http://127.0.0.1:{upstream.server_address[1]}"
        options.setdefault("upstreams", {name: url for name in REAL})
        proxy = ModelGateway(Governance.load(folder / "marshal.yaml"), TOKEN, options.pop("keys", REAL), **options)
        server = proxy.serve(port=0)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        port = server.server_address[1]
        try:
            yield f"http://127.0.0.1:{port}", port, upstream
        finally:
            server.shutdown()
            server.server_close()
            proxy.close()


def entries(folder: Path, kind: str) -> "list[dict]":
    return [d for e in SQLiteAuditSink(folder / "audit.db").query() if (d := e.to_dict())["kind"] == kind]


def openai_client(url: str, **kwargs):
    openai = pytest.importorskip("openai")
    return openai.OpenAI(base_url=f"{url}/v1", api_key=TOKEN, max_retries=0, **kwargs)


def anthropic_client(url: str, **kwargs):
    anthropic = pytest.importorskip("anthropic")
    return anthropic.Anthropic(base_url=url, api_key=TOKEN, max_retries=0, **kwargs)


HELLO = [{"role": "user", "content": "hello"}]


def test_openai_sdk(tmp_path):
    with gateway(tmp_path) as (url, _, upstream):
        client = openai_client(url)
        reply = client.chat.completions.create(model="chat", messages=HELLO)
        assert reply.choices[0].message.content == "Hi"
        path, headers, body = upstream.seen[-1]
        assert body["model"] == "real-model"
        assert headers["Authorization"] == f"Bearer {REAL['openai']}" and TOKEN not in json.dumps(headers)

        # The usage the gateway asked for is not shown to a client that did not ask.
        chunks = list(client.chat.completions.create(model="chat", messages=HELLO, stream=True))
        assert "".join(c.choices[0].delta.content or "" for c in chunks) == "Hello there"
        assert all(c.usage is None for c in chunks)
        chunks = list(client.chat.completions.create(
            model="chat", messages=HELLO, stream=True, stream_options={"include_usage": True}))
        assert chunks[-1].usage.total_tokens == 18

        assert client.responses.create(model="chat", input="hello").usage.output_tokens == 3
        assert [e.type for e in client.responses.create(model="chat", input="hi", stream=True)][-1] \
            == "response.completed"
        assert client.embeddings.create(model="embed", input="hello").data[0].embedding == [0.5]
        client.models.list()
    usage = entries(tmp_path, "model_usage")
    assert [(u["prompt_tokens"], u["completion_tokens"], u["estimated"]) for u in usage] == [
        (11, 7, False), (11, 7, False), (11, 7, False), (5, 3, False), (5, 3, False), (4, 0, False)]
    outcomes = entries(tmp_path, "model_outcome")
    assert all(o["success"] for o in outcomes) and outcomes[1]["ttft_ms"] is not None
    assert "hello" not in json.dumps([usage, outcomes, entries(tmp_path, "model_call")])


def test_anthropic_sdk(tmp_path):
    with gateway(tmp_path) as (url, _, upstream):
        client = anthropic_client(url)
        reply = client.messages.create(model="claude", max_tokens=10, messages=HELLO)
        assert reply.content[0].text == "Bonjour" and upstream.seen[-1][2]["model"] == "real-claude"
        headers = {k.lower(): v for k, v in upstream.seen[-1][1].items()}
        assert headers["x-api-key"] == REAL["anthropic"] and "anthropic-version" in headers
        with client.messages.stream(model="claude", max_tokens=10, messages=HELLO) as stream:
            assert "".join(stream.text_stream) == "Bonjour"
        assert client.messages.count_tokens(model="claude", messages=HELLO).input_tokens == 9
        assert client.beta.messages.create(model="claude", max_tokens=10, messages=HELLO).content
        client.messages.create(model="claude", max_tokens=10, messages=HELLO, tools=[
            {"name": "f", "input_schema": {"type": "object"}}, {"type": "bash_20250124", "name": "bash"}])
    usage = entries(tmp_path, "model_usage")
    assert (usage[0]["prompt_tokens"], usage[0]["completion_tokens"]) == (15, 1)
    assert (usage[1]["prompt_tokens"], usage[1]["completion_tokens"]) == (15, 6)
    assert len(usage) == 4  # count_tokens costs nothing


def test_gemini_sdk(tmp_path):
    genai = pytest.importorskip("google.genai")
    from google.genai import types

    with gateway(tmp_path) as (url, _, upstream):
        client = genai.Client(api_key=TOKEN, http_options=types.HttpOptions(base_url=url))
        assert client.models.generate_content(model="gem", contents="hello").text == "Hallo"
        assert upstream.seen[-1][0].endswith("/models/real-gem:generateContent")
        assert "".join(c.text for c in client.models.generate_content_stream(model="gem", contents="hello")) \
            == "HalHallo"
        assert client.models.embed_content(model="embed", contents="hello").embeddings[0].values == [0.5]
        assert upstream.seen[-1][2]["requests"][0]["model"] == "models/real-embed"
        with pytest.raises(Exception, match="provider would run itself"):
            client.models.generate_content(model="gem", contents="x", config=types.GenerateContentConfig(
                tools=[types.Tool(google_search=types.GoogleSearch())]))
    assert entries(tmp_path, "model_usage")[0]["completion_tokens"] == 3


def test_refusals_never_reach_the_provider(tmp_path):
    openai = pytest.importorskip("openai")
    anthropic = pytest.importorskip("anthropic")
    with gateway(tmp_path) as (url, port, upstream):
        client, claude = openai_client(url), anthropic_client(url)
        for bad in (
            lambda: client.chat.completions.create(model="gpt-forbidden", messages=HELLO),
            lambda: client.chat.completions.create(model="chat", messages=[{"role": "user", "content": FAKE_KEY}]),
            lambda: client.chat.completions.create(model="chat", messages=HELLO, web_search_options={}),
            lambda: client.chat.completions.create(model="chat", messages=HELLO, extra_body={"models": ["x"]}),
            lambda: client.responses.create(model="chat", input="x", tools=[{"type": "web_search"}]),
            lambda: client.responses.create(model="chat", input="x", background=True),
            lambda: client.files.list(),
            lambda: client.post("/v1/chat/completions/../files", body={}, cast_to=object),
        ):
            with pytest.raises(openai.APIStatusError):
                bad()
        for bad in (
            lambda: claude.beta.messages.create(model="claude", max_tokens=1, messages=HELLO,
                                                mcp_servers=[{"type": "url", "url": "https://x.example", "name": "x"}]),
            lambda: claude.messages.create(model="claude", max_tokens=1, messages=HELLO,
                                           tools=[{"type": "web_search_20250305", "name": "web_search"}]),
        ):
            with pytest.raises(anthropic.APIStatusError):
                bad()
        assert upstream.seen == []
    assert entries(tmp_path, "sensitive_data")[0]["action"] == "blocked"
    assert FAKE_KEY not in (tmp_path / "audit.db").read_bytes().decode("latin-1")


def post(body: bytes, path: str = "/v1/chat/completions", *, headers: "tuple[str, ...]" = (),
         token: str = TOKEN, length: "str | None" = None) -> bytes:
    lines = [f"POST {path} HTTP/1.1", "Host: localhost", f"Authorization: Bearer {token}",
             f"Content-Length: {len(body) if length is None else length}", *headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def test_hostile_requests(tmp_path):
    good = json.dumps({"model": "chat", "messages": HELLO}).encode()
    with gateway(tmp_path, max_request_bytes=10_000) as (_, port, upstream):
        assert send(port, post(good)).startswith(b"HTTP/1.1 200")
        upstream.seen.clear()
        for request, status in (
            (post(good, token="wrong"), 401),
            (post(good, token=REAL["openai"]), 401),
            (post(good, headers=("Origin: https://evil.example",)), 403),
            (post(good, headers=("Authorization: Bearer other",)), 400),
            (post(good, headers=("Transfer-Encoding: chunked",)), 400),
            (post(good, headers=("Content-Length: 5",)), 400),
            (post(good, headers=("Content-Encoding: gzip",)), 415),
            (post(good, length="999999"), 413),
            (post(good, length="-1"), 400),
            (post(b'{"model":"chat","model":"gpt-forbidden","messages":[]}'), 400),
            (post(b"[]"), 400),
            (post(b'{"model":"chat\\u200b","messages":[]}'), 400),
            (post(b'{"model":"x/../../files","messages":[]}'), 403),
            (post(good, "/v1/chat/completions?api-version=1"), 404),
            (post(good, "//evil.example/v1/chat/completions"), 404),
            (post(good, "http://evil.example/v1/chat/completions"), 404),
            (b"DELETE /v1/models/x HTTP/1.1\r\nAuthorization: Bearer " + TOKEN.encode() + b"\r\n\r\n", 404),
            (b"nonsense\r\n\r\n", 400),
            (b"GET /v1/models/.. HTTP/1.1\r\nAuthorization: Bearer " + TOKEN.encode() + b"\r\n\r\n", 404),
        ):
            reply = send(port, request)
            assert str(status).encode() in reply.split(b"\r\n")[0] or status == 400 and b"bad request" in reply, \
                (request[:60], reply[:200])
        assert upstream.seen == []
        # One request per connection: bytes smuggled after it are never a second one.
        reply = send(port, post(good) + post(good, "/v1/embeddings"))
        assert reply.count(b"HTTP/1.1 200") == 1 and len(upstream.seen) == 1
        assert b"Set-Cookie" not in reply and b"x-request-id" in reply
        # Client headers that could redirect, bill elsewhere or confuse a proxy stop here.
        send(port, post(good, headers=("X-Forwarded-Host: evil.example", "OpenAI-Organization: other",
                                       "Connection: upgrade", "Upgrade: websocket")))
        forwarded = {k.lower() for k in upstream.seen[-1][1]}
        assert not forwarded & {"x-forwarded-host", "openai-organization", "upgrade", "connection"}


def test_slow_and_silent_clients_are_cut(tmp_path, monkeypatch):
    from marshal_ai import service
    from marshal_ai.gateway import models

    monkeypatch.setattr(service, "HEADER_TIMEOUT_SECONDS", 0.5)
    monkeypatch.setattr(models, "_BODY_SECONDS", 0.5)
    with gateway(tmp_path) as (_, port, upstream):
        for partial in (b"POST /v1/chat", post(b"{", length="50")):
            started = time.monotonic()
            send(port, partial)
            assert time.monotonic() - started < 5
        assert upstream.seen == []


def test_upstream_failures(tmp_path):
    openai = pytest.importorskip("openai")
    with gateway(tmp_path) as (url, _, upstream):
        client = openai_client(url)
        ask = lambda word: client.chat.completions.create(model="chat", messages=[{"role": "user", "content": word}])
        with pytest.raises(openai.InternalServerError, match="redirect"):
            ask("REDIRECT")
        with pytest.raises(openai.RateLimitError, match="slow down"):
            ask("BUSY")
    assert [o["error"] for o in entries(tmp_path, "model_outcome")] == ["other", "rate_limited"]
    with gateway(tmp_path, upstreams={"openai": "http://127.0.0.1:1"}) as (url, _, _):
        with pytest.raises(openai.InternalServerError, match="could not reach"):
            openai_client(url).chat.completions.create(model="chat", messages=HELLO)


def test_upstream_connections_are_reused(tmp_path):
    with gateway(tmp_path) as (url, _, upstream):
        client = openai_client(url)
        for stream in (False, True, False, True, False):
            reply = client.chat.completions.create(model="chat", messages=HELLO, stream=stream)
            if stream:
                list(reply)
        assert len(set(upstream.ports)) == 1


def test_a_rejected_provider_key_is_not_quoted(tmp_path):
    openai = pytest.importorskip("openai")
    with gateway(tmp_path) as (url, _, _):
        with pytest.raises(openai.AuthenticationError) as caught:
            openai_client(url).chat.completions.create(model="chat", messages=[{"role": "user", "content": "KEYBAD"}])
    assert "real-op" not in str(caught.value)


def test_stream_cut_off(tmp_path):
    with gateway(tmp_path) as (url, port, _):
        client = openai_client(url)
        seen = []
        with pytest.raises(Exception):
            for chunk in client.chat.completions.create(
                    model="chat", stream=True, messages=[{"role": "user", "content": "CUT"}]):
                seen.append(chunk)
        assert seen
        body = json.dumps({"model": "chat", "stream": True, "messages": [{"role": "user", "content": "CUT"}]}).encode()
        assert not send(port, post(body)).endswith(b"0\r\n\r\n")  # not passed off as complete
    usage = entries(tmp_path, "model_usage")[0]
    assert usage["estimated"] and usage["prompt_tokens"] >= 0 and usage["completion_tokens"] >= 1
    assert entries(tmp_path, "model_outcome")[0]["success"] is False


def test_client_leaving_mid_stream_is_still_charged(tmp_path):
    with gateway(tmp_path) as (url, _, _):
        stream = openai_client(url).chat.completions.create(
            model="chat", stream=True, messages=[{"role": "user", "content": "SLOW " * 20}])
        next(iter(stream))
        stream.response.close()
        for _ in range(100):
            if entries(tmp_path, "model_usage"):
                break
            time.sleep(0.05)
    usage = entries(tmp_path, "model_usage")[0]
    assert usage["estimated"] and usage["prompt_tokens"] > 10
    assert entries(tmp_path, "model_outcome")[0]["success"] is True  # leaving is not the provider failing


def test_first_words_arrive_before_the_reply_ends(tmp_path):
    with gateway(tmp_path) as (url, _, _):
        client = openai_client(url)
        started = time.monotonic()
        stream = iter(client.chat.completions.create(
            model="chat", stream=True, messages=[{"role": "user", "content": "SLOW"}]))
        next(stream)
        assert time.monotonic() - started < 1.0
        list(stream)
        assert time.monotonic() - started >= 1.5


def test_stop_and_budget(tmp_path):
    openai = pytest.importorskip("openai")
    policies = json.loads(json.dumps(POLICIES))
    policies["model_policy"]["wrappers"][0]["limit_usd"] = 0.02
    with gateway(tmp_path, policies) as (url, _, upstream):
        client = openai_client(url)
        client.chat.completions.create(model="chat", messages=HELLO)  # costs 0.018
        client.chat.completions.create(model="chat", messages=HELLO)
        with pytest.raises(openai.PermissionDeniedError, match="budget exceeded"):
            client.chat.completions.create(model="chat", messages=HELLO)
    (tmp_path / "marshal-state.db").unlink()
    with gateway(tmp_path) as (url, _, upstream):
        client = openai_client(url)
        stream = iter(client.chat.completions.create(
            model="chat", stream=True, messages=[{"role": "user", "content": "SLOW"}]))
        next(stream)
        stop = Quarantine(tmp_path / "quarantine.db")
        stop.quarantine("all", "everything", reason="test", by="ann")
        with pytest.raises(Exception):
            list(stream)  # cut, not completed
        count = len(upstream.seen)
        with pytest.raises(openai.PermissionDeniedError, match="stopped"):
            client.chat.completions.create(model="chat", messages=HELLO)
        with pytest.raises(openai.PermissionDeniedError, match="stopped"):
            client.models.list()
        assert len(upstream.seen) == count


def test_residency_is_the_operators_word(tmp_path):
    openai = pytest.importorskip("openai")
    policies = json.loads(json.dumps(POLICIES))
    policies["model_policy"]["wrappers"] = [
        {"type": "residency", "allowed_by_jurisdiction": {"EU": {"real-claude": "adequacy_decision"}}}]
    with gateway(tmp_path, policies, context={"jurisdiction": "EU"}) as (url, _, upstream):
        with pytest.raises(openai.PermissionDeniedError, match="jurisdiction"):
            openai_client(url).chat.completions.create(model="chat", messages=HELLO)
        assert anthropic_client(url).messages.create(model="claude", max_tokens=1, messages=HELLO)


def test_where_it_may_listen_and_what_it_needs(tmp_path):
    make_project(tmp_path)
    governance = Governance.load(tmp_path / "marshal.yaml")
    proxy = ModelGateway(governance, TOKEN, REAL)
    for host in ("0.0.0.0", "", "192.0.2.1"):
        with pytest.raises(ValueError, match="non-loopback"):
            proxy.serve(host, 0)
    with pytest.raises(ValueError, match="plain http"):
        ModelGateway(governance, TOKEN, REAL, upstreams={"openai": "http://192.0.2.1"})
    with pytest.raises(ValueError):
        ModelGateway(governance, "short", REAL)
    make_project(tmp_path, {"tool_policy": POLICIES["tool_policy"]})
    with pytest.raises(ValueError, match="model_policy"):
        ModelGateway(Governance.load(tmp_path / "marshal.yaml"), TOKEN, REAL)


def test_command_line(tmp_path):
    openai = pytest.importorskip("openai")
    make_project(tmp_path)
    with provider() as upstream:
        env = {**os.environ, "PYTHONPATH": SRC, "OPENAI_API_KEY": REAL["openai"]}
        env.pop("MARSHAL_GATEWAY_TOKEN", None)
        process = subprocess.Popen(
            [sys.executable, "-m", "marshal_ai.cli", "gateway", "models", "--project", str(tmp_path), "--port", "0",
             "--openai-upstream", f"http://127.0.0.1:{upstream.server_address[1]}"],
            stderr=subprocess.PIPE, env=env, text=True)
        try:
            said = ""
            while "GEMINI_API_KEY" not in said:
                line = process.stderr.readline()
                assert line, said
                said += line
            url = re.search(r"OPENAI_BASE_URL=(\S+)", said)[1]
            token = re.search(r"OPENAI_API_KEY=(\S+)", said)[1]
            assert REAL["openai"] not in said
            client = openai.OpenAI(base_url=url, api_key=token, max_retries=0)
            assert client.chat.completions.create(model="chat", messages=HELLO).choices[0].message.content == "Hi"
            process.send_signal(signal.SIGTERM)
            assert process.wait(20) == 0
        finally:
            process.kill()


def test_completion_findings_are_recorded_without_the_text(tmp_path):
    with gateway(tmp_path) as (url, _, _):
        openai_client(url).chat.completions.create(model="chat", messages=[{"role": "user", "content": "TELL"}])
    for _ in range(100):  # written after the reply has been sent
        if entries(tmp_path, "sensitive_data"):
            break
        time.sleep(0.05)
    (finding,) = entries(tmp_path, "sensitive_data")
    assert finding["surface"] == "model_completion" and finding["action"] == "audited_only"


def test_layers_follow_what_the_operator_says(tmp_path):
    flat = {k: dict(v) for k, v in POLICIES.items()}
    only = {"model_policy": {"base": {"type": "allowlist", "routes": {"chat": [{"model": "eu-model"}]}}}}
    flat["model_policy"] = {"base": {"type": "allowlist", "routes": {
        "chat": [{"model": "real-model"}, {"model": "eu-model"}]}}}
    make_project(tmp_path, {"layers": [
        {"name": "company", "policy": flat},
        {"name": "eu", "policy": only, "applies_to": {"jurisdictions": ["EU"]}},
        {"name": "payments", "policy": {"model_policy": {"base": {"type": "allowlist", "routes": {}}}},
         "applies_to": {"attributes": ["team:payments"]}}]})

    def model(**who):
        governance = Governance.load(tmp_path / "marshal.yaml", **who)
        return governance.models.resolve(governance.principal, "chat", governance.context)

    support = {"attributes": ["team:support"]}
    assert model(**support, context={"jurisdiction": "US"}) == "real-model"
    assert model(**support, context={"jurisdiction": "EU"}) == model(**support) == "eu-model"
    for who in ({"attributes": ["team:payments"]}, {}):
        with pytest.raises(ModelCallDenied, match="payments"):
            model(**who, context={"jurisdiction": "US"})


def test_the_gateway_forwards_when_enable_is_on_in_the_same_process(tmp_path):
    from marshal_ai import ModelGuard, Principal
    from marshal_ai.integrations import disable_all, enable

    with gateway(tmp_path) as (url, port, upstream):
        enable(ModelGuard(), Principal(id="a"), model_hosts={f"127.0.0.1:{upstream.server_address[1]}"})
        try:
            reply = openai_client(url).chat.completions.create(model="chat", messages=HELLO)
        finally:
            disable_all()
        assert reply.choices[0].message.content == "Hi" and len(upstream.seen) == 1
