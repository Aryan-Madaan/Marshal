"""Every SDK call that sends data or costs money is governed or refused. The
first test fails when an SDK release adds an endpoint nobody has judged."""

import asyncio
import inspect

import anthropic
import google.genai
import httpx2
import openai
import pytest

import marshal_ai.integrations as marshal_integrations
from marshal_ai.audit import InMemoryAuditSink
from marshal_ai.integrations._surface import HARMLESS, REFUSED, walk
from marshal_ai.models import AllowlistModelPolicy, ModelCallDenied, ModelCandidate, ModelGuard
from marshal_ai.policy import Principal

PROVIDERS = ("openai", "anthropic", "google")
GOVERNED = frozenset(marshal_integrations._GOVERNED)
ALICE = Principal(id="alice")


@pytest.fixture(autouse=True)
def restore():
    yield
    marshal_integrations.disable_all()


def test_every_endpoint_of_the_installed_sdks_has_been_judged():
    found = {endpoint for provider in PROVIDERS for _, _, endpoint in walk(provider)}
    unjudged = sorted(found - GOVERNED - HARMLESS - REFUSED)
    assert not unjudged, f"new SDK endpoints: add each to _GOVERNED, or to HARMLESS/REFUSED in _surface.py: {unjudged}"
    assert not sorted((GOVERNED | HARMLESS | REFUSED) - found), "listed endpoints the SDK no longer has"
    assert not GOVERNED & HARMLESS and not GOVERNED & REFUSED and not HARMLESS & REFUSED


def _reachable(obj, path, seen):
    """(path, object) for every SDK resource a caller can reach from a client."""
    for name in dir(type(obj)):
        if name.startswith("_") or name.startswith("with_"):
            continue
        try:
            child = getattr(obj, name)
        except Exception:
            continue
        cls = type(child)
        bases = {b.__name__ for b in cls.__mro__[1:]}
        if bases & {"SyncAPIResource", "AsyncAPIResource", "BaseModule", "BaseSDK"} and cls not in seen:
            seen.add(cls)
            yield f"{path}.{name}", child
            yield from _reachable(child, f"{path}.{name}", seen)


@pytest.mark.filterwarnings("ignore")
def test_nothing_reachable_from_a_client_is_left_unpatched_unless_harmless():
    marshal_integrations.enable(ModelGuard(), ALICE)
    genai = google.genai.Client(api_key="k")
    clients = [
        openai.OpenAI(api_key="k"), openai.AsyncOpenAI(api_key="k"), anthropic.Anthropic(api_key="k"),
        anthropic.AsyncAnthropic(api_key="k"), anthropic.AnthropicBedrock(aws_region="us-east-1"),
        anthropic.AnthropicVertex(region="r", project_id="p"), genai, genai.aio,
    ]
    names = {cls_and_name[:2]: cls_and_name[2] for provider in PROVIDERS for cls_and_name in walk(provider)}
    open_methods, seen = [], set()
    for client in clients:
        for path, resource in _reachable(client, type(client).__name__, seen):
            for cls in type(resource).__mro__:
                for name, member in vars(cls).items():
                    if name.startswith("_") or not inspect.isfunction(member) or (cls, name) not in names:
                        continue
                    if names[cls, name] not in HARMLESS and not hasattr(member, "__marshal_original__"):
                        open_methods.append(f"{path}.{name}")
    assert len(seen) > 100 and not open_methods


def _guard(allow=None, **kwargs):
    sink = InMemoryAuditSink()
    policy = AllowlistModelPolicy({name: [ModelCandidate(target)] for name, target in (allow or {}).items()})
    return ModelGuard(policy=policy, audit_sink=sink, **kwargs), sink


def _entries(sink, kind):
    return [e for e in sink.query() if e.to_dict()["kind"] == kind]


def _transport(sent, body, library=httpx2):
    def handler(request):
        sent.append(request)
        return library.Response(200, json=body)
    return library.MockTransport(handler)


def _openai(sent, body=None, cls=openai.OpenAI):
    http = httpx2.AsyncClient if cls is openai.AsyncOpenAI else httpx2.Client
    return cls(api_key="k", max_retries=0, http_client=http(transport=_transport(sent, body or {})))


def _anthropic(sent):
    return anthropic.Anthropic(api_key="k", max_retries=0,
                               http_client=httpx2.Client(transport=_transport(sent, {})))


@pytest.mark.parametrize("call", [
    lambda c: c.embeddings.create(model="text-embedding-3-small", input="secret"),
    lambda c: c.completions.create(model="gpt-3.5-turbo-instruct", prompt="secret"),
    lambda c: c.images.generate(prompt="a cat", model="gpt-image-1"),
    lambda c: c.images.generate(prompt="a cat"),  # no model named
    lambda c: c.moderations.create(input="x"),
    lambda c: c.batches.create(input_file_id="f", endpoint="/v1/chat/completions", completion_window="24h"),
    lambda c: c.files.create(file=("a.jsonl", b"secret"), purpose="batch"),
    lambda c: c.fine_tuning.jobs.create(model="gpt-4o-mini", training_file="f"),
    lambda c: c.audio.speech.create(model="tts-1", voice="alloy", input="secret"),
    lambda c: c.responses.create(prompt={"id": "pmpt_1"}),  # a stored prompt picks the model
    lambda c: c.responses.compact(model="gpt-4o"),
    lambda c: c.beta.responses.create(model="gpt-4o", input="x"),
    lambda c: c.beta.threads.runs.create(thread_id="t", assistant_id="a"),
    lambda c: c.vector_stores.search("vs_1", query="secret"),
    lambda c: c.realtime.connect(model="gpt-realtime"),
    lambda c: c.embeddings.with_raw_response.create(model="text-embedding-3-small", input="x"),
    lambda c: c.files.with_streaming_response.create(file=("a", b"x"), purpose="batch").__enter__(),
])
def test_openai_calls_outside_the_allowlist_send_nothing(call):
    guard, sink = _guard()
    marshal_integrations.enable_openai(guard, ALICE)
    sent: list = []
    with pytest.raises(ModelCallDenied):
        call(_openai(sent))
    assert not sent
    assert [e.outcome for e in _entries(sink, "model_call")] == ["deny"]


@pytest.mark.parametrize("call", [
    lambda c: c.messages.batches.create(requests=[]),
    lambda c: c.beta.messages.batches.create(requests=[]),
    lambda c: c.beta.files.upload(file=("a", b"secret")),
    lambda c: c.messages.count_tokens(model="claude-x", messages=[]),
])
def test_anthropic_calls_outside_the_allowlist_send_nothing(call):
    guard, _ = _guard()
    marshal_integrations.enable_anthropic(guard, ALICE)
    sent: list = []
    with pytest.raises(ModelCallDenied):
        call(_anthropic(sent))
    assert not sent


@pytest.mark.parametrize("client_class, kwargs", [
    (anthropic.AnthropicBedrock, {"aws_region": "us-east-1"}),
    (anthropic.AnthropicVertex, {"region": "r", "project_id": "p"}),
])
def test_bedrock_and_vertex_beta_messages_are_governed(client_class, kwargs):
    guard, _ = _guard()
    marshal_integrations.enable_anthropic(guard, ALICE)
    with pytest.raises(ModelCallDenied):
        client_class(**kwargs).beta.messages.create(model="claude-x", max_tokens=1, messages=[])


@pytest.mark.parametrize("call", [
    lambda c: c.models.embed_content(model="text-embedding-004", contents="secret"),
    lambda c: c.models.generate_images(model="imagen-3", prompt="a cat"),
    lambda c: c.models.generate_videos(model="veo-2", prompt="a cat"),
    lambda c: c.models.count_tokens(model="gemini-2.0-flash", contents="x"),
    lambda c: c.caches.create(model="gemini-2.0-flash"),
    lambda c: c.batches.create(model="gemini-2.0-flash", src="files/x"),
    lambda c: c.files.upload(file="nothing.txt"),
    lambda c: c.tunings.tune(base_model="gemini-2.0-flash", training_dataset={}),
    lambda c: c.interactions.create(model="gemini-2.0-flash", input="secret"),
    lambda c: asyncio.run(c.aio.models.embed_content(model="text-embedding-004", contents="secret")),
    lambda c: c.aio.live.connect(model="gemini-live"),
])
@pytest.mark.filterwarnings("ignore")
def test_google_calls_outside_the_allowlist_are_refused(call):
    guard, sink = _guard()
    marshal_integrations.enable_google(guard, ALICE)
    with pytest.raises(ModelCallDenied):
        call(google.genai.Client(api_key="k"))
    assert [e.outcome for e in _entries(sink, "model_call")] == ["deny"]


def test_async_refusal_and_completion():
    guard, _ = _guard()
    marshal_integrations.enable_openai(guard, ALICE)
    sent: list = []
    client = _openai(sent, cls=openai.AsyncOpenAI)
    for call in (lambda: client.embeddings.create(model="e", input="x"),
                 lambda: client.uploads.create(bytes=1, filename="a", mime_type="text/plain", purpose="batch")):
        with pytest.raises(ModelCallDenied):
            asyncio.run(call())
    assert not sent


def test_embeddings_are_routed_and_their_usage_recorded():
    guard, sink = _guard({"embed": "text-embedding-3-small"})
    marshal_integrations.enable_openai(guard, ALICE)
    sent: list = []
    body = {"object": "list", "model": "text-embedding-3-small", "data": [{"object": "embedding", "index": 0, "embedding": [0.1]}],
            "usage": {"prompt_tokens": 7, "total_tokens": 7}}
    _openai(sent, body).embeddings.create(model="embed", input=["hello"])
    assert b"text-embedding-3-small" in sent[0].content
    assert [(u.prompt_tokens, u.estimated) for u in _entries(sink, "model_usage")] == [(7, False)]


def test_image_usage_is_recorded_though_the_response_names_no_model():
    guard, sink = _guard({"img": "gpt-image-1"})
    marshal_integrations.enable_openai(guard, ALICE)
    body = {"created": 1, "data": [], "usage": {"input_tokens": 3, "output_tokens": 40, "total_tokens": 43}}
    _openai([], body).images.generate(model="img", prompt="a cat")
    usage = _entries(sink, "model_usage")[0]
    assert (usage.model, usage.prompt_tokens, usage.completion_tokens) == ("gpt-image-1", 3, 40)


def test_counting_tokens_is_checked_but_not_billed():
    guard, sink = _guard({"claude": "claude"})
    marshal_integrations.enable_anthropic(guard, ALICE)
    sent: list = []
    client = anthropic.Anthropic(
        api_key="k", http_client=httpx2.Client(transport=_transport(sent, {"input_tokens": 9})))
    client.messages.count_tokens(model="claude", messages=[{"role": "user", "content": "hi"}])
    assert sent and not _entries(sink, "model_usage")


def test_prompts_of_the_newly_governed_calls_are_scanned():
    from marshal_ai.sensitive import SensitiveDataScanner

    guard, _ = _guard({"e": "e"})
    marshal_integrations.enable_openai(guard, ALICE, scanner=SensitiveDataScanner())
    sent: list = []
    key = "AKIA" + "Z7Q4XN2P9LKD3M5R"
    with pytest.raises(ModelCallDenied):
        _openai(sent).embeddings.create(model="e", input=[f"my key is {key}"])
    assert not sent


def test_extra_body_cannot_swap_the_checked_model_or_prompt():
    guard, _ = _guard({"ok": "ok"})
    marshal_integrations.enable_openai(guard, ALICE)
    sent: list = []
    for extra in ({"model": "forbidden"}, {"tools": []}, {"messages": []}):
        with pytest.raises(ModelCallDenied, match="extra_body"):
            _openai(sent).chat.completions.create(model="ok", messages=[], extra_body=extra)
    assert not sent


def test_named_endpoints_can_be_let_through_and_each_use_is_audited():
    guard, sink = _guard()
    marshal_integrations.enable(guard, ALICE, allow_ungoverned={"openai.files.create", "openai.moderations.create"})
    sent: list = []
    client = _openai(sent, {"id": "file-1", "object": "file", "results": []})
    client.files.create(file=("a", b"x"), purpose="batch")
    client.moderations.create(input="x")  # governed, but names no model
    assert len(sent) == 2
    assert [(e.logical_name, e.outcome) for e in _entries(sink, "model_call")] == [
        ("openai.files.create", "allow"), ("openai.moderations.create", "allow")]
    with pytest.raises(ModelCallDenied):
        client.batches.create(input_file_id="f", endpoint="/v1/embeddings", completion_window="24h")


@pytest.mark.parametrize("names", [{"openai.file.create"}, {"files.create"}])
def test_a_misspelled_opt_in_is_an_error(names):
    guard, _ = _guard()
    with pytest.raises(ValueError):
        marshal_integrations.enable(guard, ALICE, allow_ungoverned=names)


def test_shadow_mode_records_the_refusal_and_lets_the_call_through():
    guard, sink = _guard(mode="shadow")
    marshal_integrations.enable_openai(guard, ALICE)
    sent: list = []
    _openai(sent, {"id": "file-1", "object": "file"}).files.create(file=("a", b"x"), purpose="batch")
    assert sent and [(e.outcome, e.shadow) for e in _entries(sink, "model_call")] == [("deny", True)]


def test_reading_your_own_resources_still_works():
    guard, sink = _guard()
    marshal_integrations.enable_openai(guard, ALICE)
    sent: list = []
    _openai(sent, {"object": "list", "data": []}).files.list()
    assert sent and not sink.query()


def test_a_method_a_newer_sdk_adds_is_refused():
    from openai.resources.embeddings import Embeddings

    Embeddings.summon = lambda self: "sent"
    Embeddings.summon.__module__ = Embeddings.__module__
    try:
        guard, _ = _guard()
        marshal_integrations.enable_openai(guard, ALICE)
        with pytest.raises(ModelCallDenied, match="openai.embeddings.summon"):
            _openai([]).embeddings.summon()
        marshal_integrations.disable_all()
    finally:
        del Embeddings.summon


def test_disable_restores_refused_methods():
    from openai.resources.files import Files

    original = Files.__dict__["create"]
    marshal_integrations.enable(_guard()[0], ALICE)
    assert Files.__dict__["create"] is not original
    marshal_integrations.disable_all()
    assert Files.__dict__["create"] is original


def test_the_clients_own_post_is_governed_or_refused():
    """LiteLLM's OpenAI routes call `client.post` directly, around every resource method."""
    from openai.types.chat import ChatCompletion

    guard, sink = _guard({"chat": "gpt-real"})
    marshal_integrations.enable_openai(guard, ALICE)
    sent: list = []
    client = _openai(sent, {"id": "c", "object": "chat.completion", "created": 0, "model": "gpt-real", "choices": [],
                            "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6}})
    for path, body in (("/chat/completions", {"model": "forbidden", "messages": []}),
                       ("/embeddings", {"model": "forbidden", "input": "x"}),
                       ("/batches", {"input_file_id": "f"})):
        with pytest.raises(ModelCallDenied):
            client.post(path, body=body, cast_to=object)
    assert not sent
    client.post("/chat/completions", body={"model": "chat", "messages": []}, cast_to=ChatCompletion)
    assert b"gpt-real" in sent[0].content
    assert [u.prompt_tokens for u in _entries(sink, "model_usage")] == [4]


def test_async_direct_post_and_opt_in():
    guard, _ = _guard()
    marshal_integrations.enable_openai(guard, ALICE)
    sent: list = []
    with pytest.raises(ModelCallDenied):
        asyncio.run(_openai(sent, cls=openai.AsyncOpenAI).post(
            "/chat/completions", body={"model": "x", "messages": []}, cast_to=object))
    marshal_integrations.disable_all()
    marshal_integrations.enable_openai(guard, ALICE, allow_ungoverned={"openai.client.post"})
    _openai(sent).post("/batches", body={}, cast_to=object)
    assert len(sent) == 1


@pytest.mark.parametrize("call", [
    lambda litellm, **kw: litellm.completion(model="openai/gpt-4o", messages=[{"role": "user", "content": "x"}], **kw),
    lambda litellm, **kw: litellm.completion(
        model="openai/gpt-4o", messages=[{"role": "user", "content": "x"}], stream=True, **kw),
    lambda litellm, **kw: litellm.embedding(model="openai/text-embedding-3-small", input=["x"], **kw),
    lambda litellm, **kw: asyncio.run(litellm.acompletion(
        model="openai/gpt-4o", messages=[{"role": "user", "content": "x"}], **kw)),
])
def test_litellm_openai_routes_are_governed(call):
    litellm = pytest.importorskip("litellm")
    guard, sink = _guard()
    marshal_integrations.enable_openai(guard, ALICE)
    with pytest.raises(Exception, match="denied"):
        call(litellm, api_base="http://127.0.0.1:9/v1", api_key="k", num_retries=0, max_retries=0)
    assert [e.outcome for e in _entries(sink, "model_call")][0] == "deny"
