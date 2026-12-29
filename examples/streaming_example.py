"""A streamed call is counted against the budget like any other.

Runs offline: the real OpenAI client over a mocked transport."""

import json

import httpx2
import openai

import marshal_ai.integrations as marshal_integrations
from marshal_ai import AllowlistModelPolicy, BudgetPolicy, ModelCallDenied, ModelCandidate, ModelGuard, Principal


def server(request):
    chunk = {"id": "c1", "object": "chat.completion.chunk", "created": 0, "model": "gpt-4o-mini"}
    events = [
        {**chunk, "choices": [{"index": 0, "delta": {"content": "Hello!"}, "finish_reason": "stop"}]},
        {**chunk, "choices": [], "usage": {"prompt_tokens": 900, "completion_tokens": 300, "total_tokens": 1200}},
    ]
    sse = "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"
    return httpx2.Response(200, text=sse, headers={"content-type": "text/event-stream"})


guard = ModelGuard(policy=BudgetPolicy(
    AllowlistModelPolicy({"gpt-4o": [ModelCandidate("gpt-4o-mini")]}),
    limit_usd=0.001, pricing={"gpt-4o-mini": (0.001, 0.001)},
))
marshal_integrations.enable_openai(guard, Principal(id="alice"))
client = openai.OpenAI(api_key="sk-offline", http_client=httpx2.Client(transport=httpx2.MockTransport(server)))

for attempt in (1, 2):
    try:
        for chunk in client.chat.completions.create(model="gpt-4o", messages=[], stream=True):
            print(f"call {attempt}: {chunk.choices[0].delta.content}")
    except ModelCallDenied as exc:
        print(f"call {attempt}: denied, {exc.reason}")

outcome = next(e for e in guard.audit_log.all_entries() if e.to_dict()["kind"] == "model_outcome")
print(f"first output after {outcome.ttft_ms:.1f} ms of {outcome.latency_ms:.1f} ms")
