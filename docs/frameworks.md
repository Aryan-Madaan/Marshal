# Frameworks and other languages

Add Marshal to an agent you already have.

[← Back to the README](../README.md)

## One line for every model call

```python
import marshal_ai.integrations as marshal_integrations
from marshal_ai import AllowlistModelPolicy, ModelCandidate, ModelGuard, Principal

guard = ModelGuard(policy=AllowlistModelPolicy({"gpt-4o": [ModelCandidate("gpt-4o-mini")]}))
marshal_integrations.enable(guard, Principal(id="service-account"))

# anything below this line — including code inside LangChain, LangGraph,
# CrewAI, AutoGen, or an ADK LlmAgent — is now governed, with zero changes
# to that code:
import openai
openai.OpenAI().chat.completions.create(model="gpt-4o", messages=[...])
# ^ actually calls "gpt-4o-mini"; usage/latency/success auto-reported to
# `guard` from the real response; a request for an unrouted model raises
# ModelCallDenied *before* any network call happens.
```

Run `python examples/framework_integration_example.py` for the OpenAI/
Anthropic case, or `python examples/adk_gemini_example.py` specifically
for Google ADK's default model path (both denial-path-only, so they run
with no API key).

Patches the chat and text-generation calls of the OpenAI, Anthropic and Google
GenAI SDKs, sync and async: `create`, `parse` and `stream` for chat
completions, the OpenAI Responses API, and Anthropic `messages` and
`beta.messages`, plus Gemini's `generate_content` and
`generate_content_stream`. That's 28 methods; `patched_methods()` lists
them so you can assert coverage at startup. Two more options:
`hosted_tools={"web_search"}` refuses any request that enables another
provider-executed tool, since no client-side wrapper can see those run,
and `egress_allowlist=` audits links in model output (see
`examples/hosted_tools_example.py`). Patches are applied by exact method
reference, resolved when `enable()` runs
— not the framework's code, which is what makes this work underneath any
framework built on any of the three without per-framework adapters. For
ADK specifically: `LlmAgent` calls Gemini through `google-genai`'s
`Models.generate_content` by default (not LiteLLM, not the openai/
anthropic clients — checked against ADK's own source, not assumed), and
`LiteLlm(model="openai/...")`/`LiteLlm(model="anthropic/...")` genuinely
does call through to the real `openai`/`anthropic` client classes
underneath (also checked, not assumed) — so `enable()` covers both of
ADK's model paths with the same one call. `disable_all()` restores the
originals. The known cost, stated plainly: this breaks silently on a
breaking SDK change to those exact classes/methods (it'll raise clearly
at `enable()` time, not patch nothing silently — but it will need
updating when that happens). This surface only covers *model*
routing/budget, deliberately — tool-call execution happens inside each
framework's own dispatch code at a different layer with no equivalent
single choke point; use `ToolGuard` directly around your tool functions
for that surface — or, for the frameworks below, use their native hooks.

## Native framework hooks

One `ToolGovernor` (policy, risk tiers, approvals, audit sink) enforced
through each framework's own official extension point:

```python
from marshal_ai import Principal, RiskTierPolicy
from marshal_ai.integrations import ToolGovernor

governor = ToolGovernor(
    policy=RiskTierPolicy({"low": "allow", "medium": "require_approval", "high": "deny"}),
    principal=Principal("support-agent", on_behalf_of=Principal("alice")),
    risk_tiers={"lookup_order": "low", "issue_refund": "medium", "delete_account": "high"},
)

# LangChain v1 / LangGraph
from marshal_ai.integrations.langchain import MarshalToolMiddleware
agent = create_agent(model, tools, middleware=[MarshalToolMiddleware(governor)])

# Claude Agent SDK (built-in and MCP tools alike)
from marshal_ai.integrations.claude_agent_sdk import marshal_hooks
options = ClaudeAgentOptions(hooks=marshal_hooks(governor))

# Google ADK (every agent the runner executes)
from marshal_ai.integrations.adk import MarshalPlugin
runner = Runner(agent=root_agent, app_name="app", session_service=svc, plugins=[MarshalPlugin(governor)])

# OpenAI Agents SDK
from marshal_ai.integrations.openai_agents import govern_tools, marshal_tool_guardrail
govern_tools(agent, marshal_tool_guardrail(governor))

# Pydantic AI (wrap any toolset)
from marshal_ai.integrations.pydantic_ai import MarshalToolset
agent = Agent(model, toolsets=[MarshalToolset(toolset, governor)])

# CrewAI (every tool call in every crew)
from marshal_ai.integrations.crewai import enable_crewai
enable_crewai(governor)

# Microsoft Agent Framework (function middleware)
from marshal_ai.integrations.agent_framework import MarshalFunctionMiddleware
agent = ChatAgent(chat_client=client, tools=tools, middleware=[MarshalFunctionMiddleware(governor)])

# A2A: what your agent sends to *other* agents
from marshal_ai.integrations.a2a import MarshalA2AInterceptor
a2a_client.add_interceptor(MarshalA2AInterceptor(governor))   # governed as "a2a:<agent name>"
```

A refused call never runs. Where the framework allows it, the model gets
the reason back as the tool's result, so the agent can recover instead of
crashing. Through the Claude Agent SDK, an allowed call returns no
decision, so the SDK's own permission prompts still apply. For the
LiteLLM proxy, `marshal_ai.integrations.litellm.MarshalGuardrail` governs
model routing and the proxy's MCP gateway in one guardrail. Run
`python examples/framework_hooks_example.py` (offline, including a real
LangChain agent run).

## Agents that aren't written in Python

`serve` runs a small HTTP service, so an agent in TypeScript or Go, or a
gateway, gets the same decisions, limits, quarantine and audit trail. It
decides and records. It never runs a tool or forwards a model call.

```bash
marshal-ai serve-token        # a token for the client, and its digest for the config
```

```yaml
# service.yaml
clients:
  support-gateway:
    token_sha256: "<digest>"
    agent_prefix: "support/"
    attributes: [role:support]
default_tier: high
tool_tiers: {search_kb: low, issue_refund: medium}
context_keys: [jurisdiction]
```

```bash
marshal-ai serve policies.yaml --clients service.yaml --audit audit.db \
    --state state.db --approvals approvals.db --quarantine quarantine.db

curl -s http://127.0.0.1:8787/v1/tools/authorize -H "Authorization: Bearer $MARSHAL_TOKEN" \
    -d '{"principal": "support/session-1", "tool": "issue_refund", "arguments": {"order": "42"}}'
```

**Go ahead only on `"decision": "allow"`.** Treat anything else, including
an error or a timeout, as no. The server config, not the request, decides
which agents a client may act as, their attributes, and how risky each tool
is. The service speaks plain HTTP on this machine only by default, so put
TLS in a proxy in front of it.

Endpoints: `POST /v1/tools/{authorize,result,outcome}`,
`POST /v1/models/{resolve,usage,outcome}` and `GET /healthz`. From Python,
use `ServiceClient`. Run `python examples/decision_service_example.py`. Send
what a tool returned to `/v1/tools/result` and give the agent only the
`result` it answers with: that is where keys and hidden instructions are
blanked out.
