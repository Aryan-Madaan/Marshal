# Frameworks, stores and other languages

How Marshal reaches code it does not own.

[← Design overview](README.md)

## Google GenAI

**Decision point — verify a framework-compatibility claim before trusting
it, not after.** Asked to make Marshal easy to wrap over frameworks like
ADK, the honest first step was checking whether the existing README claim
("ADK... gets model governance transparently") was actually true, not
assuming a fix was needed or that the claim already held. It wasn't true
for ADK's default path: `LlmAgent` calls Gemini through `google-genai`
directly, confirmed by reading ADK's own source and docs rather than
inferring from its README prose. The same verify-don't-assume discipline
already applied to the openai/anthropic exception hierarchy in v0.8
applies here to a bigger claim: which SDK a framework actually calls
under the hood isn't something to guess from a framework's marketing
description of itself.

**Decision point — prompt-text extraction became per-provider, not just
completion-text and usage.** Through v0.9, only completion-text
extraction and usage-field-names differed per provider; prompt scanning
was hardcoded to read `kwargs["messages"]`. `google-genai`'s `contents=`
kwarg has a structurally different shape (`Content`/`Part` objects, not
role/content dicts) that a `messages`-shaped extractor can't parse at
all — so `_PROVIDER_ADAPTERS` grew a third leg, and `_scan_prompt_or_raise`
now takes an injected extractor instead of a hardcoded one. This is the
same "add one entry to the table, not a new copy-pasted wrapper" shape
the original `_make_wrapper`/`_PROVIDER_ADAPTERS` refactor from the v0.6
SOLID audit already established — extended for a third differing
concern, not re-invented.

**Decision point — error classification branches by provider, not one
shared check.** openai and anthropic happen to expose identically-named
exception classes, which is what let v0.8's `_classify_error` use one
code path for both. `google-genai` doesn't share that shape at all — no
`RateLimitError`/`APITimeoutError` classes, just `APIError`/`ClientError`/
`ServerError` with a `.code` HTTP status, plus raw transport exceptions
(`httpx`/`requests`) for network-level failures that never reach the
GenAI-specific error classes at all. Forcing one shared classifier across
all three would have meant either silently misclassifying Google failures
as "other" or writing speculative `isinstance` checks against class names
that don't exist. Two classifier functions, correctly scoped to what each
SDK actually raises, beats one classifier pretending three SDKs share a
hierarchy they don't.

## Vector-store adapters

**Decision point — the adapters live in the library, not as separate
`marshal-chroma` / `marshal-langchain` packages.** Each adapter is a
single small factory function with *zero import-time dependency* on its
backend — `from_chroma_collection` / `from_langchain_retriever` only ever
call methods (`.query(...)`, `.invoke(...)`) on an object the caller
already constructed and passed in, so `import marshal_ai.adapters`
succeeds with neither `chromadb` nor `langchain_core` installed, and
having one installed never drags in the other. That removes the usual
reason to split an integration into its own distributable (avoiding a
hard dependency), so a separate package would be pure release/versioning
overhead for two functions. They stay guarded behind optional extras
(`[chroma]`, `[langchain]`) and reached via the `marshal_ai.adapters`
submodule rather than re-exported from the top-level namespace — the same
pattern already used for `marshal_ai.otel` and `marshal_ai.integrations`,
keeping the core `import marshal_ai` free of any optional-backend import.

**Decision point — Chroma's raw `distance` maps straight onto
`Document.score`, never renormalized to a 0–1 "similarity."** That
mapping depends on the collection's configured distance space (l2/
cosine/ip), which Marshal has no way to know from the outside — inventing
a normalization would be a confident-looking number with no actual basis,
exactly the kind of lie-dressed-as-convenience this project's other
tradeoffs sections already reject (see `ResidencyPolicy`'s mechanism
field, `SensitiveDataEntry.findings`'s no-raw-secrets rule). `score`
isn't load-bearing for any governance decision, so leaving it as the raw,
honestly-labeled distance is strictly better than a plausible-looking
guess.

**Decision point — the Chroma adapter accepts `filter=` by that exact
name, reusing `RetrievalGuard`'s existing pushdown extension point
(`_accepts_filter`) rather than adding a new one.** `GroupPolicy.
to_filter` already knows how to produce a native filter dict for any
retriever whose signature accepts `filter=`; the Chroma adapter just
needs to accept that keyword and translate it into a `where` clause —
OCP in the sense the codebase already established (extended behavior via
the existing extension point, zero changes to `RetrievalGuard`, `Policy`,
or `Document`).

## Vector-store connectors

**Decision point — one neutral filter dialect, compiled per store.**
Policies already speak one pushdown dialect (`GroupPolicy.to_filter`'s
Mongo-style `{field: {"$in": [...]}}`). Rather than teach every policy
every store, each connector compiles that dialect into the store's own
filter (MQL, `FieldFilter`, Qdrant `Filter`, bound SQL, a LanceDB
`where`). The dialect is deliberately tiny (equality, membership,
conjunction), because every operator added is another thing eight
compilers must get exactly right.

**Decision point — refuse to translate rather than translate loosely.**
A filter outside the dialect, a non-scalar value, a field name that isn't
a plain identifier, or Firestore's 30-value `in` limit all mean *no
pushdown*, never a best-effort guess. That is always safe, because
`RetrievalGuard` re-checks every document: the worst case is fewer than
k results, never a leak. Rejecting non-scalar values is also what makes
MongoDB operator injection impossible. A value can never *be* an
operator.

**Decision point — test against real backends wherever one can run.** A
connector tested only against a fake proves it matches the fake. MongoDB
(`mongodb-atlas-local` supports `$vectorSearch`) and pgvector run as CI
service containers, pinned by digest. Qdrant and LanceDB run for real
in-process. Firestore's emulator needs a JVM plus gcloud, so the real SDK
builds and serializes the query and only the network round trip is
replaced. Pinecone, Elasticsearch and Weaviate (managed or heavyweight)
use recording fakes that pin the exact request.

## MCP

**Decision point — client-side proxy, not server-side middleware.** MCP
tool governance could live on either side of the connection: a
`GovernedMCPSession` wrapping the client's `ClientSession` (what got
built), or middleware inside an MCP server that checks policy before
dispatching to a registered tool handler. Client-proxy was chosen first
because it matches every other Marshal guard's shape exactly — `ToolGuard`
wraps the *caller's* access to a callable, `RetrievalGuard` wraps the
caller's access to a retriever, `ModelGuard` resolves before the caller's
own SDK call — Marshal governs from the consumer's side of a boundary
throughout, never by modifying the thing being called. It also composes
with zero coordination: any MCP server, first-party or third-party,
already-deployed or not, gets governed the moment a client wraps its
session, with no server-side deploy required. The real limitation, stated
plainly: a client that doesn't route through `GovernedMCPSession` bypasses
governance entirely — this only works when the governance owner also
controls the client. A server operator who can't trust every client to
opt in needs server-side middleware instead, enforcing policy regardless
of which client connects; that's real, different work (a different
extension point in `mcp.server`, not just a different constructor
argument) and was left out on purpose.

**Decision point — reuses `ToolGuard` itself, not just its types.**
`ToolGuard.call()` is synchronous; `mcp.ClientSession.call_tool` is a
coroutine function — a real mismatch, not a cosmetic one. Rather than
duplicating `ToolGuard.call()`'s evaluate -> redact -> (approve) -> audit
sequence in `mcp.py` (which would create exactly the kind of sync/async
copy this codebase's own DRY discipline elsewhere warns against),
`GovernedMCPSession.call_tool` builds a `ToolGuard` per call with
`tool=lambda **kw: self._session.call_tool(name, kw, ...)`. Calling a
Python `async def` function never runs its body — it only constructs a
coroutine object — so `ToolGuard.call()` runs its entire existing,
unmodified code path synchronously, and on the allow/approved branch its
final line (`return self._tool(**arguments)`) merely constructs the real
`call_tool` coroutine, which `GovernedMCPSession` then awaits itself. On
the deny/declined branch, `ToolGuard.call()` raises before ever reaching
`self._tool(...)`, so that coroutine — and the real request it
represents — is never constructed at all, not just uncalled. Verified
under `-W error::RuntimeWarning` (no "coroutine was never awaited" leak
on the deny path) before wiring it into `mcp.py`.

**Decision point — deny raises `ToolCallDenied`, not an `isError=True`
`CallToolResult`.** MCP's own `CallToolResult.isError` shape already means
something specific: the tool *ran* and failed. Reusing it for "governance
blocked this before the server ever saw it" would collapse two different
facts into one shape — exactly the conflation `CircuitBreakerPolicy`'s own
docs already reject elsewhere ("a governance denial is never a recorded
failure"). Raising `ToolCallDenied` — the same exception type `ToolGuard`
and `ModelGuard` already raise on their own denials — keeps one exception
type meaning "Marshal said no" across every surface. A framework loop that
specifically wants `isError` results instead of exceptions can translate
`ToolCallDenied` at its own boundary in one line; not baked into Marshal.

**Decision point — principal bound at session construction, not per
call.** `ToolGuard.call(principal, ...)` takes a principal per call
because it wraps a bare Python callable with no session concept at all.
An MCP `ClientSession` already *is* a session scoped to one connected
identity, so `GovernedMCPSession(session, principal, ...)` binds it once,
matching what the thing being wrapped actually is instead of re-deriving
an already-fixed fact on every call.

**Decision point — `risk_tiers: dict[tool_name, tier]` at the session
level, not inside `ToolPolicy`.** `RiskTierPolicy` maps *tier -> outcome*;
it has no notion of tool names, by design (a `ToolGuard` is already
scoped to one named tool, so this mapping never needed to exist before).
An MCP session exposes many tools, named only at call time, so
`GovernedMCPSession` owns the *tool name -> tier* half of the lookup
itself (with a `default_risk_tier` fallback and a per-call override), and
hands the resolved tier to whatever `ToolPolicy` the caller supplied —
composable with `RiskTierPolicy`, `JurisdictionalRiskTierPolicy`,
`RateLimitPolicy`, `RunawayAgentPolicy`, `SensitiveDataToolPolicy`,
`RedactingToolPolicy`, or any stack of them, unchanged.

**Note on `marshal_ai.mcp`'s own dependency posture:** `ClientSession`/
`CallToolResult`/`ListToolsResult`/`ProgressFnT` are imported only under
`TYPE_CHECKING` — `GovernedMCPSession` duck-types whatever `session`
object it's given (`.call_tool(...)`, `.list_tools(...)`, forwarded via
`__getattr__`), the same way `ToolGuard` never imports whatever library a
wrapped callable came from. `import marshal_ai.mcp` succeeds with no `mcp`
package installed; the `mcp` extra exists purely for whoever wants to
actually *construct* a real `mcp.ClientSession` to hand it.

## Pinned tool definitions

**Decision point — hash what the model reads.** The fingerprint covers
name, title, description, input/output schema and annotations — every
field that reaches the model's context — and excludes transport and UI
metadata. A changed definition is *hidden from `list_tools()`*, not just
refused at call time, because the attack happens when the model reads
the description.

**Decision point — trust on first use by default, `on_new="deny"` for
reviewed deployments.** TOFU keeps adoption frictionless and still catches
the rug pull (the definition changing after you started relying on it).
It can't catch a definition that was malicious from the start; that needs
a review step, which `on_new="deny"` plus a committed pins file provides.
Pins persist as plain JSON, written atomically, so they can be reviewed in
a PR like `policies.yaml`.

**Decision point — shadowing is checked only for tools a server hasn't
had explicitly approved.** Otherwise a human who deliberately approved the
same tool name on two servers could never use it.

## Framework hooks

**Decision point — native hooks over more monkeypatching.** Every major
framework now has an official "may this tool run" hook. Using them is
stable across releases in a way patching internals never is.
`ToolGuard.authorize()` (the old `call()` minus the invocation) is the one
decision path; `ToolGovernor` adapts its result to each framework's
refusal shape. An allowed call through the Claude Agent SDK returns *no*
decision rather than "allow", so the SDK's own permission prompts still
apply: Marshal can only make a call less permitted.

**Decision point — refusals go back to the model where the framework
allows it.** LangChain, ADK and the OpenAI Agents SDK all get an error
result the agent can reason about ("blocked by policy: ...") rather than
an exception that kills the run. `on_deny="raise"` is there for callers
who want the old behavior.

## Covering every SDK method

**Decision point — patch every entry point, and fail loudly if one
disappears.** `parse()`/`stream()` don't route through `create()`, so a
create-only patch silently governed a fraction of real calls. The patch
table lists all 28 entry points; if an installed SDK is missing one,
`enable()` raises instead of patching the rest.

**Decision point — a context variable, not per-call markers, to stop
double governance.** SDKs call their own methods internally
(`responses.stream()` ends up in `responses.create()` when the stream is
entered), and governing the inner call again would re-resolve an
already-resolved model name. A context variable set for the duration of a
governed call, and across the stream manager's `__enter__`, lets the
SDK's own inner call through while any new user call is still governed.

**Decision point — hosted tools are governed at the request.** Tools the
provider executes never pass through any client-side wrapper. The only
honest control is refusing requests that enable them, by tool type,
before they're sent.

## CrewAI

Every CrewAI release pins `mcp<2` and `openai<3`. Adding a `[crewai]`
extra would make `marshal-ai[all]` unsolvable, or push users onto mcp
versions with client-side advisories. Installing it into the dev
environment silently downgraded mcp to 1.23. So the adapter is
dependency-free (a plain hook function), imports CrewAI only inside
`enable_crewai`, and is tested in its own CI job.

## Direct calls, connections and speed

**Direct requests are refused by host, inside the process.** `enable()` wraps
the places Python's HTTP and websocket libraries send from, so a forgotten
`httpx.post` to a provider is caught without naming every library. It catches
mistakes, not an attacker running code in the process; that needs the gateway
and a firewall rule, and the docs say so.

**LiteLLM is governed at its own decorator**, not at the HTTP layer, because
only there are the model, prompt and usage readable. Arguments that change the
model after the check (`fallbacks`, `model_list` and others) are refused.

**Threads share one disk sync, and nobody returns early.** Each `write()` comes
back only after its own record is committed. WAL is faster again but opt-in: a
copy of the database file alone could then miss the newest records.

**`serve` keeps a connection only after a perfect request.** Known token, status
200, strict framing and nothing left over; anything else closes it, so leftover
bytes are never read as a second request. Clients drop a connection after one
idle second and the server after two, so a report isn't sent on a closing one.

**Speed is held by exact tests, not by timings in CI.** Shared runners are too
noisy to compare milliseconds. Tests check instead that `import marshal_ai`
loads no submodule and that three requests share one connection.
