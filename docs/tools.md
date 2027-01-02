# Tools: what your agent may do

Every action an agent takes goes through `ToolGuard`: allowed, refused, or held for a person.

[← Back to the README](../README.md)

## Five-minute version

```python
from marshal_ai import ArgumentRedaction, Principal, RedactingToolPolicy, RiskTierPolicy, ToolGuard

def update_employee_record(employee_id: str, salary_band: str) -> str: ...

policy = RedactingToolPolicy(
    base=RiskTierPolicy({"low": "allow", "medium": "require_approval", "high": "deny"}),
    rules=[ArgumentRedaction(name="salary_band", requires_attribute="role:hr")],
)
guard = ToolGuard(tool=update_employee_record, policy=policy, tool_name="update_employee_record")

hr = Principal(id="rhea", attributes={"role:hr"})
guard.call(hr, {"employee_id": "E123", "salary_band": "L6"}, risk_tier="medium")
# prompts for approval on stdin (default CLIApprovalHandler); audit log shows
# the real salary_band for rhea (role:hr), [REDACTED] for anyone else
```

Run `python examples/tool_governance_example.py` for a fuller walkthrough.

## Stopping prompt-injection exfiltration

```python
from marshal_ai import (
    AttributePolicy, EgressAllowlist, EgressPolicy, FlowLabelingPolicy,
    FlowTracker, LethalTrifectaPolicy, RetrievalGuard, RiskTierPolicy,
)
from marshal_ai.flow import EXTERNAL_COMMUNICATION, PRIVATE_DATA, UNTRUSTED_CONTENT

tracker = FlowTracker(audit_sink=sink)
retrieval = RetrievalGuard(
    retriever,
    # internal docs are private; documents tagged flow_labels=["untrusted_content"]
    # (tickets, web pages, emails) are untrusted
    policy=FlowLabelingPolicy(AttributePolicy(), tracker, default_labels={PRIVATE_DATA}),
    audit_sink=sink,
)
tool_policy = EgressPolicy(
    LethalTrifectaPolicy(
        RiskTierPolicy({"low": "allow"}),
        tracker,
        tool_capabilities={"send_email": {EXTERNAL_COMMUNICATION}, "fetch_url": {UNTRUSTED_CONTENT}},
    ),
    EgressAllowlist(["*.ourcompany.example"]),
    audit_sink=sink,
)
```

A session that has read private data and untrusted content can't also
send something out without approval. That's the "lethal trifecta" (or
Meta's "Rule of Two") behind most real agent data leaks. Any session
needs the destination host to be on the allowlist. Sessions are keyed by
principal id, so give each agent session its own id. Run
`python examples/prompt_injection_defense_example.py` for an injected
support ticket being stopped.

## Check what comes back

A tool's result is input to your model. It can carry a leaked key, someone's
personal data, instructions hidden in invisible characters, or 50 MB of
rows. Marshal looks at it before the model does.

```python
from marshal_ai import Principal, ResultSizePolicy, RiskTierPolicy, SensitiveDataToolPolicy, ToolGuard

policy = ResultSizePolicy(
    SensitiveDataToolPolicy(RiskTierPolicy({"low": "allow"}), scan_results=True),
    max_chars=20_000,
)
fetch = ToolGuard(fetch_ticket, policy=policy)
fetch.call(Principal("support-agent"), {"ticket_id": "T-1"})   # secrets come back as [REDACTED:...]
```

- `scan_results=True` blanks out everything the detectors know, including
  email addresses, phone and card numbers. `scan_results="credentials"`
  blanks out only keys and hidden text, for an agent that needs the contact
  details it looks up.
- A result that is withheld means the tool **did** run. The error says so,
  so an agent doesn't blindly try again.
- `async def` tools work too: `await guard.call(...)`.
- Any policy can override `inspect_result` to rewrite a result or raise
  `ToolResultBlocked`. If inspection itself fails, the result is withheld.
- Not covered: exception messages, generators, images, and text encoded
  inside a result. Instructions written in plain language are not detected
  either; the flow rules above are what limits the damage they can do.

Run `python examples/tool_results_example.py`.

## Human approval without blocking

```python
from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
from marshal_ai.tools import ApprovalPending

queue = ApprovalQueue("approvals.db")
guard = ToolGuard(tool=issue_refund, policy=policy,
                  approval_handler=QueuedApprovalHandler(queue, wait_seconds=0))
try:
    guard.call(agent, {"order_id": "42", "amount": 450}, risk_tier="medium")
except ApprovalPending as pending:
    notify_reviewers(pending.approval_id)      # Slack, a ticket, an admin page

# reviewer: marshal-ai approvals approve approvals.db <id> --as maria@company
guard.call(agent, {"order_id": "42", "amount": 450}, risk_tier="medium")   # now it runs, once
```

Three guarantees hold across processes:

- **Bound to one call.** Each request is keyed by an HMAC of the exact
  call (tool, arguments, principal chain, risk tier). An approval for $450
  doesn't release $4,500. Reviewers see only the redacted arguments, and
  raw values are never stored.
- **Single use.** Spending an approval is one atomic SQL update.
- **Expiry.** Unanswered requests and unused approvals expire (default
  15 minutes).

`wait_seconds > 0` polls instead of returning immediately, and
`wait_for_decision()` waits without blocking an event loop. Run
`python examples/approval_queue_example.py`.

### Who may approve what

With a local queue file, `--as` is a typed name and nobody checks it. To have
each approver sign in and give them roles, run the
[decision service](frameworks.md#agents-that-arent-written-in-python) and add
this to its `service.yaml`:

```yaml
roles:
  payments-lead: {approve: [issue_refund]}   # may see and decide these tools
  auditor: {view: ["*"]}                     # may see, never decide
people:
  maria: {token_sha256: "<digest from marshal-ai serve-token>", roles: [payments-lead]}
```

```bash
export MARSHAL_APPROVER_TOKEN=...      # Maria's own token
marshal-ai approvals list https://marshal.yourcompany.example
marshal-ai approvals approve https://marshal.yourcompany.example apr-1234
```

Nothing is allowed unless a role says so. An agent's token can't approve, a
person's can't act as an agent, and nobody can approve a call made on their
own behalf. For that last check, use the same name in `people` as in
`on_behalf_of`. Only the service should be able to write the queue file:
anyone who can write it can forge a decision. Run
`python examples/approver_roles_example.py`.

## One bounded approval instead of twenty clicks

A grant lets a person approve a narrow slice of work in advance: one agent,
one tool, limits on the arguments, an expiry (24 hours at most) and a number
of uses.

```python
from marshal_ai import GrantApprovalHandler, Grants, ToolGuard
from marshal_ai.approvals import QueuedApprovalHandler

grants = Grants("grants.db", audit_sink=sink)
grants.issue("support-agent", "issue_refund", by="oncall@company", reason="refund backlog",
             expires_in_seconds=7200, max_uses=20,
             constraints={"amount": {"min": 0, "max": 50}, "order_id": {"any": True}})

guard = ToolGuard(tool=issue_refund, policy=policy, audit_sink=sink,
                  approval_handler=GrantApprovalHandler(grants, QueuedApprovalHandler(queue), flow=tracker))
```

```bash
marshal-ai grants issue grants.db support-agent issue_refund --as oncall@company \
    --reason "backlog" --minutes 120 --uses 20 --min amount=0 --max amount=50 --any order_id
marshal-ai grants revoke grants.db g-1a2b --as oncall@company --reason "done"
```

A grant only answers "a person must approve", so it can never turn a refusal
into a yes. Anything outside it goes to your usual approval handler. An
agent can't issue itself one, and a session that has read both outsiders'
text and private data goes back to a person.

## MCP servers

MCP (Model Context Protocol) is now the shared tool-integration standard
most agent frameworks speak. Its Enterprise-Managed Authorization spec
governs whether a client may *connect* to a server — it explicitly does
not govern individual tool actions at runtime, per call, per argument.
`GovernedMCPSession` is that missing per-action check, wrapping a real
mcp 2 `Client` (or its `ClientSession`) so every `call_tool()` goes through the same
`ToolGuard`/`ToolPolicy` machinery above *before* the request reaches the
real MCP server — one governed session covers an agent's tool use across
every framework that talks to that server over MCP, no per-framework
adapter needed.

```python
import asyncio
from mcp import Client
from marshal_ai import Principal, RiskTierPolicy
from marshal_ai.mcp import GovernedMCPSession, MCPToolPins

pins = MCPToolPins(path="mcp-pins.json")  # commit it; review changes like code

async def main():
    async with Client("https://mcp.internal.example/mcp") as client:
        governed = GovernedMCPSession(
            session=client,
            principal=Principal(id="agent-1"),
            policy=RiskTierPolicy({"low": "allow", "high": "deny"}),
            risk_tiers={"delete_database": "high", "read_file": "low"},
            server_id="internal-tools",
            tool_pins=pins,
        )
        tools = await governed.list_tools()  # changed/shadowing tools are left out
        result = await governed.call_tool("read_file", {"path": "README.md"})
        # "delete_database" raises ToolCallDenied — the server never sees it.

asyncio.run(main())
```

Every argument after `arguments` is forwarded to the SDK verbatim, so
swapping a raw client for a governed one needs no call-site changes.
`MCPToolPins` hashes everything the model reads about each tool (name,
description, schemas, annotations). If a server changes a definition after
it was pinned, or a second server offers a tool name another server already
provides, that tool is hidden from `list_tools()` and refused by
`call_tool()` until someone reviews it and calls `pins.approve(...)`. The
default is trust on first use; `MCPToolPins(on_new="deny")` admits only
pre-approved tools.

Run `python examples/mcp_governance_example.py` for allow,
require-approval, deny, a hardcoded-credential block and a rug pull, all
against a real in-process MCP server. Needs `pip install "marshal-ai[mcp]"`.

## Sensitive-data detection

```python
from marshal_ai import AttributePolicy, Document, Principal, RetrievalGuard, SensitiveDataPolicy

# Wraps your real policy — the ACL decision (who's allowed to see this
# document) is unchanged; content that looks like a secret/PII gets
# redacted regardless of who's allowed to see it.
policy = SensitiveDataPolicy(base=AttributePolicy(default="allow"))
guard = RetrievalGuard(retriever=my_retriever, policy=policy)

results = guard.retrieve("support tickets", principal=Principal(id="alice"), k=5)
# a doc's content containing "contact bob@example.com" comes back as
# "contact [REDACTED:EMAIL]" — the redaction, and a finding count (never
# the matched text), both land in the audit trail
```

The same scanner also wraps tool calls (`SensitiveDataToolPolicy` — a
hardcoded credential in the arguments *blocks the call outright*,
regardless of risk tier) and the SDK-patch layer (`marshal_integrations.
enable(guard, principal, scanner=...)` — a credential in an outbound
prompt is blocked *before any network call*; a completion that leaks one
is flagged in the audit trail, since by then the call already happened).
Run `python examples/sensitive_data_example.py` for all three in one
shared audit trail.

## Rate limits, runaway loops, jurisdiction

```python
from marshal_ai import (
    JurisdictionalRiskTierPolicy, Principal, RateLimitPolicy,
    RiskTierPolicy, RunawayAgentPolicy, ToolGuard,
)

# caps call frequency, period — regardless of what any individual call resolves to
rate_limited = RateLimitPolicy(RiskTierPolicy({"low": "allow"}), max_calls=100, window_seconds=60)

# catches a broken retry loop: same tool, same arguments, over and over —
# requires a human reset(), doesn't self-heal like CircuitBreakerPolicy does
loop_guard = RunawayAgentPolicy(rate_limited, identical_call_threshold=5, window_seconds=10)

# same action, more oversight in a specific jurisdiction — never less
policy = JurisdictionalRiskTierPolicy(
    loop_guard, overrides_by_jurisdiction={"EU": {"employment_decision": "require_approval"}}
)
guard = ToolGuard(tool=my_tool, policy=policy)

alice = Principal(id="alice")
guard.call(alice, {...}, risk_tier="employment_decision", context={"jurisdiction": "EU"})
# forced through approval in the EU even if the base policy would allow it outright;
# an identical call repeated 5+ times in 10s trips loop_guard until a human calls
# loop_guard.reset(alice.id); everything above still counts toward rate_limited's cap
```

Three independent questions, stacked: *how often* (rate limit), *is this a
loop* (runaway-agent — a repetition problem, not a frequency one: a busy
but healthy agent can be just as fast), and *does this jurisdiction demand
more oversight* (jurisdictional risk tiering — monotonic, can only add
approval requirements, never remove one the base policy already set).
Run `python examples/agent_reliability_example.py` for all three together.

## When tools break

```python
from marshal_ai import RiskTierPolicy, RunawayAgentPolicy, ToolCircuitBreakerPolicy, ToolGuard

policy = RunawayAgentPolicy(
    ToolCircuitBreakerPolicy(RiskTierPolicy({"low": "allow"}), failure_threshold=5, window_seconds=60),
    identical_call_threshold=20, window_seconds=60, failed_call_threshold=10,
)
guard = ToolGuard(tool=search_orders, policy=policy, audit_outcomes=True)
```

Every call that actually runs is reported (success, latency, exception
*type*, never its message) to the policy. The circuit breaker protects
callers from a broken *tool* and heals itself once failures age out. The
failed-call trigger stops a broken *agent* until a human `reset()`s it.
A denial never counts as a failure. `audit_outcomes=True` also writes a
`ToolOutcomeEntry` per call. It's off by default so existing audit
trails keep their shape. Run `python examples/tool_reliability_example.py`.

## How `ToolGuard` works

- **`ToolPolicy`** — `RiskTierPolicy` (tier → outcome lookup table, the
  default real policy), `AllowAllTools` (audit only, the default),
  `RedactingToolPolicy` (redacts argument values in the audit trail/
  approval prompt — the wrapped tool always gets the real values).
- **`ApprovalHandler`** — `CLIApprovalHandler` (blocks on a stdin prompt —
  the v0.1 "actually runnable today" path) and `AutoApprove` (tests/dev
  only). Implement your own for a Slack button or a web queue.
- A denied or declined call raises `ToolCallDenied` — never a silent no-op.
- **`RateLimitPolicy`** — wraps another `ToolPolicy`; denies once a
  principal exceeds `max_calls` within a trailing `window_seconds`. Every
  attempt counts, including ones the base policy would deny anyway.
- **`RunawayAgentPolicy`** — wraps another `ToolPolicy`; trips a
  *principal* (not a tool, not a deployment) once they've made
  `identical_call_threshold` calls to the same tool with the same
  arguments in `window_seconds` — the "stuck in a broken retry loop"
  failure mode a rate limit alone can't distinguish from a busy, healthy
  agent. Deliberately does **not** self-heal on a timer: stays tripped
  until `reset(principal_id)` is called explicitly.
- **`JurisdictionalRiskTierPolicy`** — wraps another `ToolPolicy`; reads
  jurisdiction from `request.context["jurisdiction"]` and can force a
  *stricter* outcome (e.g. `require_approval`) for a specific risk tier
  in that jurisdiction — monotonic, it can only tighten a base policy's
  decision, never loosen one.
- `ToolCallRequest.context` mirrors `ModelCallRequest.context` — free-form,
  policy-interpreted, and how jurisdiction reaches `ToolGuard.call(...,
  context={"jurisdiction": "EU"})` the same way it already reaches
  `ModelGuard.resolve(..., context=...)`.

## How sensitive-data detection works

- **`SensitiveDataScanner`** — runs a list of `Detector`s (regex, no LLM
  call — see the module docstring for why) over text. `scan()` reports
  what fired; `redact()` also replaces matches in place. Both report
  findings as `Finding(detector, count)` — never the matched text, so the
  audit trail can't become a second copy of the secret it's meant to
  catch. Defaults cover common credentials (AWS keys, `sk-`/`ghp_`-style
  API keys, JWTs, PEM private key blocks) and common PII (email, US
  phone/SSN, card numbers) — tune `detectors=` per deployment; regexes are
  heuristics, not ground truth.
- **`SensitiveDataPolicy`** — wraps a `Policy`, redacts document content
  after the ACL decision (content-scanning can't block at `evaluate()`
  time; it only ever sees metadata, not content).
- **`SensitiveDataToolPolicy`** — wraps a `ToolPolicy`; a *blocking*
  detector (default: credentials, not PII — see `DEFAULT_BLOCK_DETECTORS`)
  overrides the base decision to deny outright, since tool arguments are
  available at decision time. Non-blocking findings are redacted, same as
  `RedactingToolPolicy`.
- Both take an `audit_sink=` — pass the *same* sink you give the guard so
  findings land in the shared trail (there's no automatic wiring between
  a policy and the guard wrapping it, the same way `RedactingPolicy`
  doesn't audit anything itself either).
- The SDK-patch layer (`marshal_ai.integrations.enable(..., scanner=...)`)
  is the only place that sees real prompt/completion *text* — see its
  Quickstart above.
