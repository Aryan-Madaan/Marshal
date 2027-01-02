# Models: which one, for whom, at what cost

`ModelGuard` decides which model a call may use, and stops it when a budget, a legal rule or a loop says so.

[← Back to the README](../README.md)

## Five-minute version

```python
from marshal_ai import AllowlistModelPolicy, BudgetPolicy, ModelCandidate, ModelGuard, Principal

routes = {
    "default-chat-model": [
        ModelCandidate("gpt-fast"),
        ModelCandidate("eu-hosted-model", requires_attribute="region:eu"),
    ]
}
policy = BudgetPolicy(AllowlistModelPolicy(routes), pricing={"gpt-fast": (0.5, 1.5)}, limit_usd=5.0)
guard = ModelGuard(policy=policy)

alice = Principal(id="alice")
model = guard.resolve(alice, "default-chat-model")  # "gpt-fast"
# ... call `model` with whatever LLM client you already use, get real usage back ...
guard.record_usage(alice, model, prompt_tokens=800, completion_tokens=200)

# if the call fails/times out, governed fallbacks — already filtered to
# what alice qualifies for — are right here, no re-checking needed:
for candidate in guard.fallback_chain(alice, "default-chat-model"):
    ...  # retry with candidate
```

Run `python examples/model_governance_example.py` for a fuller walkthrough.

## Model-call loops and budgets

```python
from marshal_ai import BudgetPolicy, ModelRateLimitPolicy, ModelRunawayPolicy

policy = BudgetPolicy(
    ModelRunawayPolicy(ModelRateLimitPolicy(routes, max_calls=600, window_seconds=60),
                       identical_call_threshold=5, window_seconds=60),
    pricing=prices, limit_usd=20.0, enforce_estimates=True,
)
```

`ModelRunawayPolicy` trips when one prompt is resent to the same model
over and over (a broken retry loop). It stays tripped until someone calls
`reset()`. A real conversation never trips it, because its prompt changes
every turn. `enforce_estimates=True` refuses a call whose estimated cost,
assuming the full `max_tokens`, would exceed the budget, *before* it's
made. `marshal_ai.integrations` fills in the prompt fingerprint and
token estimates automatically. The prompt text itself never reaches a
policy.

## Streaming and raw responses

`create(stream=True)`, the `stream()` helpers, `generate_content_stream` and
the OpenAI and Anthropic `with_raw_response` variants are governed like any
other call, sync and async. That includes LangChain, which uses the raw
variants even when it isn't streaming.

```python
marshal_integrations.enable_openai(guard, Principal(id="alice"))   # guard uses a BudgetPolicy

for chunk in client.chat.completions.create(model="gpt-4o", messages=messages, stream=True):
    print(chunk.choices[0].delta.content or "", end="")
# the tokens now count toward alice's budget; once it is spent the next call raises ModelCallDenied
```

Usage, outcome, latency and time to first token are recorded when the stream
ends. If a stream is abandoned, or the server reports no usage, Marshal
charges an estimate and marks it `estimated`. For OpenAI chat completions it
asks for usage with `stream_options.include_usage` and hides the extra
chunk; a server that rejects that option can be opted out with
`stream_options={"include_usage": False}`.

## Cross-border data residency

```python
from marshal_ai import AllowlistModelPolicy, ModelCandidate, ModelGuard, Principal, ResidencyPolicy

routes = {
    "default-chat-model": [
        ModelCandidate("eu-deployment"),
        ModelCandidate("in-deployment"),
    ]
}
policy = ResidencyPolicy(
    AllowlistModelPolicy(routes),
    allowed_by_jurisdiction={
        "EU": {"eu-deployment": "hosted_in_eea"},
        "IN": {"in-deployment": "hosted_in_india"},
    },
)
guard = ModelGuard(policy=policy)

alice = Principal(id="alice")
# jurisdiction describes whose data this call carries, not who alice is —
# the same principal can make calls covering different jurisdictions
model = guard.resolve(alice, "default-chat-model", context={"jurisdiction": "EU"})
# "eu-deployment" — the one candidate actually permitted for EU-governed data,
# and the audit trail records *why*: "...via 'hosted_in_eea'"

guard.resolve(alice, "default-chat-model", context={"jurisdiction": "TH"})
# raises ModelCallDenied — no candidate covers Thailand yet. Fails closed,
# not a silent fall-through to whatever deployment is first in the list.
```

`allowed_by_jurisdiction` maps jurisdiction → `{deployment: mechanism}` — the
mechanism string records your reason for the pairing (hosted in the region,
an adequacy decision, SCCs, BCRs), and it's what lands in
the audit trail's reason alongside the jurisdiction and the resolved
deployment, not just the allow/deny outcome. That mapping is a decision
only your data controller/fiduciary can make (GDPR calls the role
controller, India's DPDP Act calls it data fiduciary, Singapore's PDPA
calls the processor side a data intermediary — different labels, same
functional split) — Marshal enforces that decision deterministically at
every call, it doesn't make it for you, and it doesn't verify the
mechanism is still real; keep it in sync with your actual DPA. Pass an
optional `context={"controller": "..."}` too, purely for audit
traceability back to whichever entity's instructions this config encodes.
Run `python examples/residency_example.py` for a fuller walkthrough.

A deployment inside the region is not a transfer, so it needs no adequacy
decision. India's DPDP Act has no transfer mechanisms: s.16 lets the
government restrict countries (none notified on 2027-01-02, and s.16 applies
from 13 May 2027). For purpose, consent, children and transfer checks, see
[privacy laws](privacy-laws.md).

## Data-retention control

```python
from marshal_ai import AllowlistModelPolicy, ModelCandidate, ModelGuard, Principal, RetentionPolicy

policy = RetentionPolicy(
    AllowlistModelPolicy({"m": [ModelCandidate("thirty-day-vendor"), ModelCandidate("zdr-vendor")]}),
    deployment_retention_days={"thirty-day-vendor": 30, "zdr-vendor": 0},
)
guard = ModelGuard(policy=policy)

alice = Principal(id="alice")
guard.resolve(alice, "m", context={"max_retention_days": 0})
# "zdr-vendor" — the only deployment with a zero-data-retention agreement;
# thirty-day-vendor is skipped even though it's the base policy's top pick
```

A different question from residency, and an independent one: a deployment
can sit in the right country and still retain prompts for weeks under a
vendor's default abuse-monitoring window — exactly what a
zero-data-retention (ZDR) requirement exists to rule out. Stack both when
both matter: `RetentionPolicy(ResidencyPolicy(base, ...), ...)`. Same
fail-closed discipline: `max_retention_days` missing from context denies
outright, same as a missing jurisdiction does for `ResidencyPolicy`.

**What neither policy attempts**, because Marshal has no way to verify it
at call time: confirming a vendor's downstream retention/deletion actually
matches what a mechanism promises, or enforcing sub-processor
authorization chains beyond how you name your deployments (name them by
their actual processing chain — e.g. `"claude-bedrock-eu-west-1"` vs.
`"claude-foundry-global"` — since two deployments of "the same model" can
differ exactly in the guarantee that matters here). See `ideas.md` for
what's explicitly out of scope and why.

## Reliability tracking & circuit breaking

```python
from marshal_ai import AllowlistModelPolicy, CircuitBreakerPolicy, ModelCandidate, ModelGuard, Principal

routes = {"default-chat-model": [ModelCandidate("primary"), ModelCandidate("backup")]}
policy = CircuitBreakerPolicy(AllowlistModelPolicy(routes), failure_threshold=3, window_seconds=60)
guard = ModelGuard(policy=policy)

alice = Principal(id="alice")
model = guard.resolve(alice, "default-chat-model")  # "primary"

# ... make your real call with `model`. If it raises, marshal_ai.integrations
# reports this automatically; calling it by hand looks like:
guard.record_outcome(alice, model, success=False, latency_ms=4200.0, error="timeout")
# after 3 such failures within 60s, "primary" is skipped automatically:
guard.resolve(alice, "default-chat-model")  # -> "backup", audited as to why
```

None of Marshal's other policies know whether a resolved deployment is
*actually working* — `ResidencyPolicy`/`RetentionPolicy` are static legal
config, `AllowlistModelPolicy`'s ordering is fixed. `CircuitBreakerPolicy`
is the first policy besides `BudgetPolicy` whose decision depends on
accumulated runtime history, not just the current request: it trips a
specific deployment once it has `failure_threshold`+ recorded failures in
the trailing `window_seconds`, promotes the next already-qualifying
candidate the same way a jurisdiction or retention mismatch does, and
fails closed if every candidate is currently tripped. It's deliberately
not a textbook open/half-open/closed state machine — a trailing time
window self-heals on its own once the window passes the last failure, no
separate recovery/probe logic needed.

`marshal_integrations.enable(guard, principal)` (below) calls
`record_outcome` for you automatically — timing every real call and
classifying a real failure into a short category (`"timeout"`,
`"rate_limited"`, `"server_error"`, `"connection_error"`) from the actual
SDK exception, then **re-raising it unchanged**. Time-to-first-token
isn't covered yet — that needs wrapping a streaming response's own
iterator, tracked in `ideas.md` as a separate follow-up, not folded in
here. Run `python examples/circuit_breaker_example.py` for a fuller
walkthrough.

## How `ModelGuard` works

- **`ModelPolicy`** — `AllowlistModelPolicy` (each logical name maps to an
  ordered candidate list; `resolve` picks the first the principal qualifies
  for, `fallback_chain` returns the rest — already filtered, so a fallback
  is never a backdoor around governance), `AllowAllModels` (passes the
  logical name through unchanged, the default), `BudgetPolicy` (wraps
  another policy, denies once a principal's tracked spend hits a limit —
  spend comes from `record_usage`, reported after your real call
  completes; Marshal never estimates cost ahead of time).
- A denied resolution raises `ModelCallDenied`.

## How `ResidencyPolicy` works

- Wraps any `ModelPolicy` the same way `BudgetPolicy` does — the base
  policy's routing decision passes through unchanged unless the resolved
  deployment isn't a jurisdiction-compliant one.
- Reads jurisdiction from `request.context["jurisdiction"]`, not from the
  principal's attributes — which country's law governs a piece of data is
  a property of that data, not of who's making the call.
- `allowed_by_jurisdiction` maps jurisdiction → `{deployment: mechanism}` —
  the mechanism (adequacy decision, SCC, BCR, certification) lands in the
  audit reason alongside the jurisdiction and resolved deployment, so the
  trail records *why* a transfer was lawful, not just that it was allowed.
  An optional `context["controller"]` rides along too, purely for
  traceability back to the accountable entity.
- Doesn't just check the base's top pick: if a *later*, already-qualifying
  candidate from the base's own fallback chain is jurisdiction-compliant,
  that one is promoted instead of denying outright.
- Fails closed on two distinct conditions: jurisdiction missing from
  context, or a jurisdiction present but uncovered by any candidate. Both
  deny outright — no silent fallback to whatever deployment happens to be
  first in the list.
- `fallback_chain` is filtered the same way `resolve` is: a fallback can
  never route jurisdiction-governed data to a non-compliant deployment
  just because the preferred one is down.

## How `RetentionPolicy` works

- Same wrapping shape as `ResidencyPolicy`, checking a different,
  independent fact: not *where* a deployment sits but *how long* it's
  allowed to keep what it's sent, per `deployment_retention_days`.
- Reads the required ceiling from `request.context["max_retention_days"]`
  — `0` means "this call requires a zero-data-retention deployment."
- Same fail-closed discipline, same fallback-promotion behavior as
  `ResidencyPolicy` — both share a private `_first_compliant` helper
  rather than duplicating that candidate-search logic twice.
- Compose the two when both matter:
  `RetentionPolicy(ResidencyPolicy(base, ...), deployment_retention_days=...)`
  — geography and retention are independent checks; a call can fail
  either one without failing the other.

## How reliability tracking works

- **`ModelGuard.record_outcome(principal, model, success, latency_ms=,
  error=)`** — the sibling to `record_usage` that reports whether a real
  call *attempt* actually worked, not just what it cost. Writes a
  `ModelOutcomeEntry` to the audit trail either way. `error` is a short
  category (`"timeout"`, `"rate_limited"`, `"server_error"`,
  `"connection_error"`), never a raw exception message.
- **`CircuitBreakerPolicy`** — wraps any `ModelPolicy`; trips a specific
  deployment once it has `failure_threshold`+ recorded failures within
  the trailing `window_seconds`, and searches the base policy's full
  qualifying candidate list (same `_first_compliant` helper
  `ResidencyPolicy`/`RetentionPolicy` share) to promote a healthy one
  instead of denying outright. Fails closed if every candidate is
  currently tripped.
- Deliberately a trailing time window, not an open/half-open/closed state
  machine — self-heals once the window passes the last failure, no
  separate recovery/probe logic needed.
- A governance denial is never a recorded failure — `record_outcome` only
  fires after a call was allowed and actually attempted, same separation
  `record_usage` already has from the routing decision itself.
- `marshal_ai.integrations` calls this automatically from real SDK call
  attempts (see below) — timed, classified, and the original exception is
  always re-raised unchanged.
