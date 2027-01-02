# Policy files

Rules in a file you can read, review and test, instead of in code.

[← All documentation](../README.md)

## No security team? Start here

`init` asks what each of your agent's tools does, in plain words, and writes
a commented policy file from your answers.

```bash
marshal-ai init policies.yaml          # asks a few questions
# or, in a script:
marshal-ai init policies.yaml --tool send_email=sends_out --tool fetch_url=reads_outside \
    --tool query_crm=reads_private --tool refund=irreversible --allow-host "*.ourco.example"
```

What you get:

- Anything irreversible needs a person's yes. A tool you didn't list is
  refused.
- One conversation can't read outsiders' text and your private data and then
  send something out without a person agreeing.
- Passwords, keys and hidden text are refused on the way in and blanked out
  on the way back.
- Loops, floods and broken tools are stopped.

It then replays known attacks against the file, tells you which ones it
stops, and prints the Python to use it with, plus a command to check the
file again in CI. It doesn't check who an email goes to, and it doesn't cap
your AI provider's bill.

Different rules for teams, countries or agents? See
[layers](../guides/layers.md).

## The format

Keep governance rules in a reviewable, diffable file instead of
application code. YAML needs the optional extra (`marshal-ai[config]`); JSON works with no extra dependency.

```yaml
# policies.yaml
version: 1
tool_policy:
  base: {type: risk_tier, tiers: {low: allow, medium: require_approval, high: deny}}
  wrappers:
    - {type: rate_limit, max_calls: 100, window_seconds: 60}
    - type: jurisdictional_risk_tier
      overrides_by_jurisdiction: {EU: {employment_decision: require_approval}}
model_policy:
  base:
    type: allowlist
    routes:
      default-chat-model:
        - {model: gpt-fast}
        - {model: eu-hosted, requires_attribute: "region:eu"}
  wrappers:
    - {type: budget, pricing: {gpt-fast: [0.5, 1.5], eu-hosted: [0.8, 2.0]}, limit_usd: 5.0}
```

```python
from marshal_ai import ModelGuard, ToolGuard, load_policies

policies = load_policies("policies.yaml")  # or .json, or an already-parsed dict
tool_guard = ToolGuard(tool=my_tool, policy=policies.tool_policy, audit_sink=sink)
model_guard = ModelGuard(policy=policies.model_policy, audit_sink=sink)
```

Each surface (`retrieval_policy`/`tool_policy`/`model_policy`) is a
`base` policy plus an ordered `wrappers` list. The first wrapper wraps
`base` directly, and each later one wraps the result, the same nesting
you'd write by hand. A surface absent from the file comes back as `None`,
leaving that guard's own default. Every built policy is an ordinary
object, so anything that needs a real Python callable rather than data
(a custom `SensitiveDataScanner`, an audit sink for `sensitive_data`
findings, an `ApprovalHandler`) is composed around it in code. Register
your own policy types with `register_builder`.

To ask a person for, or refuse, particular tools whatever their risk tier,
add `- {type: per_tool, require_approval: [send_email], deny: [drop_table]}` to
`wrappers`. It can only make a rule stricter.

It fails closed: an unknown key or type, a mistyped or missing param, a
wrapper in the base slot, an unreadable file, or invalid YAML/JSON all
raise `PolicyConfigError` naming the exact path (e.g.
`model_policy.wrappers[1]: unknown type 'residencyy'`). There is never a
silent fallback to an allow-all policy or a partially loaded result.
YAML is parsed with `yaml.safe_load` only. See `marshal_ai/config.py`'s
docstring for every supported type and param, and run `python
examples/policy_as_config_example.py` for retrieval, tool, and model
policies loaded from `examples/policies.yaml` into one shared audit trail.

## Try a change on last week's traffic

Before you ship a policy change, see what it would have done to calls you
already recorded. Nothing is executed.

```bash
marshal-ai replay audit.db policies.yaml --since-hours 168 \
    --fail-on newly_allowed,approval_dropped,needs_context
```

```python
from marshal_ai import load_policies, render_replay_markdown
from marshal_ai.replay import replay

report = replay(sink, lambda clock: load_policies("policies.yaml", clock=clock))
print(render_replay_markdown(report))
```

Replay runs on the trail's own clock, so rate limits, budgets and breakers
behave as they would have. A trail holds redacted arguments and no request
context, so decisions that depend on those may differ from reality; the
report says how many were affected.

## Attack your own rules in CI

```bash
marshal-ai redteam policies.yaml --send-external send_email --read-untrusted fetch_url \
    --read-private read_hr_record --destructive delete_account
```

Replays known attack patterns against the file and exits with an error if
one gets through. A scenario you didn't configure is reported as not
applicable, never as passed.

## Shadow mode

Every guard — `RetrievalGuard`, `ToolGuard`, `ModelGuard` — takes an
optional `mode: Literal["enforce", "shadow"] = "enforce"`. `"enforce"` is
today's behavior, unchanged. `"shadow"` computes and audits the exact
same policy decision but never acts on it: `RetrievalGuard` returns every
document unfiltered and unredacted; `ToolGuard` never raises
`ToolCallDenied` and never prompts for approval, always calling the
wrapped tool; `ModelGuard.resolve()` never raises, returning a sensible
model (the policy's own governed fallback, or the logical name itself)
even when the real policy would have denied. Every entry a shadow-mode
guard writes sets `shadow=True` and still records what *would* have
happened — which document IDs would have been denied, which argument
fields would have been redacted, whether a call would have required
approval — so `sink.query(denied_only=True)` and `python -m
marshal_ai.cli tail --denied-only` show you exactly what enforcement
would start blocking, before you turn it on.

```python
guard = ToolGuard(tool=my_tool, policy=my_policy, mode="shadow")
guard.call(alice, {...}, risk_tier="high")  # never raises, tool actually runs
for entry in guard.audit_log.tail(5):
    print(entry.shadow, entry.outcome)  # True, "deny" — what WOULD have happened
```

This is the adoption on-ramp: wire Marshal into a production system in
shadow mode with zero risk of breaking anything, watch the audit trail
build up real signal about what your policies would actually do, then
flip `mode="enforce"` once you trust it. Note the one place shadow status
matters downstream: `marshal_ai.reports` (below) reads the same `shadow`
flag to keep would-have-denied decisions out of a compliance document's
real enforcement figures — a shadow "deny" never actually blocked
anything, so it must never be counted as though it did.

Run `python examples/shadow_mode_example.py` for all three guards, side
by side, in both modes.
