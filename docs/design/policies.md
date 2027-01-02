# Rules and decisions

Why each kind of rule works the way it does.

[← Design overview](README.md)

## Secrets and personal data

**Decision point — a fourth top-level module, not folded into
`policy.py`/`tools.py`.** `SensitiveDataPolicy` wraps a `Policy` and
`SensitiveDataToolPolicy` wraps a `ToolPolicy`, so the obvious first
instinct is to put them next to `RedactingPolicy`/`RedactingToolPolicy` in
`policy.py`/`tools.py` respectively. That's not possible without a
circular import: `sensitive.py` needs `SensitiveDataScanner` in both
wrappers, and the scanner has nothing to do with retrieval or tools
specifically, so it can't live inside either of those files without one
of them importing the other's wrapper. Putting the scanner *and* both
wrappers in one new module that sits one layer above `policy.py`/
`tools.py`/`audit.py` (imports from them, is never imported by them)
resolves it cleanly — the same layering relationship
`marshal_ai.integrations` already has with `models.py`.

**Decision point — redact-only at the retrieval layer, block-or-redact at
the tool layer.** This isn't an inconsistency, it's a structural fact
about what each `evaluate()` can see. `Policy.evaluate(principal,
metadata)` only ever receives document *metadata* — by the time
`SensitiveDataPolicy.redact()` sees actual content, the ACL decision to
allow the document has already been made, and there's no interface point
left to retroactively deny it. `ToolPolicy.evaluate(request)` receives the
full `ToolCallRequest`, arguments included, *before* the decision is
final — so a hardcoded credential there can still flip the decision to
deny. Same asymmetry shows up a third time in
`marshal_ai.integrations`: the SDK-patch wrapper can block a prompt before
the network call (nothing has happened yet), but a completion is
scanned audit-only (the call already succeeded — there's nothing left to
prevent, only to flag).

**Decision point — `audit_sink=None` really means "don't audit," not
"audit somewhere invisible."** Every guard (`RetrievalGuard`/`ToolGuard`/
`ModelGuard`) defaults a missing `audit_sink` to a fresh
`InMemoryAuditSink()`, so "you get an audit trail for free" holds even
with zero configuration. `SensitiveDataPolicy`/`SensitiveDataToolPolicy`
deliberately do *not* follow that default. If they silently created their
own private `InMemoryAuditSink()` when none was passed, findings would
be recorded somewhere the caller has no handle to and can never read back
— strictly worse than not recording them, since it looks like there's an
audit trail when there functionally isn't one. Both classes' docstrings
say explicitly: pass the *same* sink you gave the guard.

**Decision point — findings store `"DETECTOR:count"`, never the matched
text.** This mirrors a rule already in the codebase before this feature
existed: `ToolCallEntry.arguments` are always the *redacted* view (see
its docstring in `tools.py`), specifically so the audit log itself can't
leak what a redaction rule was meant to hide. `SensitiveDataEntry.findings`
follows the same discipline for the same reason — the audit trail that
exists to catch a leaked secret must not become a second copy of it.

**Decision point — regex detectors, not an LLM judge.** Covered in depth
in `sensitive.py`'s module docstring; restated briefly
here since it's a real SOLID-adjacent point too: an LLM-based detector
would make `SensitiveDataScanner` depend on network I/O, an API key, and
non-determinism, none of which the rest of Marshal's policy layer
depends on — every existing `Policy`/`ToolPolicy`/`ModelPolicy` is a
pure, synchronous, local decision. Keeping detection regex-based keeps
`marshal_ai.sensitive` consistent with that shape (and closes off the
"a prompt-injected document argues its own scan result" attack the
same way an AI approver could be talked into a dangerous tool call).

## Residency and retention

**Decision point — same file as `BudgetPolicy`, not a new module.**
`marshal_ai.sensitive` above got its own module specifically to avoid a
circular import (the scanner is needed by wrappers of two different base
types, `Policy` and `ToolPolicy`, in two different files). Neither new
class here has that problem: both wrap `ModelPolicy` only, need nothing
`models.py` doesn't already define, and sit next to their nearest sibling
in shape — `BudgetPolicy` — for the same reason `RedactingPolicy` lives
next to `AttributePolicy` rather than off in its own file. Different
inputs led to the opposite, and equally deliberate, placement decision
from `sensitive.py`'s.

**Decision point — context, not principal attributes.**
`ModelCandidate.requires_attribute` already gates candidates on the
*principal's* identity (role, clearance, region). Jurisdiction and
required retention ceiling are deliberately read from
`request.context` instead, because they're facts about the *data in this
specific call*, not the caller — the same service-account principal
legitimately makes one call carrying EU-governed data and the next
carrying India-governed data, and encoding "alice can touch EU data" as a
static attribute would be both wrong (it isn't about alice) and stale the
moment her employer's data footprint changes.

**Decision point — search the base's full qualifying list, not just its
top pick.** The first version of `ResidencyPolicy` only checked whether
`base.resolve()`'s single preferred candidate was jurisdiction-compliant,
and denied outright if not — even when a candidate further down the
base's own `fallback_chain` (already qualified for this principal) would
have passed. Caught by actually running the example script end-to-end,
not by a test in isolation: with two unconditional candidates
(`eu-deployment`, `in-deployment`), a jurisdiction-`"IN"` call always
failed, because `AllowlistModelPolicy` always prefers `eu-deployment`
first regardless of jurisdiction. Fixed with a shared `_first_compliant`
helper: gather `[base's top pick, *base's fallback_chain]`, filter to
compliant candidates, promote the first survivor. `RetentionPolicy` was
written after this fix and shares the same helper from the start, rather
than risking the same bug a second time.

**Decision point — two composable policies, not one combined
"compliance" policy.** Geography and retention are independent facts
about the same deployment (a deployment can be in the right country and
still retain data too long, or vice versa), so they're two single-purpose
wrappers — `RetentionPolicy(ResidencyPolicy(base, ...), ...)` — matching
the existing SRP discipline (`RiskTierPolicy` doesn't also redact;
`BudgetPolicy` doesn't also risk-tier) rather than one class with two
constructor dicts and an implicit AND between them.

**Decision point — the mechanism is part of the audit record, not just
the outcome.** The first version of `ResidencyPolicy` recorded jurisdiction
and resolved deployment but not *why* that pairing was lawful — a gap
between what this same release's cross-border blog post explicitly
argues the audit trail needs ("the jurisdiction, the mechanism, and the
endpoint — not just the outcome") and what the code actually recorded,
caught on a second pass rather than at first review. Fixed by changing
`allowed_by_jurisdiction`'s value type from a bare set of deployment names
to `dict[deployment, mechanism]`, so `resolve()`'s reason string always
states which adequacy decision/SCC/BCR made a specific transfer lawful,
not just that one was found.

**Decision point — what's deliberately not enforced.** Confirming a
vendor's downstream retention/deletion actually matches what a mechanism
or a `deployment_retention_days` entry promises; sub-processor
authorization chains beyond deployment-naming discipline; data-subject
erasure once data has left Marshal's own call boundary; AI-specific
regulatory classification (EU AI Act-style risk tiers) rather than
data-transfer law. None of these have a call-time signal Marshal could
check even in principle — so the docs say so, rather than silently pretending the feature covers more ground than it
does.

## Circuit breaker

**Decision point — library vs. platform, made concrete.** Asked directly
whether Marshal is becoming a "governance platform" and whether it tracks
LLM call failures/latency. The honest answer, checked against the code
rather than asserted: every policy through v0.7 — `ResidencyPolicy`,
`RetentionPolicy`, `RiskTierPolicy`, `AllowlistModelPolicy` — decides from
static config plus the current request only. `BudgetPolicy` was the one
exception (spend tracked over time). `CircuitBreakerPolicy` is the second:
its decision depends on accumulated runtime history (recent failures), not
just what's in the request. That's the actual dividing line between
"library" and "platform" — a feedback loop, not a wider set of static
policy shapes — and it's still a library by that definition: no central
config store, no cross-process state, no dashboard. Policy-as-config
(shipped in v0.12, see below) is the other missing piece, not this one.

**Decision point — `record_outcome` as a new, separate reporting path,
not folded into `record_usage`.** `record_usage` is called only on
success and answers "what did this cost." `record_outcome` is called on
every attempt and answers "did this work, and how fast." Conflating them
would force every existing caller of `record_usage` to also start
reporting reliability data it doesn't have, or force `record_usage` to be
called on failure too (with token counts that don't exist for a call that
never returned). Two questions, two methods, matching the existing
`ModelCallEntry`/`ModelUsageEntry` split (routing decision vs. reported
cost) rather than growing either into a catch-all.

**Decision point — a trailing time window, not an open/half-open/closed
state machine.** The textbook circuit-breaker pattern has three states
and an explicit recovery probe. A plain trailing window (count recent
failures, prune anything older than `window_seconds`) gets the same
practical property — automatic recovery once the underlying problem
stops recurring — for a fraction of the code and no separate probe logic
to get wrong. Simpler and sufficient, not a shortcut: documented here so
a future reader doesn't mistake the missing state machine for an
oversight.

**Decision point — reused `_first_compliant`, didn't build a fourth
copy of the same search.** `ResidencyPolicy` and `RetentionPolicy` already
share this helper for "search the base's top pick plus its fallback
chain for the first candidate satisfying one more constraint."
`CircuitBreakerPolicy` needed the exact same shape (find a non-tripped
candidate) — reusing it instead of writing a third near-identical
loop is the same DRY call this project already made once in this file's
own SOLID audit (the `integrations` wrapper consolidation).

**Decision point — governance denials never count as failures.**
`record_outcome` is only ever called after `ModelGuard.resolve()` already
returned "allow" and a real call was attempted — never on a
`ResidencyPolicy`/`RetentionPolicy`/base-policy denial. Getting this
wrong would mean a deployment correctly, heavily governed (denying most
calls for compliance reasons) looks identical in the circuit breaker's
eyes to one that's actually broken — exactly the kind of conflation this
project's existing tradeoffs section already warns against elsewhere
(sensitive-data findings vs. matched text, budget vs. risk tier).

**Decision point — real exception classes, verified, not guessed.**
`_classify_error` in `marshal_ai.integrations` checks `isinstance` against
`openai`/`anthropic`'s actual exception hierarchy (both installed in the
dev environment and inspected directly — `APITimeoutError` subclasses
`APIConnectionError`; `RateLimitError`/`InternalServerError` subclass
`APIStatusError` — checked via `__mro__`, not assumed from naming
convention), checking more specific subclasses before their parents.
Matches the same discipline the `claude-api`-style "never guess SDK
usage" rule already applies elsewhere in this project's own tooling.

## Rate limits, runaway agents and jurisdiction

**Decision point — three separate classes, not one combined "protect the
agent" policy.** Rate limiting (call frequency), runaway-loop detection
(call repetition), and jurisdictional oversight (risk classification) are
three independent facts about a call, the same way residency and
retention are two independent facts about a model deployment. Collapsing
them into one class with three constructor arguments would repeat the
exact anti-pattern this project has already rejected twice (Residency vs.
Retention as `ModelGuard.py`'s `ResidencyPolicy`/`RetentionPolicy`, kept
separate on purpose; `RiskTierPolicy` not also redacting). Composability
over a combined config surface, consistently.

**Decision point — `RunawayAgentPolicy`, not a second `CircuitBreakerPolicy`.**
Both are "circuit breaker"-shaped in the loose sense (something trips,
something gets denied), which is exactly the trap: `CircuitBreakerPolicy`
trips a *model deployment* on *failure rate*; `RunawayAgentPolicy` trips
a *principal* on *identical-call count*, and can trip on a loop that
succeeds every single time — the two trigger conditions aren't
substitutable, and reusing the name would suggest they were. Naming them
apart was a deliberate choice made before writing
either the class or its tests, not discovered as a bug afterward.

**Decision point — no self-healing timer for `RunawayAgentPolicy`,
unlike `CircuitBreakerPolicy`.** A model deployment recovering from a
transient failure and a runaway agent loop are different kinds of
problem: the deployment's failure rate genuinely can drop on its own
(the outage ends), but a broken termination condition doesn't fix itself
just because a clock ran out — the bug is still there. Requiring an
explicit `reset(principal_id)` reflects that the two failure modes need
different recovery models, not that one class is more "finished" than
the other.

**Decision point — `RateLimitPolicy` counts every attempt, including
ones the base policy denies.** A rate limit is answering "how often is
this principal trying," not "how often are they succeeding" — counting
only allowed calls would let a principal being denied for an unrelated
reason retry indefinitely without ever tripping the rate limit, which
defeats the backstop's actual purpose (protecting against both malicious
abuse and an agent's own bugs, neither of which politely stops retrying
just because the reason for denial is different from rate limiting).

**Decision point — `JurisdictionalRiskTierPolicy` is monotonic, and has
no fail-closed default.** Two asymmetric choices, both deliberate.
Monotonic (can only tighten a base decision, never loosen it) for the
same non-bypassable-fallback reason `AllowlistModelPolicy.fallback_chain`
already establishes: a jurisdiction overlay must never be usable to
argue a stricter base policy down to something more permissive. No
fail-closed default when jurisdiction is absent — unlike `ResidencyPolicy`,
where a missing jurisdiction always denies, because a cross-border
transfer is *always* either lawful or not, but AI-Act-style
classification may genuinely not apply at all outside a jurisdiction
that regulates it; treating "no jurisdiction context" as automatically
high-risk would manufacture oversight requirements the law never
actually imposed.

**Decision point — added `context` to `ToolCallRequest`, not a
`ToolCallRequest`-specific mechanism.** `ModelCallRequest.context`
already existed for exactly this purpose (jurisdiction, in
`ResidencyPolicy`/`RetentionPolicy`). Rather than inventing a
tool-call-specific way to pass "extra facts about this call that aren't
part of the principal's identity," `ToolCallRequest` grew the identical
field, and `ToolGuard.call()` grew the identical `context=` parameter
`ModelGuard.resolve()` already has. One concept, one shape, two guards.

## Shadow mode

**Decision point — `GuardMode` lives in `policy.py`, next to `Principal`.**
Shadow mode is a cross-cutting concern (`RetrievalGuard`/`ToolGuard`/
`ModelGuard` all take `mode: GuardMode`), so it needs a home none of the
three surfaces has to import another surface's file to reach — the same
reasoning that already put `Principal` in `policy.py` rather than in
whichever surface happened to be built first (see "why `policy.py` is its
own file," above). `GuardMode` is a bare `Literal["enforce", "shadow"]`
type alias, not a class hierarchy — no new ABC, nothing to subclass.

**Decision point — `outcome`/`allowed_ids`/`denied_ids` keep their
enforce-mode meaning in shadow entries; `shadow: bool` is the only new
enforcement-status flag.** The alternative (a parallel `would_deny: bool`,
`would_be_outcome: str`, etc., leaving `outcome` always reflecting "what
actually happened") was considered and rejected: it would silently break
`AuditSink.query(denied_only=True)` and the CLI's `!`/otel `ERROR`-status
logic for shadow-mode denials, which is exactly the audience shadow mode
exists to serve — someone trying to answer "what would enforcement have
blocked" needs that to fall out of the *existing* denial-flagging
machinery, not a second, unwired-up flag they have to know to check
separately. Reusing the vocabulary means "would deny" and "did deny" are
literally the same signal, disambiguated only by the new `shadow` flag —
and every existing consumer (`is_denied()`, the CLI, `otel.py`'s
`_write_tool_call`/`_write_model_call`) already handles it correctly with
*zero* changes to any of those three files.

**Decision point — `ModelGuard.resolve()` returns a model, not `None` or
a sentinel, when shadow + denied.** Considered three options: raise
anyway (rejected — spec requires never raising in shadow), return `None`
(rejected — every caller's very next line is "call this model with a real
client"; `None` just moves the crash one line downstream and loses the
"zero risk to prod" property that's shadow mode's entire point), or
compute a real fallback (chosen). `ModelGuard._shadow_fallback_model`
prefers the wrapped policy's own `fallback_chain()` — which can be
non-empty even under a denial (e.g. `BudgetPolicy.fallback_chain`
forwards to its base regardless of tracked spend) — and only falls back
to the bare `logical_name` itself when the policy has genuinely nothing
configured, mirroring `AllowAllModels`'s own last-resort behavior. This
means a shadow `ModelCallEntry` can have `outcome == "deny"` *and* a
non-`None` `resolved_model` at the same time — a new state that never
occurs in enforce mode, documented directly in `ModelCallEntry`'s
docstring so it doesn't read as an inconsistency later, and exactly the
fact `marshal_ai.reports` has to account for (see below): a shadow
"deny" is not a blocked transfer, it's a transfer to a fallback.

**Decision point — `ToolGuard`'s audited `arguments` field stays redacted
in shadow mode; only field *names* (`would_redact_fields`) are added, not
raw values.** Unlike `RetrievalGuard` (which hands the *caller* fully
unredacted content in shadow — there was never any other audience for
that data), the `ToolCallEntry.arguments` field is audit-trail-facing
content whose redaction exists to protect whoever reads the log/approval
prompt, not to enforce anything against the caller. Toggling that off in
shadow mode would mean a policy author who wrote `ArgumentRedaction(
name="ssn", ...)` to keep SSNs out of the audit trail would suddenly get
them in the audit trail the moment they tried shadow mode first — the
opposite of "zero risk." Kept identical to enforce; `would_redact_fields`
(names only) is the new, additive signal for "here's what a stricter/
attribute-gated approver would not have seen."

**Decision point — the two new `AuditEntry` fields (`shadow`,
`would_redact_fields`) live directly on the base dataclass in `audit.py`,
not on a subclass.** The first implementation grew these on
`RetrievalGuard`'s side of a branch boundary that (deliberately, for that
branch) kept `audit.py` off-limits: `retrieval.py` defined a
`RetrievalAuditEntry(AuditEntry)` subclass — same fields, same order,
two new ones with defaults — and called `register_entry_type("retrieval",
RetrievalAuditEntry)` at its own import time, overriding the base
registration `audit.py` performs for plain `AuditEntry`. This was a
legitimate, LSP-safe use of the self-registering-discriminator mechanism
(`RetrievalAuditEntry` is-a `AuditEntry`, same field order, `to_dict()`
inherited unchanged) and the full test suite passed unmodified against
it. A pre-merge review caught the real cost anyway: a plain
`AuditEntry(**shadow_dict)` raises `TypeError` on the two new keys, so
decoding a shadow "retrieval" JSONL/SQLite line only worked because
`marshal_ai/__init__.py` happens to import `retrieval.py` (which
overrides the registry) before any decode runs — correctness riding on
import ordering that a future refactor of `__init__.py` could silently
break, for no remaining reason once `audit.py` was back on the table at
integration time (the parallel-branch constraint that motivated the
subclass no longer applied once every branch merged into one tree).
Fixed by moving `shadow`/`would_redact_fields` directly onto `AuditEntry`
in `audit.py` and deleting `RetrievalAuditEntry` and its re-registration
entirely — `RetrievalGuard` now writes a plain `AuditEntry`, strictly
simpler, with no registry-override, no import-order dependency.
`RetrievalAuditEntry` was never exported, so nothing external depended on
the name. The re-registration *pattern* itself (overriding an
already-registered kind with a strict superset schema) remains a
legitimate, documented escape hatch for a future case where a field
genuinely can't be added to the base file — just not the right call here
once that constraint was lifted.

## Policy files

**Decision point — a translation layer, not a rules engine.** The obvious
precedent is OPA/Rego: policies in their own language, evaluated by their
own engine. Rejected for Marshal because a second evaluator is a second
place governance logic lives, and the two can drift. A Rego-style rule
that the Python classes can't express would mean either a silent gap
(config says deny, nothing enforces it) or a parallel implementation that
has to be kept identical to the real one forever. `load_policies` instead
deserializes into the exact `AttributePolicy`/`RiskTierPolicy`/etc.
objects code would construct, and lets each constructor's own validation
(`AttributePolicy`'s `default` check, `RiskTierPolicy`'s outcome check)
do the rejecting. Constructor `ValueError`/`TypeError`s are re-raised as
`PolicyConfigError` with the config path prefixed, still the
constructor's check doing the work. The cost is stated plainly: config
can only express what the classes already can. That is the point, not a
limitation to grow out of.

**Decision point — `base` + ordered `wrappers`, not arbitrary nesting.**
Every non-base policy in Marshal is a decorator taking `base` as its
first argument, so a chain is the only shape there is. A flat list reads
top-to-bottom in a diff (what a compliance reviewer actually looks at)
where a nested `{type: residency, base: {type: budget, base: ...}}` tree
gets deeper with every rule. Order is first-wraps-base, matching hand
nesting. Each registry entry records its role, so a wrapper in the base
slot, or a base in `wrappers`, fails with a message saying which slot it
belongs in rather than a `TypeError` about a missing argument.

**Decision point — what stays Python-only.** Anything that's an object or
callable rather than data: custom `SensitiveDataScanner` detector regexes,
`audit_sink` instances, `ApprovalHandler`s, custom policy subclasses.
Detector regexes were the closest call. A list of strings is easy to put
in YAML, but it's arbitrary pattern logic authored outside code review,
i.e. a DSL by another name. Narrowing *which* built-in detectors block a
tool call (`block_detectors`) is supported, since that's a subset of
known names validated against `DEFAULT_DETECTORS`. Custom policy types
are reachable through `register_builder` (the same self-registering idiom
as `register_entry_type`), so the escape hatch is code, reviewed as code.

**Decision point — fail closed on every malformed input, and one
exception type.** A governance config that half-loads is worse than one
that doesn't load: the operator believes rules are in force that aren't.
So every problem raises before anything is returned. Unknown keys are
rejected rather than ignored, because a typo'd `wrapers:` that's silently
skipped drops every wrapper. Everything surfaces as `PolicyConfigError`
so a deployment can catch one type at startup and refuse to boot. An
absent surface key is the one non-error: it returns `None`, not an
allow-all stand-in, so the caller decides what absence means.

**Decision point — YAML optional, `safe_load` only.** JSON is stdlib and
always available. PyYAML is a `[config]` extra imported only when a
`.yaml`/`.yml` file is loaded, keeping the core install dependency-free.
A missing PyYAML raises `PolicyConfigError` with the install command.
`yaml.safe_load` is used unconditionally: a policy file is exactly the
kind of input that passes through many hands, and `yaml.load` can
construct arbitrary Python objects. An optional `version: 1` key is
reserved so a future incompatible schema change is rejected loudly
rather than misparsed.

**Audit findings (pre-commit pass).** Two contract violations, both
fixed with regression tests: (1) a missing or non-UTF-8 config file
escaped as a raw `FileNotFoundError`/`UnicodeDecodeError`, breaking the
"catch one type" promise above; file reads now go through one helper that
wraps `OSError`/`UnicodeDecodeError`. (2) `version: true` and
`version: 1.0` passed `version != 1` because `True == 1 == 1.0` in
Python; the check now requires an actual `int`. Also corrected a comment
in `examples/policies.yaml` that claimed the base tool policy already
denies `employment_decision` (it allows it; the EU wrapper is what adds
approval).

## What a conversation has read

**Decision point — session state, not per-call rules.** Every existing
policy judges one call. The attacks that actually leaked data from agents
in 2025-2026 are made of individually normal calls; what's wrong is the
combination one session accumulated (private data + untrusted content +
an outbound channel). So the gate needs state across calls *and* across
surfaces. That's the first Marshal feature where one surface's policy
(`FlowLabelingPolicy`, retrieval) feeds another's (`LethalTrifectaPolicy`,
tools) through a shared object (`FlowTracker`). The tracker is explicit
and injected, not a global, so two agents never share taint by accident.

**Decision point — declared labels, not detection.** A document is
untrusted because of where it came from (a ticket, a web page), not
because its text looks like an injection; classifiers that try the latter
are reliably beaten by adaptive attacks. Labels come from metadata
(`flow_labels`), defaults per retriever, and declared tool capabilities.
The cost, stated in SECURITY.md: an unlabeled untrusted source doesn't
taint anything, so labeling at ingestion is the operator's job.

**Decision point — escalate, monotonically, only the completing call.**
A tool that adds none of the forbidden labels is never gated however
tainted the session is (a calculator keeps working). The completing call
goes to `require_approval` by default, not `deny`, because "this session
read a customer ticket and now wants to send email" is often legitimate
and a human can tell. Like `JurisdictionalRiskTierPolicy`, it can only
tighten. Capabilities are recorded *before* approval is answered: a
declined call over-taints, never under-taints.

**Decision point — MCP annotations only add.** `openWorldHint: true` adds
untrusted/external capabilities; an absent hint adds nothing (the spec's
default for an absent `openWorldHint` is true, but treating every
unannotated tool as open-world would gate nearly everything). A server
can never use annotations to *remove* a declared capability, since
annotations are the server's claim.

## Approved websites

**Decision point — allowlist, conservative parser.** A blocklist of bad
hosts can't keep up; an allowlist of the few hosts an agent should reach
can. The risk of an allowlist is a parser that sees an allowed host where
the HTTP client sees another (`https://allowed@evil/`, backslashes,
look-alike Unicode). Rather than emulate WHATWG parsing, anything
ambiguous is disallowed outright, and hosts compare after IDNA encoding.
Scheme-less `host.tld/path` is matched too, since many tools prepend the
scheme themselves.

**Decision point — model output is audited and sanitized, not blocked.**
By the time output exists the call happened; `integrations.enable(...,
egress_allowlist=)` audits links to other hosts, and `sanitize()` is
offered for the renderer — the component that would actually fetch a
markdown image.

## Acting for someone else

**Decision point — one `Principal` type with a chain, not separate
user/agent types.** Every guard, policy and sink already takes a
`Principal`; adding an optional `on_behalf_of` keeps every existing call
site valid and nests naturally for multi-hop delegation (the gap the IETF
agent-authorization drafts flag). `principal_id` stays the *actor*, so
existing queries and reports keep meaning what they meant.

**Decision point — enforcement is opt-in (`DelegatedPolicy`), recording
is always on.** Intersecting permissions changes what existing
deployments return, so it's a wrapper you choose. Recording the chain on
every audit entry changes nothing for anyone and is what an
accountability trail needs.

## Model-call loops

A model-call loop is the same prompt resent, and a real conversation
never resends one (each turn includes the history). So "identical" is a
SHA-256 of the extracted prompt text, computed in the SDK layer, which is
the only layer that sees text. The policy only ever receives the digest.
Calls with no fingerprint are never counted as identical, so the policy
fails *open* on missing data. That's deliberate: tripping a principal
needs evidence, and `ModelRateLimitPolicy` is the blunt backstop.

## Approvals

**Decision point — bind the approval to the call, not to an id.** An
approval id alone would let an agent get "$5 refund" approved and then
spend that approval on a $5,000 one. The queue keys every request by an
HMAC of (tool, raw arguments, principal chain, risk tier), and only that
exact call can consume it. Re-submitting the identical call finds the
existing request, which is also what makes the non-blocking flow
("pending, retry later") work without callers passing an id back. The
HMAC key is per queue, so the digest can't be brute-forced into
low-entropy argument values. Reviewers only ever see the redacted view.

**Decision point — SQLite again.** Same reasoning as `SQLiteAuditSink`:
durable, transactional, zero new dependencies, safe across processes. The
single-use guarantee is a conditional `UPDATE ... WHERE status =
'approved'` inside `BEGIN IMMEDIATE`, which the concurrency test hammers
with eight racing retries.

**Decision point — `ApprovalPending` subclasses `ToolCallDenied`.** Code
written before the queue existed catches `ToolCallDenied` and stops,
which is the right default for a call that didn't run. Code that knows
about the queue catches `ApprovalPending` first.

## Changing rules and approvals safely

- **Replay uses the trail's clock**, so limits behave as they did, and it
  reports what it could not judge instead of guessing.
- **Grants answer only "needs approval".** They sit in the approval handler,
  after the policy, so no grant can override a refusal.

## GDPR and DPDP checks

**The caller states what Marshal can't see, and silence is a refusal.** Purpose,
categories, children and uses have no default. `processing()` is a context
variable so that framework integrations, which pass no context, can be covered;
work moved to a new thread loses it and is refused.

**One rule set, three thin wrappers.** `DataProtectionRules` judges; the tool,
model and retrieval wrappers only translate. They apply the base decision first
and can only tighten it.

**One rule set per law.** The laws differ in kind (GDPR permits transfers by
mechanism, DPDP restricts countries; DPDP has no legitimate-interests basis), so
a file names one law and a deployment under both stacks two wrappers.

**Country lists live in the policy file, not in code**, so that an adequacy
decision being struck down or a country being restricted is a config change.

**Not built:** deleting data (Marshal doesn't hold it), notices, rights
requests, breach notifications, Article 49 derogations. See
`docs/laws/README.md`.

## EU AI Act

Deciding whether a system is banned or high-risk is legal work that no code can
do from a tool call. So `ai_act` takes the classification as declared, with the
name of who made it, and enforces what follows. Uses are tied to agent ids in
the file, not to a context the application sets per call, so a forgotten or
injected declaration cannot move an agent to a lighter class. The Act's
exceptions to Article 5 and 14(5) are not modelled: refusing, or asking two
people, is the safe side. A high-risk use is refused until `start()` has seen a
durable sink, a stop switch and a person-answered approval handler, because a
policy cannot see how its guard was built. The dates are not enforced in code:
applying a check early is harmless, and dates have already moved once.
