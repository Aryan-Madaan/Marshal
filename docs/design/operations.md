# Audit trail, state and detection

How records are kept and attacks are found.

[← Design overview](README.md)

## Durable trail and reports

**Why SQLite (stdlib) over a DB dependency.** The brief was durable +
queryable + indexed + survives-restart, without adding a dependency to a
library whose whole pitch is "governance without infra." `sqlite3` is
bundled with every CPython install, gives real transactions and real
indexes, and is a file you can hand to `sqlite3 audit.db` or ship to S3 —
versus adding `psycopg2`/an ORM/a message-queue client for a feature
whose target user is often a solo dev or a mid-size team that doesn't
want to stand up Postgres just to get a compliant audit log. The
`AuditSink` ABC already makes this a non-decision for anyone who *does*
want Postgres/a SIEM: implement `AuditSink` yourself against it.
`SQLiteAuditSink` is the "zero-infra but actually durable" rung between
`JSONLAuditSink` and "bring your own production DB," not a claim that
SQLite is the right choice at every scale.

**Hash-chain design.** Each row stores `(kind, timestamp, principal_id,
data, prev_hash, hash)` where `data` is the entry's own canonical JSON
(`json.dumps(entry.to_dict(), sort_keys=True)` — the same convention
`JSONLAuditSink` already uses for its on-disk lines) and `hash =
sha256(f"{prev_hash}:{data}")`. Chosen over a Merkle tree or a
signed-log scheme because the threat model here is specifically "did
someone edit the SQLite file after the fact," which a linear chain
answers exactly as well as a tree would while being trivial to verify
sequentially and trivial to reason about — no batching, no
tree-balancing edge cases. `GENESIS_HASH = "0" * 64` gives `verify()` a
fixed anchor for record #1 instead of trusting it unconditionally.
`verify()` returns a structured `ChainVerificationResult` (not an
exception) so a report generator can state chain integrity as a fact
without a `try/except` — and stops at the *first* break, since everything
chained after a broken link inherits its own unprovable-ness. Known,
stated limitation: this proves tamper-evidence for a single
`SQLiteAuditSink` file; it does not protect against an attacker with
full read/write access replaying an *entire* forged chain from
`GENESIS_HASH` — that needs an external anchor (e.g. periodically
publishing the latest hash somewhere append-only), out of scope here.

**Report shape.** `reports.py` reads every entry via `entry.to_dict()` +
its `kind` string, not via `isinstance` against concrete entry classes
from `models.py`/`tools.py`/`audit.py` — mirrors `marshal_ai/cli.py`'s
`_summarize`, and keeps a report generator depending on the `AuditSink`/
`AuditableEvent` contract only. Two report functions instead of one
combined "compliance report" — different aggregation dimensions
(jurisdiction/mechanism/controller vs. period/surface/outcome), different
consumers (DPO doing transfer accounting vs. whoever owns the Article 12
record), and forcing them into one shape would mean one query parameter
set doing two unrelated jobs. Both are pure functions of `AuditSink.
query()`'s output — no writes back to the sink, no hidden state — so they
compose with any sink, including ones that don't exist yet.

**Why the reports exclude shadow-mode entries from every real
enforcement figure — see [past reviews](reviews.md) for the full failure
scenario this closes.** In short: `cross_border_data_flow_report` and
`article12_activity_record` were originally written and tested against
`marshal_ai/models.py`/`marshal_ai/tools.py` alone, before shadow mode
existed in the same tree. Once both landed together, a shadow-mode
"deny"/"require_approval" entry — which never actually blocks anything;
shadow mode's entire contract is that the real action always proceeds —
would have been silently counted as a real denial/approval-requirement.
Neither this module's own tests nor shadow mode's own tests could catch
this alone; it only appears once both features are exercised against the
same audit trail, which is exactly the scenario both features' own docs
recommend (share one sink across every guard). Fixed by reading each
entry's `shadow` flag and routing shadow entries into a fully separate
accounting that never touches the real figures — see `ActivityRecord`/
`CrossBorderDataFlowReport`'s docstrings for the field-level shape.

## Incident reports

**Decision point — signals, declaration and report are three separate
steps.** Whether something is a serious incident under Article 3(49) is a
legal judgment, so nothing is ever declared automatically.
`incident_candidates()` is deterministic triage. `record_incident()` puts
the human declaration, and the awareness time that starts the clock,
into the same hash-chained trail as the evidence, so the clock can't be
quietly moved later. The report contains counts and outcomes only, the
same no-content discipline as every other report.

## Tool outcomes

**Decision point — two separate switches.** Reliability policies need
every outcome to work at all, so `ToolGuard` always feeds
`ToolPolicy.record_outcome`. Writing a `ToolOutcomeEntry` per call is a
different decision: it doubles audit volume and changes the trail's shape
for existing consumers (16 existing tests read "the last entry is the
tool call"). So it's `audit_outcomes=True`, off by default.

**Decision point — forward by default through `_base`.** Every tool
wrapper already keeps its wrapped policy in `_base`. The base-class
`record_outcome` forwards there, so outcomes reach a breaker at the
bottom of any stack, including wrappers written before outcomes existed,
without each one opting in.

**Decision point — record the exception type, never the message.**
Exception messages routinely echo arguments (URLs with tokens, account
ids). The type is enough to tell a timeout from a validation error.

**Decision point — "deferred to host" is not "approved".** When the
Claude Agent SDK's own prompt takes the approval, Marshal never sees the
answer. Recording "approved" would claim something Marshal didn't
observe, so the outcome is `deferred_to_host`, and whether the tool then
ran shows up as an outcome entry.

## Operating agents

**Run ids from a context variable, as a field default.** Every entry type
gets `run_id: Optional[str] = field(default_factory=current_run_id)`. An
explicit parameter would have meant touching every guard, every adapter,
and every framework's call path Marshal doesn't control. A context
variable follows asyncio tasks and `copy_context()`, so it reaches inside
frameworks too. The one trap is decoding: an entry rebuilt from an old
log line would call the factory and inherit whatever run is active
*while reading*. `_decode_entry` sets both run fields explicitly before
constructing.

**Health is computed, and "no data" is three different states.** A
system that says "healthy" whenever nothing is wrong *in the data it has*
hides outages. `idle` (alive, no traffic), `unknown` (heartbeats
stopped) and `not_instrumented` (decisions but never any outcomes) are
separate statuses on purpose, because each needs a different response.
Small samples are reported as low confidence rather than judged.

**Quarantine fails closed and is accountable.** It's the one control a
human flips during an incident. If its store is unreadable, the safe
assumption is "everything might be quarantined", so calls are denied.
Every action requires who and why, and is both audited and kept in its
own history table.

**Pseudonyms by keyed HMAC, not a lookup table.** A table mapping
pseudonyms to people is exactly the thing to steal. A keyed HMAC gives
deterministic pseudonyms (every analysis still works) that only the key
holder can recompute, and there's nothing else to leak.

**Red-team checks take factories.** Policies are stateful (rate limits,
flow tracking, breakers), so scenarios must not share an instance, or
one scenario's flood would decide another's outcome. A zero-argument
factory per scenario keeps them independent and deterministic. Anything
not configured is `not_applicable`, never a pass.

**Policy versions hash the parsed config.** Hashing the file would change
on a comment or a reformat. Hashing the canonical JSON of what was parsed
changes exactly when the meaning does.

## Alerts and evaluations

- **Outbox before send.** A notification is a database row before it is
  a network call. Sending first and recording after loses alerts on a
  crash; recording first and leasing gives at-least-once with a stable
  `delivery_id` for receivers to dedupe. Exactly-once isn't offered
  because no webhook receiver can make it true.
- **Acknowledgement is scoped to severity.** Escalation clears an ack.
  An ack on a warning silencing the critical that follows is the failure
  that makes on-call stop trusting alerts.
- **Error types, not messages, are stored** for failed deliveries: an
  exception message from an HTTP client often contains the URL, and
  webhook URLs often contain tokens.
- **Redirects are refused** by the webhook notifier: following one lets
  the receiving host point Marshal anywhere, including cloud metadata
  endpoints.
- **Marshal ships no scorers.** Quality checks are domain-specific and,
  when model-based, steerable by the content they judge. Evaluations are
  for people deciding whether an agent works — never an input to an
  authorization decision. A crashing scorer is recorded as a failure,
  because a missing quality signal reads as "fine".

## State, results and spend

- **One small `StateStore` interface behind every limit**, rather than a
  Redis version of each policy. A store that can't be reached denies the
  call: a limit that vanishes during an outage is not a limit.
- **Trying a fallback doesn't count as a call.** Wrappers ask "would this
  model do?" with `peek=True`, and counting policies skip those. Before, one
  request could use up several slots of its own rate limit.
- **Denial reasons name no one.** They are free text in the audit trail,
  where a pseudonymizing sink can't find an id to replace. Who and by whom
  live in fields.
- **A withheld result says the tool ran.** An agent that reads "denied"
  retries, and a retried payment is paid twice.
- **Missing usage is estimated, not zero.** A stream cut short still cost
  money, and zero would be a way around the budget.

## Service and long-lived audit

- **The service decides and never executes.** A proxy would have to hold
  every tool's credentials, which makes it the best target in the system.
- **Risk tiers and identities come from the server's config.** A caller that
  could state its own tier would state the lowest.
- **Archiving moves the oldest records out and leaves a checkpoint**, so the
  live chain still verifies. Cutting the chain would look like tampering.
- **SQLite writes re-read the head inside the transaction.** Caching it was
  faster and broke the chain as soon as two processes wrote.

## Scan, detect, start

- **Every report says what was not checked.** A clean result from a narrow
  tool, read by someone without a security background, looks like "secure".
- **Detection is counted rules, not a model or a score.** Each says why it
  fired and when it is a false alarm, and nobody can talk it out of a
  finding.
- **Containment is opt-in, capped, and never undone automatically**, because
  a defender that stops agents is also a way to cause an outage.
- **The quarantine's own refusals are recognised by an anchored pattern.** A
  plain substring match would let an agent hide its attempts by putting
  those words in an argument.
- **The generated policy gives each tool its own tier and denies the rest**,
  so a forgotten argument or a new tool stops instead of running.
- **Generated policies redact credentials in results, not contact details.**
  Hiding customers' email addresses would break most support agents on day
  one, and people switch off what breaks things.

## Exported logs

- **Files, not cloud credentials.** A watcher that holds keys to every
  account is the first thing worth stealing.
- **Raw records are dropped while reading.** Request parameters contain
  secrets; only the fields a rule uses are kept.
- **An unread file is a problem, not a silence.** Otherwise a format change
  at a vendor would look like a quiet week.
