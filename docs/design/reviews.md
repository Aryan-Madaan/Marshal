# What past reviews found

Bugs found by reviewing finished work, and how each was fixed.

[← Design overview](README.md)

## The v0.13 review

- **ReDoS in the shipped `EMAIL` detector.** `[A-Za-z0-9._%+-]+@...` with
  no start boundary is quadratic on long text without an `@`: about 20
  seconds on 100 KB, on the request path, over attacker-controlled text.
  Fixed with a boundary lookbehind and possessive, dot-delimited domain
  labels (now ~30 ms). Every detector and URL pattern is now timed against
  adversarial inputs in the test suite.
- **Governance bypass through `parse()`/`stream()`/Responses API/beta
  messages** (see [covering every SDK method](integrations.md#covering-every-sdk-method)). 22 of 28 entry points were ungoverned.
- **Approval TOCTOU.** `call()` evaluated and executed the caller's own
  dict; anything mutating it (including nested values) between approval
  and execution changed what ran. Fixed by snapshotting once.
- **Fail-open edges in `ToolGuard`.** An approval handler returning a
  truthy non-bool counted as approval, and an unknown outcome string fell
  through to the allow path. Both now deny; policy exceptions become an
  audited deny with the exception type only.
- **Claude Agent SDK MCP naming.** Tools arrived as `mcp__server__tool`
  and were evaluated under that name, so a tier configured for the bare
  name never applied. Now audited under the bare name with `mcp_server`
  set; tiers may use either form.
- **Test isolation.** The integrations test fixture's `disable_all()` ran
  after `monkeypatch` undo, "restoring" a test's fake SDK method and
  leaking it into later tests. The fixture now depends on `monkeypatch`.
- **CI never ran on pushes.** The workflow triggered on `main`; the
  branch is `master`.

## The first design review

1. **`marshal_ai.integrations` had four near-duplicate wrapper closures**
   (`_make_openai_wrapper` sync + async, `_make_anthropic_wrapper` sync +
   async) differing only in which provider-specific completion-text
   extractor and usage-reporter they called. Refactored to one generic
   `_make_wrapper` plus a `_PROVIDER_ADAPTERS` table of
   `(extract_completion_text, report_usage)` pairs — a real DRY fix, and
   it also means adding a third provider later is one table entry, not a
   fourth copy-pasted closure (an OCP improvement as a side effect).
   Covered by the existing 13 `test_integrations.py` tests, all of which
   passed unchanged after the refactor (behavior-preserving).

2. **`AuditSink.query(denied_only=True)` didn't recognize
   `SensitiveDataEntry`'s "blocked" action** — see [Open/Closed](principles.md#openclosed) for
   the full failure scenario. Fixed by extracting a module-level
   `is_denied(entry)` function in `audit.py` that checks all three known
   shapes, and using it both in `query()` and in `marshal_ai.cli`
   (see #3). New regression test:
   `test_query_denied_only_includes_sensitive_data_blocked_entries` in
   `tests/test_audit.py`.

3. **`marshal_ai.cli`'s `_is_denied()` independently duplicated the exact
   same duck-typed logic `AuditSink.query()` used** — before this pass
   they happened to agree; after adding `SensitiveDataEntry` they would
   have silently diverged (the CLI's `!` flag would miss blocked
   sensitive-data rows even after the `audit.py` fix, since `cli.py` had
   its own copy). Fixed by deleting `cli.py`'s local `_is_denied()`
   entirely and importing `is_denied` from `audit.py` — one definition,
   used in both places, can't drift again. New test:
   `test_tail_shows_sensitive_data_entries_flagged_when_blocked` in
   `tests/test_cli.py`.

4. **`OpenTelemetryAuditSink` had no handler for the new entry kind.**
   `write()` already degrades gracefully for unknown kinds (exports
   generic attributes rather than crashing — this part was already
   correctly OCP-respecting), but the generic fallback doesn't set span
   status to `ERROR`, so a blocked sensitive-data finding would export as
   a normal-looking span instead of the error-flagged one every other
   denial-shaped event gets. Added `_write_sensitive_data`, registered in
   `_HANDLERS`, following the exact pattern `_write_tool_call`/
   `_write_model_call` already use (`ERROR` status when the outcome is
   the denial-equivalent one). New tests:
   `test_sensitive_data_span_error_status_on_block` and
   `test_sensitive_data_span_ok_status_on_redact` in `tests/test_otel.py`.

5. **Minor import-style inconsistency**: `sensitive.py` imported
   `dataclasses.replace` locally inside a method instead of at module
   top, where every other file that uses it (`policy.py`) imports it.
   Fixed for consistency; no behavior change.

All five were caught by re-reading the new code against the rest of the
codebase's own established conventions, not by a generic linter pass —
each one only shows up once you ask "does this new entry kind actually
flow correctly through every *existing* consumer of the audit trail," which
is exactly the kind of gap SOLID's Open/Closed principle is meant to
catch: extension should not require the extension author to also go audit
every existing call site by hand, but it's still worth doing once, here,
explicitly.

## The v0.11 review

v0.11 shipped four features (shadow mode, real vector-store adapters, MCP
tool-call governance, durable SQLite audit storage + compliance reports)
built in parallel, each on code that couldn't see the others' changes
yet. An independent pre-merge review of the assembled tree caught two
real bugs — both, tellingly, at the *intersection* of two features that
were each individually correct in isolation.

1. **`sinks.py` imported the private `marshal_ai.audit._decode_entry`.**
   `SQLiteAuditSink.all_entries`/`query` needed the same "turn a decoded
   JSON dict back into the right dataclass via its `kind` discriminator"
   reconstruction `JSONLAuditSink.all_entries` already does in-module —
   but `audit.py` exposed no public equivalent, and the task that built
   `sinks.py` had `audit.py` off-limits (parallel work elsewhere touched
   it). Importing the private helper was the least-bad option available
   at the time, self-flagged by its own author as the one corner cut.
   Real violation of the DIP rule this project holds elsewhere: depend on
   Marshal's *public* abstractions, not another module's private members.
   Fixed at integration, once `audit.py` was back on the table: added a
   public `decode_entry(data: dict) -> AuditableEvent` in `audit.py`
   (thin wrapper delegating to the existing `_decode_entry`), and
   `sinks.py` now imports the public name. One source of truth for "kind
   string -> dataclass," publicly reachable from outside `audit.py` for
   the first time.
2. **Shadow-mode entries were counted as real enforcement in the
   compliance reports.** See [durable trail and reports](operations.md#durable-trail-and-reports) for the full writeup — the short version: a
   shadow "deny"/"require_approval" entry never actually blocks anything
   (shadow mode's entire contract is that the real action proceeds
   regardless), but `reports.py` was written and tested before shadow
   mode existed in the same tree, so it folded a shadow "deny" straight
   into `denied`/`denied_transfer_attempts` — numbers a regulator-facing
   document would read as "this system blocked this," when the system in
   fact let it through. A secondary defect shared the same root: a shadow
   `ToolCallEntry`'s raw `outcome == "require_approval"` wasn't in any of
   the three normalized outcome buckets, so it silently vanished from
   `outcome_breakdown`'s rollup entirely. Fixed by reading each entry's
   `shadow` flag and routing shadow entries into `ActivityRecord.
   shadow_counts`/`shadow_totals` and `CrossBorderDataFlowReport.
   shadow_observed_calls`/`shadow_would_have_denied_transfers` — fully
   separate fields, never merged into the real figures, surfaced in their
   own clearly labeled section in both Markdown renderers — plus adding
   `"require_approval"` to the approval-outcome bucket set. Regression
   tests: `test_cross_border_report_excludes_shadow_denies_from_denied_
   transfer_attempts` and `test_activity_record_excludes_shadow_entries_
   from_real_counts` in `tests/test_reports.py`.

Neither bug was visible from inside the branch that "caused" it: shadow
mode's own 16 tests never touch `reports.py`, and `reports.py`'s own
tests were written and passing before shadow mode's `shadow` field
existed. Both only appear once the audit trail both features write to is
actually shared and read back — exactly the integration scenario every
one of Marshal's own docs recommends (one sink, every guard) and exactly
why a real merge-time review pass, not just four independently-green
branches, is the point of the step this file records.

A third item — `RetrievalAuditEntry`, an import-order-fragile way of
adding shadow's two new fields to the retrieval entry type without
editing `audit.py` — was flagged SHOULD-FIX rather than MUST-FIX (it
never actually broke anything the review could reproduce) and is written
up under [shadow mode](policies.md#shadow-mode), since
it's a design-simplification rather than a bug with an observable failure
scenario.
