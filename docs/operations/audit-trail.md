# Audit trail and compliance

A record of every decision that shows when someone has edited it.

[← All documentation](../README.md)

## One audit trail

All three guards write to the same kind of `AuditSink` — share one
instance and `sink.query(...)` covers every surface at once:

```python
shared = InMemoryAuditSink()  # or JSONLAuditSink("audit.jsonl")
RetrievalGuard(retriever=my_retriever, audit_sink=shared)
ToolGuard(tool=my_tool, audit_sink=shared)
ModelGuard(policy=my_model_policy, audit_sink=shared)
# shared.query(principal_id="alice") now returns her retrievals, tool
# calls, and model resolutions, in one list, ordered by time.
```

`JSONLAuditSink` persists mixed event types correctly — each line carries
a `kind` discriminator so reading the log back reconstructs the right
dataclass. `query()` filters by `principal_id`, `since`/`until` (Unix
timestamps), and `denied_only`. Implement `AuditSink` yourself to plug in
Postgres, a SIEM, Kafka.

This is meant to scale down as much as up: a solo dev gets a working audit
trail with zero configuration on any surface, and can add real enforcement
incrementally whenever ready. Enterprise use swaps in custom
`Policy`/`ToolPolicy`/`ModelPolicy`/`AuditSink` implementations backed by
whatever's already running.

## Durable audit storage & compliance reports

Durable, tamper-evident SQLite audit storage, and reports generated from the same audit trail every guard
already writes to. `InMemoryAuditSink` doesn't survive a restart;
`JSONLAuditSink` does, but an append-only text file can be edited or
truncated after the fact with no way to detect it. `SQLiteAuditSink`
closes both gaps on stdlib `sqlite3` alone — no new dependency:

```python
from marshal_ai import SQLiteAuditSink, ToolGuard

sink = SQLiteAuditSink("audit.db")  # survives process restart: same file, new process, same trail
guard = ToolGuard(tool=my_tool, audit_sink=sink)
...
result = sink.verify()  # ChainVerificationResult(ok=True, checked=142) if nothing's been tampered with
```

`marshal_ai.reports` derives two reports *purely* from
whatever `AuditSink` you hand it — `InMemoryAuditSink`, `JSONLAuditSink`,
`SQLiteAuditSink`, or your own:

```python
from marshal_ai import (
    article12_activity_record, cross_border_data_flow_report,
    render_activity_record_markdown, render_cross_border_markdown,
)

print(render_cross_border_markdown(cross_border_data_flow_report(sink)))
print(render_activity_record_markdown(article12_activity_record(sink, granularity="day")))
```

Both reports read every entry's `shadow` flag and keep shadow-mode
would-have-happened decisions in a clearly separate section — a shadow
"deny" never actually blocked anything, so it's never folded into the
real allowed/denied/approval-required or cross-border transfer figures
these reports exist to get right. Run `python
examples/compliance_report_example.py` for a full end-to-end walkthrough.

## Keep the trail for years, from many machines

```python
from marshal_ai import PostgresAuditSink, SQLiteAuditSink, verify_archive

sink = SQLiteAuditSink("audit.db")
result = sink.archive(time.time() - 180 * 86400, "audit-2026-h1.jsonl.gz")
store_elsewhere(result.anchor)          # somewhere the database's writer can't reach
assert verify_archive("audit-2026-h1.jsonl.gz", sink=sink, anchor=result.anchor).ok

shared = PostgresAuditSink("postgresql://audit_writer@db/marshal")   # one chain for every machine
```

```bash
marshal-ai archive audit.db audit-2026-h1.jsonl.gz --older-than-days 180
marshal-ai verify audit.db audit-2026-h1.jsonl.gz --anchor "$ANCHOR"   # exits 1 on failure
```

`archive` moves the oldest records into a compressed file while the live
chain keeps verifying; deleting that file is your retention deletion. Both
commands print an anchor. Keep it somewhere else and pass it back later: it
is what catches the newest records being deleted, or the whole file being
rolled back, which a hash chain can't see by itself. Several processes can
write to one SQLite trail. Upgrade all of them before you archive.
`PostgresAuditSink` needs the `pgvector` extra (for psycopg) and has no
`archive()`.

Before you delete anything, check the minimum you must keep. India's DPDP
Rules 6(1)(e) and 8(3) set one year for processing logs (from 13 May 2027),
so the 180 days above is too short to delete after. The EU AI Act's six
months (Art. 26(6)) applies to high-risk systems from 2 December 2027
(Annex III) or 2 August 2028 (Annex I). The
GDPR sets no number: keep logs only as long as you need them. See
[privacy laws](../laws/README.md) and [the EU AI Act](../laws/eu-ai-act.md).

## Serious-incident reports (EU AI Act Article 73)

```python
from marshal_ai import incident_candidates, record_incident, render_incident_markdown, serious_incident_report

incident_candidates(sink)          # triage signals: blocked exfiltration, trifecta hits, changed MCP tools...
incident = record_incident(sink, Principal("dpo@company"), title="...", category="fundamental_rights",
                           description="...", role="deployer", affected_principals=("agent-7",))
print(render_incident_markdown(serious_incident_report(sink, incident.incident_id)))
```

Article 73 is about high-risk systems. The Act's high-risk rules apply from 2
December 2027 (Annex III) and 2 August 2028 (Annex I); we read Article 73 as
biting from then, although the article carries no date of its own.

Marshal never declares an incident on its own; that's a legal judgment.
It surfaces signals, records the human declaration (and the awareness
time that starts the clock) in the tamper-evident trail, and computes the
Article 73 deadlines: 15 days, 10 for a death, 2 for critical
infrastructure or widespread infringement, and 24 hours for a deployer's
notice to the provider (from the Commission's draft guidance of September
2025, not the Act). The report includes the related activity (counts,
never content) and chain verification. Publish `sink.anchor()` somewhere
the database's writer can't rewrite, and `sink.verify(anchor=...)` also
catches deleted recent records, which a hash chain alone can't. Run
`python examples/incident_report_example.py`. Not legal advice.
