# Running agents in production

Health, alerts, a kill switch, and limits that hold across machines.

[← All documentation](../README.md)

## Operating agents

```python
from marshal_ai import (PseudonymizingAuditSink, Quarantine, QuarantineToolPolicy, SQLiteAuditSink,
                        agent_run, assess, build_inventory, render_health_markdown, run_costs, run_redteam)

sink = PseudonymizingAuditSink(SQLiteAuditSink("audit.db"), key=key_from_your_vault)
quarantine = Quarantine("quarantine.db", audit_sink=sink)
tools = QuarantineToolPolicy(your_tool_policy, quarantine)

with agent_run(sink, task="where-is-my-order"):      # every entry inside carries the run id
    ...

print(render_health_markdown(assess(sink, window_seconds=900)))   # what's actually failing
build_inventory(sink).dependents_of("tool:track_shipment")         # blast radius
run_costs(sink, pricing).by_task                                   # cost per *successful* run
```

```bash
marshal-ai quarantine add quarantine.db tool track_shipment --as oncall@co --reason "carrier outage"
marshal-ai health audit.db
marshal-ai redteam policies.yaml --send-external send_email --destructive delete_account   # exits 1 on FAIL
```

- `assess` judges from evidence: tool and model outcomes, breaker trips,
  denial rates and heartbeats (`record_heartbeat`). "Idle" (alive, no
  traffic) is kept distinct from "unknown" (heartbeats stopped) and from
  "not instrumented" (no outcome data to judge).
- Quarantine is fail-closed: if the store can't be read, calls are
  denied.
- The red-team battery reports `not_applicable` for any scenario you
  didn't configure, never a silent pass.

Run `python examples/operations_example.py` for a full shift: an outage,
the health report, a CLI quarantine, blast radius and unit cost, and a
red-team gate that catches a missing rate limit.

## Files beside the audit trail

Marshal keeps an empty `audit.db-journal` beside the trail. Leave it there.

If several processes write one trail, `SQLiteAuditSink("audit.db", wal=True)`
is much faster. The newest records may then be in `audit.db-wal`, so don't copy
`audit.db` alone. This always makes a complete copy:

```bash
sqlite3 audit.db ".backup copy.db"
```

## Stop everything

```bash
marshal-ai stop --reason "strange emails going out"
marshal-ai resume --reason "fixed"
```

From then on, every agent that checks the same quarantine database is
refused all tools and models. It works from any terminal on that machine,
takes effect on the next call, and survives restarts. If someone approves a
call that was waiting when you stopped, it is still refused.

Who did it, when and why is kept in that database (`marshal-ai quarantine
history quarantine.db`) and, with a `marshal.yaml`, in the audit trail too.

Know its limits. It doesn't interrupt an action that is already running. It
reaches only agents that check the same file, so an agent on another machine
needs its own, or the [HTTP service](../guides/frameworks.md). It doesn't cover
document search unless that is one of the agent's tools. To stop an agent
that ignores Marshal, take away its keys and end its process.

## Alerts and output quality

```python
from marshal_ai import AlertManager, WebhookNotifier, agent_run, alerts_from, evaluate

with agent_run(sink, task="draft-reply"):
    draft = agent.run(ticket)
    evaluate(sink, {"grounded": your_grounding_check}, draft, context={"sources": docs})  # verdicts only, never the draft

manager = AlertManager("alerts.db", notifiers=[WebhookNotifier(url, secret=key_from_your_vault)], audit_sink=sink)
manager.process(alerts_from(sink))   # call on a schedule; deduplicated, retried, dead-lettered
```

```bash
marshal-ai alerts list alerts.db
marshal-ai alerts ack alerts.db health:task:draft-reply --as oncall@co --reason "rolling back" --audit audit.db
```

- Scorers are yours: a bool, a number in [0, 1], or `Score(passed,
  score)`. A scorer that crashes counts as a failed check. `assess`
  reports each task type's health from them; `run_costs` adds cost per
  *passing* run.
- An alert notifies once, reminds after `renotify_seconds` unless
  acknowledged, re-notifies if it gets worse even when acknowledged, and
  notifies when it resolves. Delivery is at-least-once through a SQLite
  outbox; every notice has a stable `delivery_id`.
- `WebhookNotifier` refuses redirects and credentials in the URL, needs
  https, and signs each body (`verify_webhook_signature` on the
  receiving side).

Run `python examples/alerts_and_evals_example.py`.

## Limits that hold across workers

By default rate limits, budgets, breakers and flow labels live in one
process, so eight workers give you eight times the budget and a restart
forgets everything. Give them one shared store instead: `SQLiteState` for
every process on a machine, `RedisState` (the `redis` extra) across
machines.

```python
from marshal_ai import BudgetPolicy, FlowTracker, RateLimitPolicy, SQLiteState, load_policies

state = SQLiteState("marshal-state.db")
tools = RateLimitPolicy(base_tools, max_calls=100, window_seconds=60, state=state)
models = BudgetPolicy(base_models, pricing, limit_usd=100, period="day", state=state)
tracker = FlowTracker(audit_sink=sink, state=state)
policies = load_policies("policies.yaml", state=state)    # or every limit in a file at once
```

If the store can't be reached, the call is refused and audited. Call
arguments are stored only as SHA-256 fingerprints. A budget is charged when
usage is reported, so calls already in flight can overshoot it, and time
windows use each machine's own clock.

## Seeing what happened

Marshal doesn't ship a web dashboard, deliberately. Two answers instead,
for two different needs:

**Right now, zero infra** — a terminal viewer over a `JSONLAuditSink` file:

```bash
marshal-ai tail audit.jsonl              # last 20 entries
marshal-ai tail audit.jsonl --denied-only
marshal-ai tail audit.jsonl --follow      # live-tail
```

**In production, plug into what you already run** — `OpenTelemetryAuditSink`
exports every audit entry as an OTel span, so it shows up in Grafana,
Honeycomb, Datadog, or a local Jaeger instead of a second, worse dashboard
Marshal would otherwise have to build and maintain forever:

```python
from opentelemetry import trace
from marshal_ai.otel import OpenTelemetryAuditSink  # needs: pip install "marshal-ai[opentelemetry]"

otel_sink = OpenTelemetryAuditSink()
RetrievalGuard(retriever=my_retriever, audit_sink=otel_sink)
```

Spans follow the OpenTelemetry GenAI and MCP semantic conventions wherever
one exists. Tool calls are `execute_tool {tool}` spans with
`gen_ai.operation.name` and `gen_ai.tool.name`, plus `mcp.method.name`
when the call went through MCP. Model spans use `gen_ai.request.model` and
`gen_ai.usage.*`. Delegated calls carry `user.id` (the subject) and
`gen_ai.agent.id` (the actor). Marshal's own `marshal.*` attributes are
kept alongside, since those conventions are still in Development status.
See `marshal_ai/otel.py`'s docstring. `OpenTelemetryAuditSink` is write-only
(`all_entries`/`tail`/`query` raise `NotImplementedError` — spans live in
your tracing backend, not in this process).

## Draw what happened

`marshal-ai inventory audit.db` turns the audit trail into a Mermaid diagram of
which agents used which tools, models and documents. GitHub and many editors
draw it for you.
