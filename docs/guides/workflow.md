# See the whole agent system, then add guardrails

A **map** shows what an agent system does: agents, tools, models, people,
branches and loops. Marshal reads it from your code or your audit trail, says
where it is dangerous, and writes the rules.

[← All documentation](../README.md) · [Layered rules](layers.md) · [Policy files](../getting-started/policy-files.md)

```bash
marshal-ai map . -o marshal-workflow.json        # reads the code; runs nothing
marshal-ai review marshal-workflow.json --policy policies.yaml --fail-on high
marshal-ai export rules -o .                     # or python, typescript, go, ci
```

Try it on [examples/workflow](../../examples/workflow):

```bash
marshal-ai review examples/workflow/marshal-workflow.json \
    --policy examples/workflow/policies.yaml
```

## For policy makers

Read each risk from the top. It says what could happen, and the **How** line
is the path through the system that makes it possible. Most risks offer a
**fix**. Every fix only makes the rules stricter. The one exception is an
exception: a temporary loosening with a name, a reason and an end date.

Two things to check before you trust a map:

1. **What each tool does.** Marshal guesses from the tool's name. Correct the
   `traits` in the map: `reads_private`, `reads_outside`, `sends_out`,
   `changes_things`, `irreversible`, `none` or `unsure`. A tool marked
   `unsure` is treated as if it could do anything. Tools listed in
   `marshal.yaml` use what you wrote there.
2. **The notes.** They list what could not be read. A map is never proof that
   nothing else exists.

| Risk | What it means |
|---|---|
| Private data can be sent out | Outside text and private data can both reach a tool that sends, with nobody asked. |
| Can't be undone, nobody asked | Deleting, paying or similar runs without a person. |
| A loop with no limit | Steps can repeat without end. |
| No rule names this tool | Rules don't mention it, or no layer applies to the agent. |
| Work passed to wider powers | A weaker agent can ask a stronger one to act for it. |
| Any model, or no spending limit | Nothing limits the model or the bill. |
| Nobody has said what this tool does | Say what it does in the map. |
| A temporary exception | Who loosened what, why, and until when. |

"No risks found" means these checks found nothing. It does not mean the system
is secure or meets any law.

## Which rules apply

```bash
marshal-ai explain issue_refund --agent refund-bot --tier tool:issue_refund \
    --jurisdiction US --policy examples/workflow/policies.yaml --json
```

`review` asks the real rules, layer by layer. When a call doesn't say where it
is, every place your layers name is tried and the most permissive answer
counts. From Python, `answers(workflow, rules, attributes=..., jurisdiction=...)`
gives, for every call in the map, each layer, whether it applies and why, what
it said, and the exceptions that cover it.

Not judged, because a file can't show it: [grants](tools.md), emergency stops,
shadow mode set at run time, consent (`data_protection`) and started AI Act
uses. The risk tier is the tool's `tier` in the map; else `tool:<name>` when
your rules are written that way; else `low`, which is what `ToolGuard` uses
when your code passes none.

## The map file

```json
{"version": 1, "name": "refunds",
 "nodes": [
   {"id": "bot", "kind": "agent", "label": "Refund agent", "agent": "refund-bot"},
   {"id": "pay", "kind": "tool", "tool": "issue_refund", "traits": ["irreversible"]}],
 "edges": [{"from": "bot", "to": "pay", "kind": "uses"}]}
```

- Node kinds: `start`, `end`, `agent`, `tool`, `model`, `data`, `person`, `decision`.
- Edge kinds: `next` (default), `uses`, `hands_over`. Loops are normal.
- Also allowed on a node: `tier`, `max_turns` (your code stops a loop there),
  `source`, `x`, `y`.
- Also allowed at the top: `groups`, `notes`, `frameworks`.
- Unknown keys are errors. At most 2,000 nodes and 10,000 edges.

## What is read from code

Code is parsed, never imported or run. Only Python and MCP config files are
read. TypeScript and other languages are noted as missing; draw those by hand
or use `--from-trail`.

| Built with | Read |
|---|---|
| LangGraph, LangChain | steps, arrows, branches, `ToolNode`, `interrupt`, prebuilt and supervisor agents |
| OpenAI Agents SDK | agents, tools, handoffs, `as_tool`, approvals, `max_turns` |
| CrewAI | agents, tasks, crew order, delegation, human input, simple flows |
| Google ADK | agents, sub-agents, sequence, parallel and loop agents |
| Microsoft Agent Framework, AutoGen | agents, tools, workflow edges, teams, handoffs |
| Pydantic AI, LlamaIndex | agents, tools, handoffs, delegation |
| Your own loop | `@tool` functions and tool lists given to a model API |
| MCP config files | the servers; their tools are only known when they run |

Lists built at run time, tools imported from packages, and names made by code
can't be followed. They appear in the notes.

`marshal-ai map --from-trail audit.db` adds what really ran and notes both
differences: seen in the trail but not in the code, and the other way round.

## Export

| Target | You get |
|---|---|
| `rules` | `policies.yaml`, layer files, `marshal.yaml`. With no rules yet, a careful starting set. |
| `python` | `marshal_rules.py` with `run_tool`, and your framework's hook when Marshal has one |
| `typescript`, `go` | a thin wrapper over the [clients](../../clients), and `service.yaml` for `marshal-ai serve` |
| `ci` | a GitHub Actions check that reviews the map and attacks the rules |

Read exported code before using it. Rules written by export don't keep the
comments of your old files.

## For AI coding tools

Every command takes `--json` and prints one document with a `version` key.
`review` exits 1 when `--fail-on` is met and 2 when it could not run.

1. `marshal-ai map . --json`. Read `notes`; fix what is missing and set each
   tool's `traits` from its code, not its name.
2. `marshal-ai review map.json --policy policies.yaml --json`. Each risk has
   `path`, `nodes` and `fix`.
3. Apply a fix with `apply_change(read_rules("policies.yaml"), risk.fix)`.
   Changes: `require_approval`, `block_tool`, `limit_calls`,
   `add_model_allowlist`, `add_budget`, `add_exception`, `remove_exception`.
   Never add an exception without a person's say.
4. `marshal-ai export rules -o .`, then review again.

## Add a framework or a target

```python
from marshal_ai.workflow import register_reader, register_exporter
from marshal_ai.workflow.discovery import Reader
from marshal_ai.workflow.export import Exporter

class MyReader(Reader):
    framework = "mine"
    def read(self, source, out):          # source.tree is the parsed file
        ...                               # out.agent(...), out.link(...), out.note(...)

class MyTarget(Exporter):
    target = "mine"
    def export(self, data):               # data.workflow, data.rules, data.tiers
        return {"mine.txt": "..."}

register_reader(MyReader)
register_exporter(MyTarget)
```

Names in a map come from strangers. In an exporter, write them only as quoted
strings.

Runnable: [`examples/workflow_map_example.py`](../../examples/workflow_map_example.py).
