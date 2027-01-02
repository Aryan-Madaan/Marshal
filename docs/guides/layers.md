# Company, team and country rules together

One rules file per owner, all in force at once, and a command that says
which ones apply to a call.

[← All documentation](../README.md) · [Policy files](../getting-started/policy-files.md)

```yaml
# policies.yaml
version: 1
layers:
  - name: company
    file: company.yaml                     # everyone, always
  - name: eu
    file: eu.yaml
    applies_to: {jurisdictions: [EU]}
  - name: payments
    file: payments.yaml
    applies_to: {agents: [refund-bot]}
    exceptions_allowed: true
```

`load_policies("policies.yaml")` reads it like any rules file, so your
guards, `serve`, `replay`, `redteam` and `marshal.yaml` need no change. Each
layer is an ordinary [policy file](../getting-started/policy-files.md) in the same folder or
below it. A working set is in [examples/layered](../../examples/layered).

## Which rules apply

| `applies_to` | The layer is for |
|---|---|
| left out | every call |
| `agents: [support]` | that agent and its conversations (`support/chat-1`), also when another agent works for it |
| `attributes: ["region:eu"]` | an agent, or the person it works for, with that attribute |
| `jurisdictions: [EU]` | calls made with `context={"jurisdiction": "EU"}` |
| `tools: [wire_transfer]` | that tool (only for layers that hold nothing but tool rules) |

Several names in one list: any of them is enough. Several lists: all must match.

**If Marshal doesn't know, the rules apply.** An EU layer is skipped only
when the call says it is somewhere else. For `region:eu`, that means some
other `region:` attribute is present. Document searches and reports of model
usage carry no jurisdiction, so a jurisdiction layer always counts there.

**If no layer applies, the call is refused.** Keep one layer without
`applies_to`.

A jurisdiction is compared as written, ignoring case: `Germany` doesn't match
`EU`. Decide on one list of names, and take the value from your own records,
never from the model. Through `serve` it is the client's word.

## Which answer wins

The strictest: refuse, then ask a person, then allow. Order makes no
difference, and a team's layer can't loosen the company's. For models, the
first one every layer accepts is used.

So write a narrow layer to say only what it cares about, and let it allow the
rest: `default: allow` in `risk_tier`, or `{type: allow_all}`.

Each layer keeps its own counts. A limit of 5 in one and 100 in another are
both enforced.

## Exceptions

The only way to loosen a rule:

```yaml
exceptions:
  - id: refund-backlog
    layer: payments            # must say exceptions_allowed: true
    agent: refund-bot
    tool: issue_refund
    outcome: require_approval  # or allow
    approved_by: head of payments
    reason: January backlog
    expires: 2027-01-31        # end of that day UTC; at most 366 days away
```

An exception changes the answer of that layer's `base` rule, for one agent
and one tool. That layer's limits, secret checks and website rules stay on,
and so does every other layer. It ends by itself, also in a running program.
Each use is named in the audit trail.

`approved_by` records what the file says. It proves nothing by itself, so
require a review from the layer's owner before the file can change (on
GitHub: `CODEOWNERS` and a protected branch).

To approve a number of calls without changing a file, use a
[grant](tools.md).

## Ask what applies

```bash
marshal-ai explain issue_refund --agent refund-bot --tier high --jurisdiction US
```

```
Asks a person: refund-bot using issue_refund

  company: asks a person. risk tier 'high' maps to 'require_approval'
    applies: applies to everyone
  eu: doesn't apply, only for EU
  payments: asks a person. exception 'refund-backlog' agreed by 'head of payments' instead of deny (risk tier 'high' maps to 'deny')
    applies: this agent
```

With a `marshal.yaml`, it finds the rules file, the tool's tier and any
emergency stop itself. Add `--attribute`, `--person-attribute` or `--model`
as needed. Nothing is run, counted or recorded.

In the audit trail, a refusal names the layer that refused, an approval
request names the layers that asked, and an allowed call names every layer
that agreed. `policy_version` changes when any layer's file changes.

## In your code

```python
marshal = load_project(agent="refund-bot", attributes=["team:payments"])
marshal.run_tool(
    "chat-1", issue_refund, "issue_refund", {"order": "A-7"},
    on_behalf_of=Principal("ann", {"region:eu"}),   # from your login
    context={"jurisdiction": "EU"},                 # from your records
)
```

To add a kind of rule, write a policy class and `register_builder` it
([extending](extending.md)); it then works in any layer.

Runnable: [`examples/layered_rules_example.py`](../../examples/layered_rules_example.py).
