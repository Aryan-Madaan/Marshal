---
name: add-marshal
description: Add Marshal (marshal-ai) to a project that runs an AI agent, or change its rules. Use when someone asks to guard, govern or secure an agent's tools or model calls with Marshal, to add approvals, limits or an audit trail with it, or to edit policies.yaml or marshal.yaml.
---

# Add Marshal to an agent

Marshal checks each thing an agent does before it happens: allow, ask a
person, or refuse. Your job is the wiring. **The rules are the person's
decision.**

## What you may not do on your own

Do not do any of these unless the person asks for that exact change, after you
have told them what it opens up:

- loosen a rule: a higher limit, a new allowed website, `allow_all`, `allow`
  where it said `require_approval` or `deny`, a removed wrapper, a changed
  tool description;
- add an exception, or write a name in `approved_by`;
- turn on shadow mode (`mode="shadow"`);
- change who approves, use `AutoApprove`, or answer an approval prompt;
- remove or bypass a guard, or edit a test, to make something pass;
- release a stopped agent (`marshal-ai resume`), or edit or delete the audit
  trail, state or quarantine files.

If a call is refused and the person did not expect it, show them the reason
and the `explain` output. Let them choose. Making a rule stricter is fine, but
say so.

## 1. Look

Read the code. Find the framework, every tool the agent can call, every model
call, and any rules that exist (`marshal.yaml`, `policies.yaml`, `layers:`).
Existing rules: change them, never replace them.

Install (Python 3.12 or newer), and add it to the project's dependencies:

```bash
pip install "marshal-ai[config] @ git+https://github.com/Aryan-Madaan/marshal"
marshal-ai scan .
```

`scan` only reads. Tell the person what it finds.

## 2. Ask

Give each tool one or more of these words. Use the exact name the framework
sends (usually the function name).

| Word | The tool |
|---|---|
| `reads_private` | reads your own data: customers, staff, your database |
| `reads_outside` | reads what outsiders can write: web pages, email, tickets |
| `sends_out` | sends something out: email, web requests, posts |
| `changes_things` | changes things, and it can be undone |
| `irreversible` | cannot be undone: delete, pay, refund |
| `none` | none of these |
| `unsure` | you cannot tell; a person approves every use |

Read what the tool's code does, not only its name. Then show the person a
table of tool, words and "asks a person?", and ask:

- Is each row right? Ask about every tool you cannot judge from the code.
- Which websites may tools contact? None means every web address is refused.
- Who approves held calls, and where do they see them?
- Do other rules apply: company, country, team, one agent? (see "Which rules
  apply")

## 3. Write the rules

Name every tool. A tool that is not listed is refused.

```bash
marshal-ai init policies.yaml --tool search_help=none --tool query_crm=reads_private --tool send_email=sends_out --tool refund=irreversible --allow-host "*.yourcompany.example"
```

`init` writes only a new file, and prints wiring code for another setup: use
section 4 instead. With no `marshal.yaml` yet, write this one,
with the same tools:

```yaml
# marshal.yaml
version: 1
policy: policies.yaml
trails: {app: audit.db}
quarantine: quarantine.db
tools:
  search_help: [none]
  query_crm: [reads_private]
  send_email: [sends_out]
  refund: [irreversible]
```

With `marshal.yaml`, each tool's risk tier is `tool:<name>`. Rules you write
by hand must use those tier names under `tiers:`.

For editor completion and checks, save the schema and add the first line:

```bash
marshal-ai schema > policy.schema.json
```

```text
# yaml-language-server: $schema=./policy.schema.json
```

(`marshal-ai schema settings` is the one for `marshal.yaml`.)

Add `audit.db*`, `marshal-state.db*` and `quarantine.db*` to `.gitignore`.
Commit the rules.

## 4. Connect

Load once at start. Use one `conversation_id` for a whole conversation, since
limits and "what has this conversation read" are counted per conversation.
Run the app from the folder with `marshal.yaml`, or pass its full path.

Your own loop, or a framework not listed below: call every tool through
`run_tool`, and nowhere else. `marshal-ai` tool names must match the second
argument.

```python
from marshal_ai import ToolCallDenied, load_project

marshal = load_project(agent="support-bot")

def run_one(conversation_id, function, name, arguments):
    try:
        return marshal.run_tool(conversation_id, function, name, arguments)
    except ToolCallDenied as refused:
        return f"Refused: {refused.reason}"   # give this back to the model
```

For a framework, make one `ToolGovernor`, once, and hand it to the adapter.
Copy this as it is, into its own file such as `marshal_setup.py`. The app says
who is calling before each conversation. Leaving out `default_risk_tier` lets
an unlisted tool run under some rules.

```python
# marshal_setup.py
from contextvars import ContextVar
from pathlib import Path

from marshal_ai import Principal, load_project
from marshal_ai.integrations import ToolGovernor

marshal = load_project(Path(__file__).with_name("marshal.yaml"), agent="support-bot")

# Your app sets this for each request, from its own login. Unset: refused.
caller: ContextVar[Principal] = ContextVar("caller")

governor = ToolGovernor(
    policy=marshal.tool_policy,
    principal=caller.get,
    risk_tiers=marshal.risk_tiers,
    default_risk_tier="unlisted",   # a tool not in marshal.yaml is refused
    audit_sink=marshal.audit_sink,
    approval_handler=marshal.approval_handler,
    policy_version=marshal.policies.version,
)

def start_conversation(conversation_id, person=None):
    caller.set(Principal(f"{marshal.agent}/{conversation_id}", marshal.attributes, person))
```

Call `start_conversation` before each run. Add the framework's extra to the
install, for example `marshal-ai[config,openai-agents]` or
`marshal-ai[config,langchain]`.

OpenAI Agents SDK (call once, after all agents and tools are built):

```python
from marshal_ai.integrations.openai_agents import (
    govern_tools, marshal_tool_guardrail, marshal_tool_output_guardrail,
)

govern_tools(agent, marshal_tool_guardrail(governor), marshal_tool_output_guardrail(governor))
```

LangChain v1 and LangGraph agents made with `create_agent`:

```python
from langchain.agents import create_agent
from marshal_ai.integrations.langchain import MarshalToolMiddleware

agent = create_agent(model, tools, middleware=[MarshalToolMiddleware(governor)])
```

A hand-built LangGraph `StateGraph` or `ToolNode` does not use middleware.
Call each tool through `run_tool` inside it.

Claude Agent SDK, Google ADK, Pydantic AI, CrewAI, Microsoft Agent Framework,
A2A, LiteLLM: the lines are in
[docs/frameworks.md](https://github.com/Aryan-Madaan/marshal/blob/master/docs/frameworks.md).
Use the `governor` above where it builds a `ToolGovernor`. Agents not in
Python: `marshal-ai serve`, same page.

Limits of the hooks. Tools that run at the model provider (web search and the
like) never pass through them. A tool you call yourself, without the
framework, is not checked: use `run_tool` there.

## Which rules apply

For the person the agent works for, `run_tool` takes
`on_behalf_of=Principal("ann", {"region:eu"})`, and `start_conversation` takes
the same as `person`. For the agent, `load_project` takes
`attributes=["team:payments"]`. `run_tool` also takes
`context={"jurisdiction": "EU"}`. Take all of these from the app's own login
and records. **Never from the model, a prompt or tool output.** The framework
adapters pass no jurisdiction, so a jurisdiction rule always applies there.

Rules for several owners go in `layers:`. Every layer that applies must
agree, and the strictest wins. A fact Marshal does not know counts as
covered. No layer applies: refused. The only way to loosen one is a named,
expiring exception, which is the person's to write. Details:
[docs/layers.md](https://github.com/Aryan-Madaan/marshal/blob/master/docs/layers.md).
GDPR, DPDP and the EU AI Act have their own sections; do not fill them in
from guesses, and never say the project is now compliant:
[docs/privacy-laws.md](https://github.com/Aryan-Madaan/marshal/blob/master/docs/privacy-laws.md).

## 5. Check

```bash
marshal-ai redteam < /dev/null
marshal-ai explain refund --agent support-bot
```

`redteam` must say PASS. Run `explain` for every tool, with the same agent
name, attributes and jurisdiction the app uses, and compare with the table the
person agreed to.

Then add a test to the project that proves a guarded tool does not run, and
run the project's own tests. A held call prompts on the terminal by default:
in tests pass a handler that declines, and run with `< /dev/null`.

```python
from marshal_ai import ToolCallDenied, load_project
from marshal_ai.approvals import ApprovalHandler

class Decline(ApprovalHandler):
    def request_approval(self, request, redacted_arguments):
        return False

marshal = load_project(agent="support-bot", approval_handler=Decline())
ran = []
try:
    marshal.run_tool("test-1", lambda **kwargs: ran.append(kwargs), "refund", {"order": "A-1"})
except ToolCallDenied:
    pass
assert not ran
```

That tests the rules. Also prove the framework is wired: drive one refused
call through the agent with the framework's own fake model, or check that
every tool carries the guard (OpenAI Agents SDK: each tool has
`tool_input_guardrails`). And search the code: no tool may still be called
around the guard.

To see what was recorded:
`SQLiteAuditSink("audit.db").tail(20)` (from `marshal_ai`). The `tail` command
reads `.jsonl` logs only.

The default approval prompt reads the terminal. A server needs a queue a
person answers (`marshal_ai.approvals`,
[docs/tools.md](https://github.com/Aryan-Madaan/marshal/blob/master/docs/tools.md)).
Ask which.

## 6. Report

Say: what you installed and changed; each tool, its words and what happens to
it; what `redteam`, `explain` and the tests printed; what is not covered
(tools you could not reach, provider tools, no approver yet); and how to stop
every agent at once:

```bash
marshal-ai stop --reason "something is wrong"
marshal-ai resume
```

The person runs these. You do not run `resume`.

## Common mistakes

- `import marshal` is a Python built-in. Write `from marshal_ai import ...`.
- Wrapping a tool but still calling the bare function somewhere.
- A tool's name in `marshal.yaml` differs from what the framework sends.
- `egress`, `rate_limit` and the like go in `wrappers`, not `base`.
- A file with `layers:` has no rules of its own.
