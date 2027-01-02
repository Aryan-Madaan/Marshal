# Marshal

**The open-source security framework for AI agents.** See what your agents
do, stop what they shouldn't, and prove it afterwards. Free, and it runs in
your cloud or on your own servers.

An AI agent reads things strangers wrote, holds keys to your systems, and
acts on its own. One hidden instruction in an email or a web page can turn
it against you. Marshal sits between the agent and everything it can touch:
documents, tools, models and other agents. It decides what is allowed, asks
a person when it should, and keeps a record. Store its checkpoint elsewhere
and later edits show.

You don't need a security team to start.

**[Website](https://aryan-madaan.github.io/Marshal/)** ·
**[Product plan](https://aryan-madaan.github.io/Marshal/plan.html)** ·
**[Documentation](https://github.com/Aryan-Madaan/marshal/blob/master/docs/README.md)** ·
**[Changelog](https://github.com/Aryan-Madaan/marshal/blob/master/CHANGELOG.md)** · **[Known limits](https://github.com/Aryan-Madaan/marshal/blob/master/SECURITY.md)**

## Start in three steps

```bash
pip install "marshal-ai[config]"
```

Before you install anything that guards your systems, [check that the copy
is genuine](https://github.com/Aryan-Madaan/marshal/blob/master/docs/getting-started/verify-your-copy.md).

**The easy way:** run `marshal-ai` in your agent's folder and press Enter
three times. It checks the project, suggests rules, tests them, and prints
the lines that connect your agent:

```python
from marshal_ai import load_project
marshal = load_project()
marshal.run_tool("chat-1", send_email, "send_email", {"to": "ann@example.com"})
```

Something wrong? `marshal-ai stop` refuses everything to every agent that
uses these settings, until `marshal-ai resume`.

**Or step by step:**

**1. Find out what is already wrong.** Reads your project on your own
machine, sends nothing anywhere, and explains each problem and its fix in
plain language. → [Guide](https://github.com/Aryan-Madaan/marshal/blob/master/docs/getting-started/check-a-project.md)

```bash
marshal-ai scan .
```

**2. Put rules around your agent.** Answer a few questions about what each
tool does. Marshal writes a commented policy file, attacks it with known
techniques, and prints the code that uses it. → [Guide](https://github.com/Aryan-Madaan/marshal/blob/master/docs/getting-started/policy-files.md)

```bash
marshal-ai init policies.yaml
```

**3. Keep watch.** Finds attacks that take several steps to see, across your
agents, cloud accounts, code host and servers, and can stop an agent until a
person releases it.
→ [Guide](https://github.com/Aryan-Madaan/marshal/blob/master/docs/operations/detect-and-contain.md)

```bash
marshal-ai defend agents=audit.db aws=cloudtrail/ onprem=/var/log/auth.log    # look only
marshal-ai defend audit.db --quarantine quarantine.db --contain high    # and stop it
```

**See your agents and add guardrails in the browser.** `marshal-ai ui` draws
your agent system as a map, without running your code. It shows what is risky
and which rules apply to each call, and adds a guardrail in a few clicks. You
see the change line by line before it is saved. It runs on your computer only.
→ [Guide](https://github.com/Aryan-Madaan/marshal/blob/master/docs/getting-started/visual-builder.md)

![The visual builder: a map of agents and tools beside a list of risks](https://raw.githubusercontent.com/Aryan-Madaan/marshal/master/docs/images/builder.png)

**Using an AI coding tool?** Ask it to add Marshal, using
[these steps](https://github.com/Aryan-Madaan/marshal/blob/master/skills/add-marshal/SKILL.md). The rules stay your decision. See
[what to check afterwards](https://github.com/Aryan-Madaan/marshal/blob/master/docs/getting-started/ai-assistants.md).

## What it looks like in code

```python
from marshal_ai import Principal, SQLiteAuditSink, SQLiteState, ToolGuard, load_policies

log = SQLiteAuditSink("audit.db")
policies = load_policies("policies.yaml", audit_sink=log, state=SQLiteState("marshal-state.db"))
send = ToolGuard(send_email, policy=policies.tool_policy, tool_name="send_email", audit_sink=log)

send.call(Principal("chat-1"), {"to": "ann@shop.example", "body": "..."}, risk_tier="tool:send_email")
# runs, asks a person, or raises ToolCallDenied. All three are recorded.
```

Already using a framework? There are native hooks for LangChain, the Claude
Agent SDK, OpenAI Agents SDK, Google ADK, Pydantic AI, CrewAI, Microsoft
Agent Framework, LiteLLM, MCP and A2A. → [Guide](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/frameworks.md)

Not using Python? There are [clients](https://github.com/Aryan-Madaan/marshal/tree/master/clients) for TypeScript, Go, Rust, C,
C++, Java and C#, and a plain HTTP service for everything else.

**Any language, no code changes.** `marshal-ai gateway mcp -- <your MCP server>`
puts your rules in front of an agent's tools; `marshal-ai gateway models` does
the same for OpenAI, Anthropic and Gemini calls. An agent that can reach those
services another way can bypass it. → [Guide](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/gateway.md)

Not ready to block anything? `mode="shadow"` on any guard records what it
would have done and changes nothing.

## What it protects against

| Attack or accident | What Marshal does | Guide |
|---|---|---|
| Hidden instructions make an agent leak data | Tracks when one conversation has read outsiders' text and private data, and holds the call that would send it out | [Tools](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/tools.md) |
| A key or personal data in a tool call, a tool's result or a prompt | Refuses it or blanks it out | [Tools](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/tools.md) |
| An agent does something irreversible | A person with the right role approves that exact call, once | [Tools](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/tools.md) |
| A tool server changes what its tools do after you approved it | Pins the definition and refuses the changed one | [Tools](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/tools.md) |
| An agent shows someone a document they may not see | Checks the person it works for, inside your vector store's own query | [Documents](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/retrieval.md) |
| Loops and runaway bills | Rate limits, loop breakers and budgets; across machines with Redis | [Models](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/models.md) |
| Data processed in the wrong country, or kept too long | Routes by jurisdiction and retention terms, or refuses | [Models](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/models.md) |
| A hijacked agent keeps trying | Detects the pattern and, if you turn it on, stops the agent | [Detect](https://github.com/Aryan-Madaan/marshal/blob/master/docs/operations/detect-and-contain.md) |
| Someone breaks into a cloud account or server | Reads the logs and alerts you export from AWS, Azure, Google, Oracle and Alibaba Cloud, GitHub and Linux, and tells you what to do first | [Detect](https://github.com/Aryan-Madaan/marshal/blob/master/docs/operations/detect-and-contain.md) |
| A Terraform change opens a hole in your cloud | Explains the risky parts of the plan before you apply it | [Terraform](https://github.com/Aryan-Madaan/marshal/blob/master/docs/operations/terraform.md) |
| Your privacy and AI rules exist only on paper | Checks purpose, consent, children's data, country and your declared AI use when an agent acts, with starting points for EU GDPR, India's DPDP Act and the EU AI Act. Not legal advice | [Privacy laws and the EU AI Act](https://github.com/Aryan-Madaan/marshal/blob/master/docs/laws/README.md) |
| Company, team and country rules contradict each other | Applies every rule that covers the call; the strictest answer wins, and an exception has a name and an end date | [Layers](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/layers.md) |
| Software with known holes, or a retired Python or Node | Checks a computer, lock files or a container's parts list | [Installed software](https://github.com/Aryan-Madaan/marshal/blob/master/docs/operations/installed-software.md) |
| An agent has to be stopped right now | `marshal-ai stop`, recorded with who and why | [Operations](https://github.com/Aryan-Madaan/marshal/blob/master/docs/operations/running-agents.md#stop-everything) |
| Someone edits the log afterwards | Hash-chained trail, with anchors you keep elsewhere | [Audit](https://github.com/Aryan-Madaan/marshal/blob/master/docs/operations/audit-trail.md) |
| A rule change reopens a hole | Replays known attacks and last week's traffic against the new rules | [Policy files](https://github.com/Aryan-Madaan/marshal/blob/master/docs/getting-started/policy-files.md) |

Also: [running agents in production](https://github.com/Aryan-Madaan/marshal/blob/master/docs/operations/running-agents.md) (health, alerts, a
kill switch) and [extending Marshal](https://github.com/Aryan-Madaan/marshal/blob/master/docs/guides/extending.md) with your own rules.

## What it doesn't do

Knowing this matters as much as the table above.

- It governs what passes through it. A tool you call directly, without a
  guard, is not protected.
- It doesn't recognise malicious instructions written in plain language. It
  limits what an agent that fell for them can do.
- It doesn't replace your firewall, antivirus, identity provider, backups or
  dependency scanner, and it doesn't log in to your cloud accounts.
- Detection runs when you schedule it, and no tool catches everything.

[`SECURITY.md`](https://github.com/Aryan-Madaan/marshal/blob/master/SECURITY.md) has the full threat model, what each defence
is tested against, and every known limit.

## Good to know

- **Nothing to trust but the code.** The core has no dependencies and no
  telemetry, and contacts only what you configure, such as your alert
  webhook. It fails closed: if a rule crashes, the answer is no.
- **Python 3.12 to 3.15.** Integrations are optional extras, e.g.
  `marshal-ai[mcp,openai]`, or `all`. The `chroma` and `weaviate` extras are
  empty on Python 3.15, where their dependencies have no builds yet. CrewAI
  (1.9.1 or later) has no extra because it pins older `mcp` and `openai`
  versions, so give it its own environment.
- **Status: alpha.** Well tested, but the API can still change between
  versions, and it has had no independent security audit.
- The package imports as `marshal_ai`, because `marshal` is a module in
  Python itself.

The [examples](https://github.com/Aryan-Madaan/marshal/blob/master/examples/README.md) are runnable scripts, grouped by what you want
to do.
The [documentation](https://github.com/Aryan-Madaan/marshal/blob/master/docs/README.md) lists every guide, including
[how Marshal is designed](https://github.com/Aryan-Madaan/marshal/blob/master/docs/design/README.md) and
[what is next](https://github.com/Aryan-Madaan/marshal/blob/master/docs/project/roadmap.md). Found a hole? Please
[report it privately](https://github.com/Aryan-Madaan/marshal/blob/master/SECURITY.md#reporting-a-vulnerability).

Want to help? See [contributing](https://github.com/Aryan-Madaan/marshal/blob/master/CONTRIBUTING.md).

## Credit

Marshal is free for any use, including at work. If you pass on the code or
something built with it, keep the [`NOTICE`](https://github.com/Aryan-Madaan/marshal/blob/master/NOTICE) credits. If it helps you, you can also
show it in your README:

[![Protected by Marshal](https://img.shields.io/badge/protected%20by-Marshal-f6b80b)](https://github.com/Aryan-Madaan/marshal)

```markdown
[![Protected by Marshal](https://img.shields.io/badge/protected%20by-Marshal-f6b80b)](https://github.com/Aryan-Madaan/marshal)
```

The badge is optional. Forks are welcome under [their own name](https://github.com/Aryan-Madaan/marshal/blob/master/docs/project/trademark.md).

## License

[Apache 2.0](https://github.com/Aryan-Madaan/marshal/blob/master/LICENSE), copyright 2026 Aryan Madaan. Versions published before
v0.33 stay under the MIT license they came with.
