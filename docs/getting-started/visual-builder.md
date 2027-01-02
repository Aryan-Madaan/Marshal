# The visual builder

A map of your agents in the browser, where you can see what is risky and add a
guardrail without writing code.

[← All documentation](../README.md) · [Layers of rules](../guides/layers.md) · [Policy files](policy-files.md)

```bash
pip install "marshal-ai[config]"     # [config] is needed to save YAML
cd your-project
marshal-ai ui                        # or: marshal-ai ui path/to/project
```

Your browser opens. Nothing of your project is run: the map is read from
`marshal-workflow.json`, or from the code if there is no such file.

![The map, with one tool open: what each set of rules says about it](../images/builder.png)

## What you can do

- **See the whole loop.** Agents, tools, models, data, people and decisions,
  left to right, one band per team. Find a step with `/`, move with the arrow
  keys, open one with Enter. A large system opens with its teams closed.
- **See what is risky.** The Risks list says what could happen, lights the path
  on the map and offers a guardrail. No risks listed is not proof of safety.
- **Ask what applies.** Click a step to see what each set of rules says, why it
  applies, and any exception in place with its end date.
- **Ask for someone.** Under "Who is asking?", pick an agent, what is true of
  the person (`team:payments`) and a country. The map shows allowed, asks a
  person or refused, by colour, mark and words.
- **Add a guardrail.** Ask a person, refuse, limit how often, limit websites,
  hide secrets, approved models, a daily budget, for everyone or for one agent,
  team or country, and temporary exceptions.
- **Edit the map.** Add, rename, connect and delete steps, with undo and redo.
- **Save or export.** "Review and save" shows the change line by line first.
  Export makes rules files, Python, TypeScript, Go or a CI check.
- **Copy for your AI assistant.** The map, the risks, the files and commands as
  text you can paste into Claude Code or a similar tool.

## What saving does

It rewrites only the files that change, keeps a copy of each (`.bak`), and
refuses if a file was edited since you opened the page. Comments at the top of a
rules file stay; comments further down are lost, and the page says so first. If
the project has an audit trail, one entry records who saved and the old and new
rules versions, not the rules.

A limit on one tool, or a guardrail for one team or country, becomes its own
[layer](../guides/layers.md). Layers combine to the strictest answer, so it can't loosen
what was there. An exception is the only thing that does.

## Who can reach it

Only this computer. The printed address works once. Keep your terminal output
private until you have opened it. It closes after an hour without use, or with
Ctrl-C.

| Option | What it does |
|---|---|
| `--read-only` | Look, ask and export on screen; write nothing |
| `--no-open` | Print the address, don't open a browser |
| `--port N` | A fixed port |
| `--policy FILE` | A rules file other than the one in `marshal.yaml` or `policies.yaml` |
| `--by NAME` | Your name for the audit trail |

## Limits

- The map is what discovery could read plus what you add. Check its notes.
- Answers are for the rules as written. Limits count at run time, and rules
  that need consent or a started agent (`data_protection`, `ai_act`) aren't judged.
- The name in the audit entry is what you typed; it isn't verified.
- The page needs a screen about 800 px wide or more to be comfortable.
- Anyone who can already run programs as you can read or edit the files directly;
  the builder doesn't protect against that.
