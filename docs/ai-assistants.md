# Using an AI coding tool with Marshal

Your AI tool can do the wiring. The rules stay your decision.

[← Back to the README](../README.md)

## Give it the instructions

The instructions are one file:
[skills/add-marshal/SKILL.md](../skills/add-marshal/SKILL.md). Read it first:
your tool will follow what it says.

Put a copy where your tool looks, in your own project. Claude Code reads
`.claude/skills`. Codex and Gemini CLI read `.agents/skills`. GitHub Copilot
reads either.

```bash
mkdir -p .claude/skills/add-marshal
curl -fsSL https://raw.githubusercontent.com/Aryan-Madaan/marshal/master/skills/add-marshal/SKILL.md -o .claude/skills/add-marshal/SKILL.md
```

For Codex or Gemini CLI, use `.agents/skills/add-marshal` in both lines. With
any other tool, add the file to the chat and say "follow this".

## Ask

- "Add Marshal to this project."
- "Add Marshal. Anything that sends email or spends money must ask me."
- "Add a rule: the new `close_account` tool always needs a person."
- "Why was the refund refused? Do not change any rules."
- "We have EU customers. Show me which rules apply to a call from one."

## Check what it did

1. **Read the rules diff yourself.** `policies.yaml` and `marshal.yaml` are
   short. Check each tool's line says what the tool really does.
2. Look for `allow_all`, `exceptions`, `exceptions_allowed`,
   `mode="shadow"` and `AutoApprove`. None should be there unless you asked.
3. Run the attack test and ask what applies to your riskiest tool:

```bash
marshal-ai redteam
marshal-ai explain refund
```

4. Search your code for each tool name. No tool may be called around the
   guard.
5. Check no test was removed or weakened.
6. Decide who says yes to held calls. By default the question appears in the
   terminal.

Put the rules files behind code review (on GitHub, `CODEOWNERS`), so a change
to them needs a person, whoever or whatever wrote it. An instruction to an AI
tool is a request, not a lock.

## Help your editor check the rules

```bash
marshal-ai schema > policy.schema.json
marshal-ai schema settings > marshal.schema.json
```

Then make this the first line of `policies.yaml` (and the same with
`marshal.schema.json` in `marshal.yaml`):

```text
# yaml-language-server: $schema=./policy.schema.json
```

Editors with a YAML language server then complete names and mark typos. The
schema is only a help. `marshal-ai` checks the file again when it loads it,
and some things only it can check. Make the schema again after an upgrade.

For tools that read documentation from the web, there are
[llms.txt](../landing/llms.txt) and [llms-full.txt](../landing/llms-full.txt).

Working on Marshal itself? The instructions are in
[AGENTS.md](../AGENTS.md).

<!-- workflow-commands: delete this section if the commands are not released -->
## Commands with JSON output (being built)

`marshal-ai map`, `review`, `export` and `ui` are not in every version yet.
`marshal-ai --help` shows whether yours has them. Where they exist, `--json`
gives an AI tool one document to read. A fix that `review` suggests is still a
rules change, so a person decides.
<!-- /workflow-commands -->
