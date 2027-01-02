# Gateway: rules in front of any agent, no code changes

`marshal-ai gateway` sits between your agent and the things it uses. The agent
can be written in any language. You change a setting, not its code.

- **Tools** (`gateway mcp`): in front of an MCP server.
- **Model calls** (`gateway models`): in front of OpenAI, Anthropic and Gemini.

Both decide with the same rules, approval queue, audit trail and
`marshal-ai stop` as Marshal inside a Python program.

[← Back to the README](../README.md)

## The project folder

Both gateways read `marshal.yaml` from one folder. Running `marshal-ai` with
nothing after it writes one for you. By hand, it is two small files.

`marshal.yaml`:

```yaml
version: 1
policy: policies.yaml
trails: {app: audit.db}
quarantine: quarantine.db     # required: this is what `marshal-ai stop` uses
tools:                        # a tool not listed here is hidden and refused
  read_text_file: [reads_private]
  write_file: [changes_things]
```

`policies.yaml`:

```yaml
tool_policy:
  base:
    type: risk_tier
    default: deny
    tiers:
      "tool:read_text_file": allow
      "tool:write_file": require_approval
model_policy:                 # only needed for `gateway models`
  base:
    type: allowlist
    routes:
      your-model-name: [{model: your-model-name}]
```

## Tools: two minutes with an MCP client

Put `marshal-ai gateway mcp ... --` in front of the command you already have.

Claude Desktop, Cursor and most clients (their MCP settings file):

```json
{
  "mcpServers": {
    "files": {
      "command": "marshal-ai",
      "args": ["gateway", "mcp", "--name", "files", "--project", "/Users/you/agent-rules", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/you/notes"]
    }
  }
}
```

Claude Code:

```bash
claude mcp add files -- marshal-ai gateway mcp --name files --project ~/agent-rules -- \
  npx -y @modelcontextprotocol/server-filesystem ~/notes
```

Use the full path to `marshal-ai` (`which marshal-ai`) if the client cannot
find it, and always give `--project`: a client rarely starts servers in the
folder you expect.

Restart the client. Tools you have not listed are hidden, and the gateway
names them in the server's log (`hidden because marshal.yaml does not list
them`), so you can copy the names into `marshal.yaml`.

**What you will see.** A refused call comes back to the model as a tool error
saying why. A call that needs a person comes back as "has NOT run, waiting for
approval `apr-...`". A person then runs:

```bash
marshal-ai approvals list ~/agent-rules/marshal-approvals.db
marshal-ai approvals approve ~/agent-rules/marshal-approvals.db apr-... --as your-name
```

and the agent makes the same call again. One approval covers one call.

**A server that changes its tools.** The first definition of each tool is
recorded in `marshal-pins-<name>.json`. If a description or schema changes
later, the tool is hidden and refused. Read the new one, then delete that
tool's line from the file to accept it. Marshal cannot tell you the first
definition was honest, so look at a new server before you trust it.

**Beyond tools.** To let the agent read MCP resources or use server prompts,
list `mcp:read_resource` or `mcp:get_prompt` under `tools` and give them a
tier. Servers asking your model for a completion (`mcp:sampling`) or asking you
to type something in (`mcp:elicitation`) work the same way, and are refused
until you list them.

## Model calls: two minutes with an SDK

Start the gateway where the provider keys are:

```bash
export OPENAI_API_KEY=...        # and/or ANTHROPIC_API_KEY, GEMINI_API_KEY
marshal-ai gateway models --project ~/agent-rules
```

It prints a local token and the settings for your agent:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8788/v1
export OPENAI_API_KEY=mgw-...            # the local token, not your key
export ANTHROPIC_BASE_URL=http://127.0.0.1:8788
export ANTHROPIC_API_KEY=mgw-...
export GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8788
export GEMINI_API_KEY=mgw-...
```

Your code stays as it is (`OpenAI()`, `Anthropic()`, `genai.Client()`). The
token goes where the SDK already puts an API key, so other programs on the
machine cannot spend your money, and the agent never holds the real key. Set
`MARSHAL_GATEWAY_TOKEN` to keep the same token between restarts.

For each call the gateway checks:

- the model is allowed, and within budget, rate limits and residency rules
  (`--jurisdiction EU`, `--max-retention-days 0`: you say these when starting
  the gateway, because the agent's word would be worth nothing);
- the prompt holds no access key or private key (`--no-prompt-scan` turns this
  off);
- the provider is not asked to run tools itself (web search, code execution,
  remote MCP), which nothing here could see (`--allow-hosted-tool` to permit a
  kind);
- every field of the request is one it understands (`--allow-field` for a
  newer one you have checked).

It records the model, token counts, time and outcome. It never stores prompts,
replies or keys. A streamed reply is passed on as it arrives; if it is cut
off, the client sees it was cut, and the tokens are still counted (estimated).

Governed: OpenAI chat completions, responses, completions and embeddings;
Anthropic messages and token counting; Gemini generate, stream, count and
embed. Model listings are passed through. Everything else (files, batches,
fine-tuning, images, audio, realtime, stored prompts, background jobs) is
refused.

Azure or another compatible service: `--openai-upstream https://your.host`.

## What a gateway cannot stop

A gateway only sees what is sent through it. **An agent that can run programs
or open network connections can go around it.** To make it binding:

1. Keep provider keys and tool credentials only in the gateway's environment,
   not the agent's.
2. Block the agent's other routes out with network rules: it may reach the
   gateway and nothing else (a separate container or user, and a firewall).
3. Put the project folder where the agent cannot write. Whoever can write
   there can change the rules, approve their own calls, undo a stop or forget
   a pinned tool.
4. Give the agent no other way to do what a refused tool does, such as a shell.

Also:

- Tool calls are checked where they are made. An MCP server you run can do
  anything your user account can, whatever it is asked.
- `marshal-ai stop` refuses every new call and withholds results still coming;
  it does not undo or interrupt what a server is already doing.
- With [layers of rules](layers.md), say who the agent is with
  `--attribute team:payments` and whose law covers it with
  `--jurisdiction EU`. What you don't say counts as unknown, so the stricter
  rules apply. One gateway serves one answer: start one per country or team.
- Limits and budgets count per `<agent>/<session>` (`--agent`, `--session`),
  shared by all gateways with the same ids. Calls made at the same moment can
  together pass a budget that each alone fits.
- Only local (stdio) MCP servers. Remote servers over HTTP are not supported.
- Files and images you send to a model, and files the provider already holds,
  are not scanned. Secret detection is pattern matching, not a guarantee.
- The model gateway ignores `HTTPS_PROXY`. It speaks plain HTTP locally;
  `--allow-remote` is for private networks only, and a TLS proxy belongs in
  front of it.
- The MCP gateway is tested on Linux and macOS, not on Windows.

## How much time it adds

On a laptop, against local fakes (so network time is not included):

| | typical (median) added |
|---|---|
| A small tool call | 1.4 to 2.6 ms |
| A tool call carrying 20 KB, with secret scanning of arguments and results | 9 to 11 ms (2 to 3 ms without the scanning) |
| First words of a streamed model reply, short prompt | 1 to 3 ms |
| A whole non-streamed reply, short prompt | 4 to 6 ms |
| A 50 KB prompt (about 12,000 tokens) | 10 to 13 ms |

Most of it is writing the audit record and, for large inputs, looking for
secrets. A model call takes hundreds of milliseconds or more. Slowest-1% times
were several times the median on a busy machine.
