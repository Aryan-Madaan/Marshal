# Changelog

Marshal is in alpha: the API can change between versions.

## Upgrading from v0.17: read this first

- **Budgets did nothing for LangChain and for async SDK calls.** LangChain's
  OpenAI and Anthropic clients, and the async OpenAI and Anthropic clients,
  recorded no usage, so a budget never filled up. They are governed now, so
  a limit you set earlier may start to refuse calls.
- **Model rate limits counted some calls more than once** under residency,
  retention or circuit-breaker policies. They now count once.
- **Two rate limits sharing one store could fail open.** Fixed.
- **Today's key formats are detected** (`sk-proj-`, `AIza`, `github_pat_` and
  others), so calls that carried one unnoticed are now refused.
- **The red-team check has a new attack**, a poisoned tool result. Your gate
  fails until the `sensitive_data` wrapper has `scan_results` set to `true`
  or `credentials`.
- **Refused calls in Google ADK were logged as successful.** Fixed.
- Denial reasons no longer contain agent or operator ids.

## Releases

- **v0.33** **The licence is now Apache 2.0**, which is as free to use as MIT
  and adds a patent grant and credits in `NOTICE`. Earlier versions stay MIT.
  Company, team, country and agent rules work together as
  `layers:`. The strictest answer wins, unknown facts count as covered, and
  the only way to loosen a rule is a named, expiring exception in a layer
  that permits them. `marshal-ai explain` shows which rules apply to a call
  and what each says. `load_project` takes `attributes`, and `run_tool` takes
  `on_behalf_of` and `context`; a project with an `ai_act:` section runs its
  start checks.
  **Approvers can sign in and have roles.** The decision service takes `people`
  and `roles`, so Maria may approve refunds and not deletions, and
  `marshal-ai approvals` works against its address. `requests_per_minute`
  limits how much one connected app may ask.
  Clients for TypeScript, Go, Rust, C, C++, Java and C# (`clients/`). They
  ask `marshal-ai serve` and never run a tool without a clear yes.
  `marshal-ai gateway mcp` and `gateway models` put your rules in front of an
  agent's tools and model calls with a settings change and no code.
  `marshal-ai ui`: a local visual builder. It maps your agents, shows risks and
  which rules apply, and adds guardrails, with a diff before saving and export
  to rules, Python, TypeScript, Go or a CI check. The same from the command
  line: `marshal-ai map`, `review` and `export`. New `per_tool` rule, and
  `--json` on `explain`.
  `enable()` now governs LiteLLM used as a library, and refuses requests your
  code sends straight to a model provider (HTTP and websockets).
  Faster: `import marshal_ai` takes about a sixth of the time, threads share
  disk syncs, and `verify` reads a long
  trail a page at a time (32 MB for a million records, down from 979).
  The documentation is now grouped by what you want to do, starting at
  [`docs/README.md`](docs/README.md); old links to `docs/` have moved.
  **Before you upgrade:** if you call a provider outside the covered SDKs, such
  as `boto3` Bedrock, name its host in `allow_ungoverned={"host:..."}` or pass
  `network_check=False` to `enable()`. `marshal-ai serve` now keeps a connection
  open for 2 seconds after an answer, so a client that reads until the
  connection closes should send `Connection: close`. Saving in the builder
  writes a new audit entry, `policy_change`. Earlier versions can't read a
  trail that contains one.
  Made for AI coding tools: an `add-marshal` skill, `AGENTS.md` and
  `llms.txt`. `marshal-ai schema` prints a JSON Schema for policy files and
  `marshal.yaml`, so editors complete and check them. Errors for misspelled
  names say what you probably meant, and the package ships `py.typed`.
- **v0.32** `marshal-ai machine` checks installed software, lock files and
  container parts lists for known holes and retired versions. Data-protection
  rules for EU GDPR and India's DPDP Act. An `ai_act:` section
  holds agents to the EU AI Act uses you declare. `serve` checks tool results
  (`/v1/tools/result`). Corrected: `hosted_in_eea` and `hosted_in_india`
  replace misleading transfer labels in the examples, and the AI Act's
  high-risk dates are now 2 December 2027 and 2 August 2028.
  **Fixed after an independent audit:** `enable()` now covers every public
  method of the OpenAI, Anthropic and Google SDKs, not only chat.
  **What changes for you:** batches, file uploads, fine-tuning and realtime
  sessions raise `ModelCallDenied` unless you name them in
  `allow_ungoverned=`; your allowlist must name embedding, image, audio and
  moderation models; calls that name no model are refused; and
  `govern_tools` covers MCP servers and handoffs, and raises when it meets
  something it can't govern.
- **v0.31** `marshal-ai` with no arguments starts a guided setup and writes
  `marshal.yaml`, so `scan`, `defend` and `redteam` need no options.
  `load_project()` connects an agent in two lines and records which copy of
  Marshal and which rules were running. `marshal-ai stop` and `resume` act
  on every agent at once. **Fixed:** an agent stopped while a call waited
  for approval could still run that call once someone approved it.
  **Fixed after an independent audit:** a stop is refused when its file
  doesn't exist (`--create` makes one), and agents refuse everything if the
  file they check is deleted or replaced. Stopping `support` also stops
  `support/<conversation>`. An agent can't approve its own queued call.
  Approvers see why they are asked. A helper agent inherits what its caller
  has read. Website rules also catch `evil.com?x`, `evil.com:443`,
  `//evil.com`, bare IP addresses with a path, and a bare host in an
  argument named like a destination. `init` now suggests the hash-chained
  log and the stop file. `defend` judges all conversations of one agent
  (`agent/conversation`) together and lists what it didn't check. Idle
  connections can't block `serve` any more.
- **v0.30** `marshal-ai plan` explains a Terraform plan's risks on AWS,
  Azure, Google, Oracle and Alibaba Cloud. `defend` reads Oracle and Alibaba
  activity logs and the clouds' own alerts, and can report changes made
  outside Terraform.
- **v0.29** `defend` also reads exported AWS, Azure, Entra, Google Cloud,
  GitHub and Linux sign-in logs.
- **v0.28** `marshal-ai init`: a commented, tested policy file from plain
  answers. Results can be scanned for credentials only.
- **v0.27** `marshal-ai defend`: detect attacks across several environments
  and contain the agent.
- **v0.26** `marshal-ai scan`: a plain-language security check of a project,
  including Docker Compose, Kubernetes and Terraform files.
- **v0.25** Audit archives, `PostgresAuditSink`, several processes on one
  SQLite trail, and anchors on the command line.
- **v0.24** An HTTP decision service for agents in any language.
- **v0.23** Grants: one bounded approval for many calls.
- **v0.22** Replay: what a policy change would have done to recorded traffic.
- **v0.21** Streaming, raw and async model calls are governed and accounted.
- **v0.20** Tool results are checked before the model reads them.
- **v0.19** Limits shared across processes and machines (SQLite, Redis).
- **v0.18** Built for extension: wrapper base classes, smaller modules and
  registration points.

Earlier versions are described in [the history](docs/project/history.md).
