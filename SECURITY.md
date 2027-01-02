# Security policy

## Reporting a vulnerability

Please report security issues privately, through GitHub's
[private vulnerability reporting](https://github.com/Aryan-Madaan/marshal/security/advisories/new),
not in a public issue. Include what you found, how to reproduce it, and what
an attacker could do with it. You'll get an acknowledgement within a few days.
Marshal is a governance library: a bypass of any policy, guard, or audit
guarantee is a vulnerability, even when nothing crashes.

Only the latest release receives fixes.

## What Marshal defends against, and how

Marshal sits on the request path and processes attacker-influenced text:
prompts, tool arguments, retrieved documents, model output, MCP tool
definitions. These are the guarantees it is built and tested to keep.

| Threat | Defense | Tested in |
|---|---|---|
| Policy bug or crash turning into an allow | Every guard fails closed: a policy that raises, an unknown outcome, or an approval channel that errors is a denial | `tests/test_tools.py` |
| Approval time-of-check/time-of-use | Arguments are deep-copied once; the copy that was evaluated and approved is the one executed | `tests/test_tools.py` |
| Regex denial of service (ReDoS) | Every detector uses possessive quantifiers and boundary lookbehinds; all are timed against adversarial input in CI | `tests/test_sensitive.py`, `tests/test_egress.py` |
| Secrets hidden from detectors with Unicode | Detection also runs on an NFKC-normalized copy with zero-width and bidi controls removed | `tests/test_sensitive.py` |
| ASCII smuggling (invisible Unicode tag characters) | `UNICODE_TAG_SMUGGLING` detector, blocking by default | `tests/test_sensitive.py` |
| URL-parser confusion bypassing allowlists | Userinfo, backslashes, control characters and malformed ports are treated as disallowed; hosts compare after IDNA encoding | `tests/test_egress.py` |
| MCP rug pulls and tool shadowing | `MCPToolPins` hashes each tool's model-visible definition; changed or shadowing tools are hidden and refused | `tests/test_mcp.py` |
| Data exfiltration through an agent (the "lethal trifecta") | `LethalTrifectaPolicy` tracks flow labels across retrieval and tool calls; `EgressPolicy` allowlists destinations | `tests/test_flow.py`, `tests/test_egress.py` |
| Confused deputy (agent acting for a user) | `DelegatedPolicy` requires every hop of the delegation chain to be allowed | `tests/test_delegation.py` |
| Calls that bypass SDK patching | Every public method of the OpenAI, Anthropic and Google GenAI SDKs, and every LiteLLM function, is governed, read-only or refused. Direct HTTP and websocket requests to known model providers are refused outside a governed call. **Not covered:** gRPC, C HTTP libraries, subprocesses, raw sockets, IP addresses, unknown hosts and code that removes the patch; use the gateway and a firewall rule for those | `tests/test_integrations_surface.py`, `tests/test_integrations_routes.py` |
| An agent in any language that never calls Marshal | `marshal-ai gateway` decides tool and model calls sent through it, and refuses methods, endpoints and fields it doesn't know. **Only traffic sent through it is covered:** keep provider keys and tool credentials in the gateway alone, block the agent's other network routes, and keep the project folder unwritable by the agent | `tests/test_gateway_mcp.py`, `tests/test_gateway_models.py` |
| Audit-log tampering | `SQLiteAuditSink` hash chain; `anchor()` plus `verify(anchor=...)` also detects truncation and rollback | `tests/test_sinks.py` |
| Secrets leaking into the audit trail | Entries store detector names, host names and counts, never matched text, URLs or exception messages | throughout |
| Terminal escape injection via the CLI | Control, bidi and tag characters are escaped before printing | `tests/test_cli.py` |
| A broken tool or a failing agent loop | Outcomes reported for every call that ran; `ToolCircuitBreakerPolicy` and `RunawayAgentPolicy(failed_call_threshold=...)`; outcomes record exception types, never messages | `tests/test_tools.py` |
| A2A agent card changed after review | `MarshalA2AInterceptor(card_pins=...)` refuses until re-approved | `tests/test_framework_adapters.py` |
| No way to stop a compromised tool, agent or model mid-incident | `Quarantine` (cross-process, audited, fail-closed) with CLI | `tests/test_privacy_quarantine.py` |
| Personal data in a long-lived audit trail | `PseudonymizingAuditSink`: keyed HMAC pseudonyms for every identity field | `tests/test_privacy_quarantine.py` |
| A policy change silently reopening an attack path | `run_redteam` / `marshal_ai.cli redteam` in CI | `tests/test_redteam.py` |
| Approval reuse or escalation | Approvals are HMAC-bound to the exact call (tool, arguments, principal chain, risk tier), single-use via one atomic SQL update, and expire | `tests/test_approvals.py` |
| Injection through retrieval filters | Connector filters accept only scalar values and plain identifiers (no MongoDB operator injection); pgvector uses bound parameters, LanceDB escaped literals | `tests/test_connectors.py` |
| Model-call retry loops and cost blowups | `ModelRunawayPolicy` (identical-prompt fingerprint), `ModelRateLimitPolicy`, `BudgetPolicy(enforce_estimates=True)` | `tests/test_model_policies.py` |
| Malicious policy files | YAML aliases rejected (expansion bombs), no Python object tags, 1 MB size cap, recursion limits | `tests/test_config.py` |

| Hidden text or a credential in what a tool returns | `SensitiveDataToolPolicy(scan_results=...)` redacts it before the model reads it; `ResultSizePolicy` withholds oversize results | `tests/test_tool_results.py` |
| Limits that reset with a restart or multiply with workers | One `StateStore` behind every limit (SQLite or Redis); a store that can't be reached is a denial | `tests/test_state.py` |
| Spend hidden in streaming, raw or async calls | Usage is recorded from every kind of response, estimated when the provider sends none | `tests/test_streaming.py` |
| Someone approving what they shouldn't | With the decision service, each approver signs in with their own token and roles say which tools they may decide; agents can't approve, and nobody approves a call made for them. **A local queue file has no sign-in:** the name is taken as typed, and whoever can write the file can forge a decision | `tests/test_people.py` |
| One connected app crowding out the rest | `requests_per_minute` per client, connection and time limits; counted per process | `tests/test_people.py`, `tests/test_service.py` |
| A standing approval used for more than it was meant for | Grants are bound to one agent, tool and argument range, expire within 24 hours and have a use count; they never override a denial | `tests/test_grants.py` |
| Forged or over-reaching decision-service clients | Per-client tokens stored as digests; the server config decides which agents a client may act as and every tool's tier | `tests/test_service.py` |
| A hijacked agent that keeps trying | `detect` and `contain` quarantine the actor, with a cap, a never-list and a dry run by default | `tests/test_defend.py` |
| Another website, or another program's page, driving the rules editor (`marshal-ai ui`) | Loopback only; exact `Host` and `Origin` checks; a one-time token swapped for a cookie plus a per-tab key; JSON-only `POST`; strict Content-Security-Policy; project text is never parsed as HTML; writes refuse links and paths outside the project | `tests/test_ui.py` |
| A cloud, code-host or server account being taken over | `defend` reads exported logs for a short list of high-signal patterns; log content is treated as hostile (bounded, escaped, unforgeable by user name) | `tests/test_logs.py` |
| Leaked keys, hidden instructions and exposed services in a project | `marshal-ai scan`, which runs nothing it finds and makes no network calls | `tests/test_scan.py` |

Stated limits, so nobody relies on something that isn't there:

- Marshal governs what passes through it. Provider-hosted tools (OpenAI web
  search, Anthropic server tools, hosted MCP) execute on the provider's side;
  Marshal can only refuse requests that enable them
  (`enable(..., hosted_tools=...)`).
- The trifecta gate trusts the labels it's given. An untrusted document that
  isn't labeled `untrusted_content` (and has no default label) won't taint a
  session. Label at ingestion.
- Pinning catches a tool definition that *changes*. It can't tell you a
  definition was malicious the first time you saw it. Use `on_new="deny"` and
  review tools before approving them.
- Regex detectors are heuristics. They miss things and flag look-alikes.
  Google's `AQ.` keys aren't detected, and the OpenAI and Google key formats
  come from observation, not from a published specification.
- Instructions written in plain language are not detected, in documents or
  in tool results. Result scanning also doesn't see exception messages,
  generators, images or encoded text.
- SDK patching governs clients from the moment `enable()` runs. A
  `with_raw_response` wrapper taken before that stays ungoverned.
- A budget is charged when usage is reported, so calls already in flight can
  overshoot it.
- The CrewAI hook needs CrewAI 1.9.1 or later: in 1.9.0 native tool calls run
  no hooks. When a built-in Claude Agent SDK tool's result is withheld, the
  run stops.
- **Detection** runs when you schedule it, sees only what passes through
  Marshal, and trusts agent ids as written. Quarantine reaches only
  processes that check the same store. The command line records alerts; it
  doesn't send them.
- **Exported logs** are read as given. Marshal can't tell whether they are
  complete or were altered, and never acts on a cloud account. Some field
  names come from API references rather than sample records.
- **The scanner** reads files as text. Terraform isn't evaluated, packages
  aren't looked up for known vulnerabilities, and a pull request can add its
  own `.marshal-scan-ignore`. A clean report is not a guarantee.
- **The decision service** believes the context its callers send and sees
  only the usage they report. A client with an `agent_prefix` can pick a
  fresh id under it, which starts fresh limits. `on_behalf_of` is recorded,
  not verified. Approvals aren't bound to the request context. Rejected
  requests (400, 401, 403) aren't audited, and tool results never reach it.
- The hash chain catches careless edits. Someone who can write the database
  can recompute the whole chain, or delete the newest records, and only an
  anchor kept where they can't write reveals it. JSONL trails have no chain.
  Archive checkpoints aren't signed, so the same applies to archived records.
  Upgrade every process that writes to a trail before archiving it.

- **Privacy rules** trust what your application declares about a call. Never
  build a declaration from what a model or document says. Projects connected
  through `marshal.yaml` or `serve` have no consent system, so calls that
  need one are refused.
- **Installed software check.** It covers the systems it names, on the
  machine it runs on, with the list you last downloaded.
- **Flooding the decision service.** Idle connections can't hold it, but a
  flood of new ones from the same machine or proxy can still cut clients
  off. Agents must treat that as a refusal. Put a rate-limiting proxy in
  front of anything exposed.
- **Who approves.** Names given to `--as` are taken as typed. An agent that
  can run commands or write files as the same user can reach the approval,
  stop, settings and log files. Keep them under another account, or use the
  HTTP service, for agents that run code.
- **Handing work on.** A helper agent inherits what its caller has read only
  when it is given `on_behalf_of`. What the helper read counts for the caller
  only if the helper's tool declares its capabilities.
- **Website rules** don't recognise a bare name such as `evil.com` in
  ordinary text, which a tool could still turn into a web address.
- **Stopping.** `marshal-ai stop` reaches agents that check the same
  quarantine database, from their next call. It doesn't interrupt a running
  action, and whoever can write that file can undo it.
- **Settings file.** A project's `marshal.yaml` is untrusted input. It can't
  make Marshal write outside its folder, but it can lower thresholds, exempt
  agents from containment or point trails elsewhere. Every run names the
  file it used.
- **A malicious copy of Marshal** is outside what Marshal can prevent. The
  recorded version and code fingerprint show accidents, not a copy built to
  lie. See [how to check your copy](docs/getting-started/verify-your-copy.md).

## Supply chain

- The core library has **no runtime dependencies**. Every integration is an
  optional extra.
- CrewAI has no extra: every release pins `mcp<2` and `openai<3`, below
  Marshal's floors (mcp below 2.3 has client-side advisories), and
  installing it silently downgrades both. Keep it in its own environment.
- Extras have floors at or above every known security fix for the code paths
  Marshal uses. Examples: `mcp>=2.3` (CVE-2026-116685, CVE-2026-116686), and
  `litellm>=1.110,!=1.82.7,!=1.82.8`, which excludes the malicious March 2026
  uploads (MAL-2026-2144).
- **Known open advisories, not affecting Marshal:** chromadb ≤1.5.9 has four
  2026 advisories (CVE-2026-45829, -45830, -45831, -45833) with no fixed
  release yet. All four are in chromadb's HTTP server: authentication,
  multi-tenant RBAC, and server-side embedding-function configuration.
  Marshal's adapter wraps an in-process collection object and never runs or
  exposes a Chroma server. If you run one yourself, keep it off untrusted
  networks until upstream ships a fix.
- **Known open advisories that can affect you if you use a remote Chroma
  server:** orjson ≤3.13.0 has four (PYSEC-2026-4403 to -4406: two
  out-of-bounds writes when serializing, a stale-buffer read, and colliding
  object keys), with no fixed release yet. Only the `chroma` extra installs
  it. Marshal never calls it, and an in-process Chroma client doesn't
  either, but chromadb's `HttpClient` uses it for every request and
  response. Until chromadb replaces it, prefer an in-process client or
  connect only to a Chroma server you trust.
- CI installs only from the hash-locked `uv.lock`, audits it with
  `pip-audit`, pins every GitHub Action to a full upstream commit SHA, runs
  with a read-only token, and lints workflows with zizmor. Releases publish
  through PyPI Trusted Publishing (no stored token) with PEP 740 and GitHub
  build-provenance attestations. Dependabot updates wait seven days before
  adopting a new release.
