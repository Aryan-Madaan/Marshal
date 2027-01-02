# Examples

Each script runs by itself and prints what happened. From the repository:

```bash
uv sync --extra dev
uv run python examples/layered_rules_example.py
```

None needs an API key or a paid account.

## Start here

- [secure_start_example.py](secure_start_example.py): a safe set of rules without knowing any security words
- [workflow_map_example.py](workflow_map_example.py): see a whole agent system, find the risky path and fix it
- [gateway_example.py](gateway_example.py): rules in front of a tool server, with no code changed
- [prompt_injection_defense_example.py](prompt_injection_defense_example.py): stop a planted instruction from leaking data

## Tools

- [tool_governance_example.py](tool_governance_example.py): allow, refuse, ask a person, and hide arguments
- [approval_queue_example.py](approval_queue_example.py): approvals that don't block a terminal
- [approver_roles_example.py](approver_roles_example.py): who may approve what, each with their own sign-in
- [grants_example.py](grants_example.py): one bounded approval instead of twenty clicks
- [tool_results_example.py](tool_results_example.py): remove leaked keys and hidden text from results
- [tool_reliability_example.py](tool_reliability_example.py): pause a tool that keeps failing
- [agent_reliability_example.py](agent_reliability_example.py): rate limits, loops and secrets in arguments
- [mcp_governance_example.py](mcp_governance_example.py): guard MCP tool calls
- [hosted_tools_example.py](hosted_tools_example.py): tools the model provider runs itself

## Models

- [model_governance_example.py](model_governance_example.py): allowed models, fallbacks and budgets
- [streaming_example.py](streaming_example.py): streamed calls count against the budget
- [circuit_breaker_example.py](circuit_breaker_example.py): move away from a failing model
- [residency_example.py](residency_example.py): keep data in the right country

## Documents

- [basic_example.py](basic_example.py): each person sees only the documents they may
- [chroma_example.py](chroma_example.py): the same with a real Chroma database
- [connectors_example.py](connectors_example.py): one access rule inside several vector stores
- [sensitive_data_example.py](sensitive_data_example.py): find and hide secrets and personal data

## Rules

- [layered_rules_example.py](layered_rules_example.py): company, country and team rules together, and exceptions
- [policy_as_config_example.py](policy_as_config_example.py): rules in a file people can review
- [policy_replay_example.py](policy_replay_example.py): try new rules on last week's calls
- [shadow_mode_example.py](shadow_mode_example.py): see what would be blocked, without blocking
- [privacy_law_example.py](privacy_law_example.py): GDPR and DPDP checks when an agent acts
- [delegation_example.py](delegation_example.py): an agent acting for a person

Rules files to copy from: [policies.yaml](policies.yaml), [gdpr.yaml](gdpr.yaml),
[dpdp.yaml](dpdp.yaml), [eu_ai_act.yaml](eu_ai_act.yaml), [layered/](layered/)
and [workflow/](workflow/).

## Frameworks and other languages

- [framework_hooks_example.py](framework_hooks_example.py): one set of rules in four agent frameworks
- [framework_integration_example.py](framework_integration_example.py): cover OpenAI, Anthropic and Google calls in one line
- [adk_gemini_example.py](adk_gemini_example.py): Google ADK with Gemini
- [decision_service_example.py](decision_service_example.py): ask Marshal over HTTP, from any language
- [TypeScript](../clients/typescript/README.md), [Go](../clients/go/README.md),
  [Rust](../clients/rust/README.md), [C and C++](../clients/c/README.md),
  [Java](../clients/java/README.md), [C#](../clients/csharp/README.md): each guide starts with an example

## Watching and responding

- [detect_and_contain_example.py](detect_and_contain_example.py): stop a hijacked agent at 3 a.m.
- [watch_cloud_logs_example.py](watch_cloud_logs_example.py): find an intruder in cloud and server logs
- [security_scan_example.py](security_scan_example.py): scan an unsafe project, fix it, scan again
- [installed_software_example.py](installed_software_example.py): find retired versions in a container
- [terraform_plan_example.py](terraform_plan_example.py): see what a Terraform change opens up
- [alerts_and_evals_example.py](alerts_and_evals_example.py): tell the right person, and score answers
- [operations_example.py](operations_example.py): one shift of running agents, end to end

## Records

- [compliance_report_example.py](compliance_report_example.py): reports from the audit trail
- [incident_report_example.py](incident_report_example.py): an incident report with evidence you can check
- [audit_retention_example.py](audit_retention_example.py): archive and delete old records safely
- [shared_state_example.py](shared_state_example.py): limits that hold across several processes
