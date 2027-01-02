# Extending Marshal

Your own rules, stores, approvals and alerts, without forking.

[← Back to the README](../README.md)

## Extension points

Every built-in policy is built from the same public pieces you'd use, so
your own classes plug in the same way.

| To add | Subclass / call | Must implement |
|---|---|---|
| A retrieval policy | `Policy` | `evaluate` (optionally `redact`, `to_filter`) |
| A tool policy | `ToolPolicy` | `evaluate` (optionally `redact_arguments`, `record_outcome`) |
| A model policy | `ModelPolicy` | `resolve` (optionally `fallback_chain`, `record_usage`, `record_outcome`) |
| A rule *on top of* another policy | `PolicyWrapper`, `ToolPolicyWrapper`, `ModelPolicyWrapper` | only what you change; the rest passes through |
| A policy type in YAML/JSON config | `register_builder(surface, type, "base" \| "wrapper", fn)` | `fn(params)` or `fn(params, base)` |
| An audit backend | `AuditSink` | `write`; also `all_entries` if health, alerts and reports should read from it |
| An audit entry type | a dataclass with `timestamp`, `principal_id`, `to_dict()`, then `register_entry_type(kind, cls)` | — |
| An approval flow | `ApprovalHandler` | `request_approval` |
| An incident / alert signal | `register_incident_signal(fn)` | `fn(entry_dict) -> name or None` |
| A breaker-style policy that health should count | `register_trip_marker(text)` | — |
| A red-team scenario | `run_redteam(..., scenarios=[fn])` | `fn(policy_factory, targets) -> [ScenarioResult]`, using `attempt_tool_call` |
| An alert channel | any object with `name` and `send(notice)` | raise on failure, so it's retried |
| A quality scorer | any callable for `evaluate` | `fn(output, context) -> bool \| float \| Score` |

```python
from marshal_ai import ToolDecision, ToolPolicyWrapper, register_builder

class NoWeekendDeploys(ToolPolicyWrapper):
    def evaluate(self, request):
        if request.tool_name == "deploy" and date.today().weekday() >= 5:
            return ToolDecision("require_approval", "weekend deploy")
        return super().evaluate(request)          # everything else: the wrapped policy decides

register_builder("tool", "no_weekend_deploys", "wrapper", lambda params, base: NoWeekendDeploys(base))
```

Wrappers pass `redact_arguments` and `record_outcome` through, so a
circuit breaker *under* your wrapper still learns which calls failed.
Keep wrappers monotonic: deny or escalate what the base allows, never the
reverse. `tests/test_extending.py` is the contract: each of the extension
points above, used the way a plug-in would.
