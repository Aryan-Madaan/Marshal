# Working on Marshal

Marshal is a security framework for AI agents. Python 3.12 to 3.15, Apache 2.0, no
runtime dependencies. To add Marshal to another project instead, follow
[skills/add-marshal/SKILL.md](skills/add-marshal/SKILL.md).

## Map

All code is in `src/marshal_ai/`.

| Path | What it does |
|---|---|
| `policy.py`, `retrieval.py` | `Principal`; rules and guard for document search |
| `tools/` | Tool requests, rules, `ToolGuard`, approval handlers |
| `models/` | Model routing, budgets, limits, `ModelGuard` |
| `config.py`, `layers.py` | Policy files, layers, exceptions |
| `schema.py` | JSON Schema of policy files and `marshal.yaml` |
| `project.py`, `setup_guide.py`, `starter.py` | `load_project`, guided setup, `init` |
| `sensitive.py`, `egress.py`, `flow.py` | Secrets, websites, what a conversation has read |
| `data_protection.py`, `ai_act.py` | Legal rule sets |
| `integrations/` | Framework hooks and SDK patching |
| `audit.py`, `sinks*.py`, `otel.py` | The audit trail |
| `state.py` | Where limits are counted |
| `service.py`, `people.py`, `gateway/` | Decision service, approver roles, no-code gateways |
| `workflow/`, `ui/` | Agent map, risk review, export, visual builder |
| `connectors/`, `adapters.py` | Vector stores |
| `cli.py` | Every `marshal-ai` command |
| `scan.py`, `defend.py`, `logs.py`, `redteam.py`, `replay.py` | Checking projects, trails and rules |

Also: `tests/`, `examples/` (CI runs every one), `docs/`, `clients/CONTRACT.md`
(what clients in other languages must do), `DESIGN_DECISIONS.md` (why),
`SECURITY.md` (what is defended, and known limits).

## Rules that never break

1. **Fail closed.** An error, an unknown outcome or a missing fact means
   refuse. No fallback that allows.
2. **A wrapper never loosens.** It may refuse or ask a person where its base
   allows, never the reverse. The one exception is `ExceptionToolPolicy`.
3. **No content or secrets in the audit trail.** Record names, counts and
   exception type names. Never matched text, URLs or error messages.
4. **No runtime dependencies.** `dependencies = []` stays empty. Import an
   optional library inside the module or function that needs it, and add an
   extra in `pyproject.toml`.
5. **Strict config.** An unknown key or type is an error. Nothing is ignored.
6. **Terminal-safe output.** Text from files, logs or models goes through
   `_terminal_safe` before it is printed.
7. **Plain words.** Errors say what is wrong and how to fix it. No jargon.
8. **Never claim compliance.** Say which duties Marshal helps with. Never say
   it makes anyone compliant. Keep "not legal advice".

## Commands

```bash
uv sync --locked --extra dev --python 3.13
.venv/bin/python -m pytest tests/test_config.py
.venv/bin/python -m pytest
uvx ruff check --select F src tests
```

Deprecation warnings fail the tests. Changing `README.md` or `docs/` means
rebuilding `landing/llms-full.txt`:

```bash
python3 scripts/build_llms.py
```

## Add a rule type (policy)

1. Write the class. Wrap another policy with `ToolPolicyWrapper`,
   `ModelPolicyWrapper` or `PolicyWrapper` and override only what changes.

```python
from marshal_ai import RiskTierPolicy, ToolDecision, ToolPolicyWrapper, register_builder

class NeverTool(ToolPolicyWrapper):
    def __init__(self, base, tool):
        super().__init__(base)
        self.tool = tool

    def evaluate(self, request):
        if request.tool_name == self.tool:
            return ToolDecision("deny", f"{self.tool} is never allowed")
        return super().evaluate(request)

def build(params, base):
    policy = NeverTool(base, params.pop("tool"))
    if params:
        raise ValueError(f"unknown param(s) {sorted(params)}")
    return policy

register_builder("tool", "never_tool", "wrapper", build)
```

2. For a built-in type: write `_build_<name>` in `config.py` (use `_require`,
   `_as_int` and friends, and `_reject_unknown`), register it at the bottom,
   and list it in that module's docstring.
3. Add its parameters to `_TYPES` in `schema.py`. `tests/test_schema.py` fails
   until you do.
4. Export the class in `__init__.py`, with a docstring.
5. Test that it refuses, that it keeps its base's refusal, and that a broken
   input refuses. A stateful rule takes `state=` (see `RateLimitPolicy`).

## Add a secret detector

Add a `_detector(...)` to `DEFAULT_DETECTORS` in `sensitive.py`. No capturing
groups. The pattern must be linear on hostile text: possessive quantifiers and
lookbehinds. Add it to `ADVERSARIAL` in `tests/test_sensitive.py`. Add it to
`DEFAULT_BLOCK_DETECTORS` only if a false hit is very unlikely.

## Add a store or an exporter

- Where limits are counted: subclass `StateStore` (`state.py`). If it cannot
  answer, raise `StateUnavailable`. Never guess.
- Where the audit trail goes: subclass `AuditSink` (`audit.py`). `write` is
  required. Add `all_entries` so health, alerts and reports can read it.
- Where alerts go: any object with `name` and `send(notice)`. Raise on failure.
- A vector store: a factory in `connectors/`. Pushdown filters only speed
  things up; `RetrievalGuard` still checks every document.

`tests/test_extending.py` uses each extension point the way a plug-in would.

## Add a framework integration

1. New file in `integrations/`. Build on `ToolGovernor` (`_governor.py`):
   `check` before the call, `record_outcome` and `inspect_result` after it.
2. A refused call must never run. A hook that errors must block.
3. Governed tools must include every route the framework has. Refuse, or
   raise for, the ones you cannot reach.
4. Add an extra in `pyproject.toml`, name the version you checked in the
   docstring, add it to `docs/frameworks.md`, `_ELSEWHERE` in `__init__.py`
   and the skill, and test against the real library.

## Common mistakes

- `import marshal` is a Python built-in. The package is `marshal_ai`.
- A guard's `risk_tier` defaults to `"low"`. Pass the tool's tier.
- Weakening a test or a check to make something pass. Fix the code.
- Adding a file or an option when an existing one does the job.
- Changing a public name or an error without a line in `CHANGELOG.md`.
- Running a guard in a test with the default approval prompt: it reads stdin.
  Pass an approval handler, or run with `< /dev/null`.
