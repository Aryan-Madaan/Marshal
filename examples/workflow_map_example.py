"""See a whole agent system, find the risky path, and fix it.

examples/workflow/ holds a map of a support and refund system and its rules.
This reviews it, applies the suggested fix, reviews it again and exports the
new rules. No agent is run and no network is used. Run it with:

    python examples/workflow_map_example.py

To do the same by hand in the browser:

    cd examples/workflow && marshal-ai ui
"""

from pathlib import Path

from marshal_ai.workflow import apply_change, export, load_workflow, read_rules, review

HERE = Path(__file__).parent / "workflow"
workflow = load_workflow(HERE / "marshal-workflow.json")
rules = read_rules(HERE / "policies.yaml")


def critical(rules: dict) -> list:
    return [risk for risk in review(workflow, rules) if risk.severity == "critical"]


before = critical(rules)
for risk in before:
    print(f"[{risk.severity.upper()}] {risk.title}\n  {risk.why}")
    print("  How:", ", ".join(f"{step['from']} -> {step['to']}" for step in risk.path))
    print("  Suggested fix:", risk.fix)
    rules = apply_change(rules, risk.fix)  # only ever makes the rules stricter
assert before, "the example system starts with a critical risk"

after = critical(rules)
print(f"\nCritical risks before: {len(before)}. After the fix: {len(after)}.")
assert not after

print("\nReady to hand to a developer:")
for target in ("rules", "python", "typescript", "go", "ci"):
    print(f"  {target:10} {', '.join(export(workflow, rules, target))}")
