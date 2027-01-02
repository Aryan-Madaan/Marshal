"""Company, country and team rules at once: which ones apply, and what a
temporary exception changes.

The rules are in examples/layered/. Every layer that applies must agree, so the
strictest answer wins. Nothing here contacts a network. Run it with:

    python examples/layered_rules_example.py
"""

from datetime import date, timedelta
from pathlib import Path

from marshal_ai import Principal, load_policies
from marshal_ai.tools import ToolCallRequest
from marshal_ai.workflow import read_rules

rules = read_rules(Path(__file__).parent / "layered" / "policies.yaml")
# An exception always has an end date. Keep this one current so the example always shows it.
rules["exceptions"][0]["expires"] = (date.today() + timedelta(days=14)).isoformat()


def show(title: str, rules: dict, agent: str, country: str) -> str:
    """What each layer says about a refund, then the answer that counts."""
    policy = load_policies(rules).tool_policy  # a fresh copy: asking counts against the limits
    request = ToolCallRequest("issue_refund", {"order": "A-1"}, Principal(f"{agent}/chat-1"), "high",
                              {"jurisdiction": country})
    print(f"\n{title}")
    for layer in policy.explain(request):
        print(f"  {layer.layer:9} {layer.outcome if layer.applies else 'does not apply':17} ({layer.why})")
    outcome = policy.evaluate(request).outcome
    print(f"  Answer:   {outcome}")
    return outcome


assert show("The support agent, in the US", rules, "support-bot", "US") == "require_approval"
assert show("The refund agent, in the EU, with the exception", rules, "refund-bot", "EU") == "require_approval"

without = {**rules, "exceptions": []}
assert show("The same call once the exception ends", without, "refund-bot", "EU") == "deny"

print("\nThe same question from the command line:\n"
      "  marshal-ai explain issue_refund --policy examples/layered/policies.yaml --agent refund-bot "
      "--tier high --jurisdiction EU")
