"""A safe policy file without knowing any security vocabulary. The same as:

    python -m marshal_ai.cli init policies.yaml --tool send_email=sends_out \\
        --tool fetch_url=reads_outside --tool query_crm=reads_private --tool refund=irreversible
"""

import tempfile
from pathlib import Path

from marshal_ai import AutoApprove, Principal, ToolCallDenied, ToolGuard, load_policies
from marshal_ai.starter import check_policy_file, risk_tiers, starter_policy

TOOLS = {
    "send_email": ["sends_out"],
    "fetch_url": ["reads_outside"],
    "query_crm": ["reads_private"],
    "refund": ["irreversible"],
}

with tempfile.TemporaryDirectory() as folder:
    path = Path(folder) / "policies.yaml"
    path.write_text(starter_policy(TOOLS), encoding="utf-8")
    assert check_policy_file(path, TOOLS).passed

    policies = load_policies(path)
    tiers = risk_tiers(TOOLS)
    # A web page was read, then customer data: now sending anything needs a person.
    for name in ("fetch_url", "query_crm", "send_email", "refund", "delete_everything"):
        guard = ToolGuard(
            lambda: "done", policy=policies.tool_policy, tool_name=name,
            approval_handler=AutoApprove(approve=False),  # stands in for a person saying no
        )
        try:
            guard.call(Principal("chat-1"), {}, risk_tier=tiers.get(name, "unlisted"))
            print(f"{name}: ran")
        except ToolCallDenied as stopped:
            print(f"{name}: stopped ({stopped.reason})")
