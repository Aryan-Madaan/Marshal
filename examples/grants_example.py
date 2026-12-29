"""One bounded approval instead of twenty clicks.

    python examples/grants_example.py
"""

import tempfile
from pathlib import Path

from marshal_ai import AutoApprove, InMemoryAuditSink, Principal, RiskTierPolicy, ToolCallDenied, ToolGuard
from marshal_ai.grants import GrantApprovalHandler, Grants


def issue_refund(order_id: str, amount: float) -> str:
    return f"refunded {amount} on {order_id}"


with tempfile.TemporaryDirectory() as tmp:
    audit = InMemoryAuditSink()
    grants = Grants(Path(tmp) / "grants.db", audit_sink=audit)
    grants.issue(
        "support-agent", "issue_refund", by="oncall@co", reason="refund backlog",
        expires_in_seconds=2 * 3600, max_uses=2,
        constraints={"amount": {"min": 0, "max": 50}, "order_id": {"any": True}},
    )
    # AutoApprove(False) stands in for a reviewer who says no to whatever the grant doesn't cover.
    guard = ToolGuard(
        tool=issue_refund,
        policy=RiskTierPolicy(tiers={"medium": "require_approval"}),
        audit_sink=audit,
        # flow=None: this program has no LethalTrifectaPolicy; with one, pass its FlowTracker.
        approval_handler=GrantApprovalHandler(grants, AutoApprove(False), flow=None),
    )
    agent = Principal("support-agent")
    for order_id, amount in [("A1", 20), ("A2", 500), ("A3", 50), ("A4", 5)]:
        try:
            print(guard.call(agent, {"order_id": order_id, "amount": amount}, risk_tier="medium"))
        except ToolCallDenied as exc:
            print(f"{order_id}: {exc.reason}")
    for entry in audit.all_entries():
        if getattr(entry, "approved_by", None):
            print(entry.approved_by)
    grants.close()
