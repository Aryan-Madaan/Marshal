"""Policy replay: see what a policy change would do to real traffic before
shipping it. Runs offline."""

from marshal_ai.audit import InMemoryAuditSink
from marshal_ai.config import load_policies
from marshal_ai.policy import Principal
from marshal_ai.replay import render_replay_markdown, replay
from marshal_ai.tools import AutoApprove, ToolCallDenied, ToolGuard

CURRENT = {"tool_policy": {"base": {"type": "risk_tier", "tiers": {
    "low": "allow", "medium": "require_approval", "high": "deny"}}}}
PROPOSED = {"tool_policy": {
    "base": {"type": "risk_tier", "tiers": {"low": "allow", "medium": "allow", "high": "deny"}},
    "wrappers": [{"type": "rate_limit", "max_calls": 3, "window_seconds": 60}],
}}


def main() -> None:
    sink = InMemoryAuditSink()
    live = load_policies(CURRENT)
    agent = Principal("support-bot")
    for tool, tier in [("send_refund", "medium")] + [("search", "low")] * 3 + [("delete_account", "high")]:
        guard = ToolGuard(
            policy=live.tool_policy, audit_sink=sink, tool_name=tool, approval_handler=AutoApprove(True)
        )
        try:
            guard.authorize(agent, {}, risk_tier=tier)
        except ToolCallDenied:
            pass

    report = replay(sink, lambda clock: load_policies(PROPOSED, clock=clock))
    print(render_replay_markdown(report))


if __name__ == "__main__":
    main()
