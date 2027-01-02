"""Who may approve what: Maria may approve refunds and not deletions, and the
auditor may look but not decide. Each signs in with a token of their own.

In production the service is its own process (`marshal-ai serve`) and people
use `marshal-ai approvals list https://marshal.yourcompany.example`. Run it with:

    python examples/approver_roles_example.py
"""

import json
import tempfile
import threading
import urllib.request
from pathlib import Path

from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
from marshal_ai.config import load_policies
from marshal_ai.people import ApprovalsClient
from marshal_ai.service import DecisionService, load_service_config, mint_token
from marshal_ai.sinks import SQLiteAuditSink

(agent, agent_digest), (maria, maria_digest), (auditor, auditor_digest) = (mint_token() for _ in range(3))
config = load_service_config({
    "clients": {"shop": {"token_sha256": agent_digest, "agent_prefix": "shop/", "requests_per_minute": 600}},
    "default_tier": "ask",
    "roles": {"payments-lead": {"approve": ["issue_refund"]}, "auditor": {"view": ["*"]}},
    "people": {"maria": {"token_sha256": maria_digest, "roles": ["payments-lead"]},
               "omar": {"token_sha256": auditor_digest, "roles": ["auditor"]}},
})
rules = load_policies({"tool_policy": {"base": {"type": "risk_tier", "tiers": {"ask": "require_approval"}}}})

with tempfile.TemporaryDirectory() as folder:
    queue = ApprovalQueue(Path(folder) / "approvals.db")
    service = DecisionService(rules, audit_sink=SQLiteAuditSink(Path(folder) / "audit.db"),
                              approval_handler=QueuedApprovalHandler(queue), **config)
    server = service.serve(port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"

    def agent_asks(tool: str) -> dict:
        request = urllib.request.Request(
            f"{url}/v1/tools/authorize", headers={"Authorization": f"Bearer {agent}"},
            data=json.dumps({"principal": "shop/chat-1", "tool": tool, "arguments": {"order": "42"}}).encode())
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.load(response)

    def try_to_approve(who: str, token: str, approval_id: str) -> bool:
        try:
            print(f"  {who} approves: {ApprovalsClient(url, token).decide(approval_id, approve=True)['status']}")
            return True
        except ValueError as no:
            print(f"  {who} approves: {no}")
            return False

    refund, deletion = agent_asks("issue_refund")["approval_id"], agent_asks("delete_account")["approval_id"]
    for who, token in (("maria", maria), ("omar", auditor)):
        print(f"{who} sees: {[x['tool'] for x in ApprovalsClient(url, token).pending()]}")

    print("\nThe refund:")
    assert not try_to_approve("omar", auditor, refund)
    assert try_to_approve("maria", maria, refund)
    print("The deletion:")
    assert not try_to_approve("maria", maria, deletion)

    assert agent_asks("issue_refund")["decision"] == "allow"
    assert agent_asks("delete_account")["decision"] == "pending"
    print("\nThe refund runs. The deletion still waits for someone with the right role.")
    server.shutdown()
    server.server_close()
    queue.close()
