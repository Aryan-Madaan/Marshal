"""The decision service, called the way a non-Python agent would: plain HTTP
and JSON. In production you run it as its own process:

    python -m marshal_ai.cli serve-token
    python -m marshal_ai.cli serve policies.yaml --clients service.yaml --audit audit.db --approvals approvals.db

and each request below is one curl:

    curl -s http://127.0.0.1:8787/v1/tools/authorize \\
      -H "Authorization: Bearer $MARSHAL_TOKEN" \\
      -d '{"principal": "support/session-1", "tool": "issue_refund", "arguments": {"order": "42", "amount": 500}}'

Act only on "decision": "allow". "deny", "pending", any other status and a
timeout all mean no.
"""

import json
import tempfile
import threading
import urllib.request
from pathlib import Path

from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
from marshal_ai.config import load_policies
from marshal_ai.service import DecisionService, load_service_config, mint_token
from marshal_ai.sinks import SQLiteAuditSink

token, digest = mint_token()
policies = load_policies(
    {"tool_policy": {"base": {"type": "risk_tier", "tiers": {"low": "allow", "medium": "require_approval", "high": "deny"}}}}
)
config = load_service_config(
    {
        "clients": {"support-gateway": {"token_sha256": digest, "agent_prefix": "support/"}},
        "default_tier": "high",
        "tool_tiers": {"search_kb": "low", "issue_refund": "medium"},
    }
)

with tempfile.TemporaryDirectory() as directory:
    audit = SQLiteAuditSink(Path(directory) / "audit.db")
    queue = ApprovalQueue(Path(directory) / "approvals.db")
    service = DecisionService(policies, audit_sink=audit, approval_handler=QueuedApprovalHandler(queue), **config)
    server = service.serve(port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"

    def authorize(tool, arguments, principal="support/session-1"):
        request = urllib.request.Request(
            f"{url}/v1/tools/authorize",
            data=json.dumps({"principal": principal, "tool": tool, "arguments": arguments}).encode(),
            headers={"Authorization": f"Bearer {token}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                answer = json.load(response)
        except urllib.error.HTTPError as error:
            answer = {"status": error.code, **json.load(error)}
        print(f"{principal:18} {tool:14} -> {answer}")
        return answer

    authorize("search_kb", {"query": "refund policy"})
    authorize("drop_database", {})  # unlisted tool: default_tier "high"
    authorize("search_kb", {}, principal="finance/session-1")  # not this client's to claim

    refund = {"order": "42", "amount": 500}
    pending = authorize("issue_refund", refund)
    queue.approve(pending["approval_id"], approver="maria@company")
    assert authorize("issue_refund", refund)["decision"] == "allow"  # the approval is now spent
    assert authorize("issue_refund", refund)["decision"] == "pending"

    server.shutdown()
    server.server_close()
    print(f"\n{len(audit.all_entries())} audit entries; chain verifies: {audit.verify().ok}")
