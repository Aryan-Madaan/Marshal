"""`marshal-ai gateway mcp`: rules in front of a tool server, with no change to
the server or the agent.

    python examples/gateway_example.py      # needs marshal-ai[config]

It writes a throwaway project, then plays the agent: it starts the gateway as
an MCP client would and makes three calls. Run with `--serve`, this same file
is the made-up tool server behind it.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SETTINGS = """\
version: 1
policy: policies.yaml
trails: {app: audit.db}
quarantine: quarantine.db
tools:
  read_note: [reads_private]
  send_email: [irreversible]
  delete_all: [irreversible]
"""

POLICIES = """\
tool_policy:
  base:
    type: risk_tier
    default: deny
    tiers:
      "tool:read_note": allow
      "tool:send_email": require_approval
      "tool:delete_all": deny
"""


def serve() -> None:
    """A tool server knows nothing about Marshal."""
    tools = [{"name": n, "description": n.replace("_", " "), "inputSchema": {"type": "object"}}
             for n in ("read_note", "send_email", "delete_all")]
    for line in sys.stdin:
        message = json.loads(line)
        if "id" not in message:
            continue
        result = {"tools": tools} if message["method"] == "tools/list" else \
            {"content": [{"type": "text", "text": "done"}]} if message["method"] == "tools/call" else \
            {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
             "serverInfo": {"name": "notes", "version": "1"}}
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "marshal.yaml").write_text(SETTINGS)
        (Path(folder) / "policies.yaml").write_text(POLICIES)
        gateway = subprocess.Popen(
            [sys.executable, "-m", "marshal_ai.cli", "gateway", "mcp", "--name", "notes", "--project", folder,
             "--", sys.executable, __file__, "--serve"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

        def request(number: int, method: str, params: dict) -> dict:
            gateway.stdin.write(json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": params}) + "\n")
            gateway.stdin.flush()
            return json.loads(gateway.stdout.readline())["result"]

        request(1, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}})
        request(2, "tools/list", {})
        for number, name in enumerate(("read_note", "send_email", "delete_all"), 3):
            result = request(number, "tools/call", {"name": name, "arguments": {}})
            print(f"{name}: {result['content'][0]['text']}\n")
        gateway.stdin.close()
        gateway.wait(10)


if __name__ == "__main__":
    serve() if "--serve" in sys.argv else main()
