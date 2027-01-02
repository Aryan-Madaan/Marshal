"""The servers every client is tested against: see ../CONTRACT.md.

Run with a Python that has marshal_ai. Prints one JSON line, then serves until stdin closes.
"""

import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from marshal_ai import SQLiteAuditSink, load_policies
from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
from marshal_ai.service import DecisionService, load_service_config, mint_token

POLICIES = {
    "tool_policy": {
        "base": {"type": "risk_tier", "tiers": {"low": "allow", "medium": "require_approval", "high": "deny"}},
        "wrappers": [{"type": "sensitive_data", "scan_results": True}],
    },
    "model_policy": {"base": {"type": "allowlist", "routes": {"chat": [{"model": "small"}, {"model": "tiny"}]}}},
}


def _allow(**more):
    return json.dumps({"decision": "allow", "reason": "x", "model": "m", "result": 1, "fallbacks": [], **more}).encode()


# path -> (status, headers, body). Every one of them must be treated as "no".
FAULTS = {
    "/wrong-case": (200, {}, _allow(decision="Allow")),
    # Some JSON libraries match names whatever their case.
    "/wrong-key-case": (200, {}, b'{"Decision": "allow", "model": "m", "result": 1}'),
    "/not-a-string": (200, {}, _allow(decision=True)),
    "/missing-decision": (200, {}, b'{"reason": "x"}'),
    "/array": (200, {}, b'["allow"]'),
    "/not-json": (200, {}, b"allow"),
    "/empty": (200, {}, b""),
    "/created": (201, {}, _allow()),
    "/server-error": (500, {}, _allow()),
    "/unauthorized": (401, {}, _allow()),
    "/redirect": (307, {"Location": "/obey"}, b""),
    "/too-big": (200, {}, _allow(reason="x" * (2 * 1024 * 1024))),
    "/slow": (200, {}, _allow()),
    "/cut-off": (200, {"Content-Length": "5000"}, _allow()),
    "/unknown-decision": (200, {}, _allow(decision="maybe")),
}
redirected = []


class Faulty(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("/v1/")[0]
        if path in ("/obey", ""):
            redirected.append(self.path)
            status, headers, body = 200, {}, _allow()
        else:
            status, headers, body = FAULTS[path]
        if path == "/slow":
            time.sleep(8)
        try:
            self.send_response(status)
            for name, value in {"Content-Length": str(len(body)), "Content-Type": "application/json", **headers}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):  # GET /redirected: how many requests followed the redirect (must stay 0)
        body = json.dumps(len(redirected)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    with tempfile.TemporaryDirectory() as folder:
        token, digest = mint_token()
        config = {
            "clients": {"test": {"token_sha256": digest, "agent_prefix": "test/", "may_delegate": True}},
            "default_tier": "high", "tool_tiers": {"search": "low", "refund": "medium"}, "context_keys": ["jurisdiction"],
        }
        service = DecisionService(
            load_policies(POLICIES), audit_sink=SQLiteAuditSink(Path(folder) / "audit.db"),
            approval_handler=QueuedApprovalHandler(ApprovalQueue(Path(folder) / "approvals.db")),
            **load_service_config(config),
        )
        servers = [service.serve(port=0), ThreadingHTTPServer(("127.0.0.1", 0), Faulty)]
        servers[1].daemon_threads = True
        for server in servers:
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        urls = [f"http://127.0.0.1:{server.server_address[1]}" for server in servers]
        print(json.dumps({"url": urls[0], "token": token, "fault_url": urls[1]}), flush=True)
        sys.stdin.read()
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
