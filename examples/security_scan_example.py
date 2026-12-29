"""Scan a deliberately unsafe agent project, fix it, and scan it again.

    python examples/security_scan_example.py

The same check runs on your own project with `python -m marshal_ai.cli scan .`
"""

import json
import tempfile
from pathlib import Path

from marshal_ai.scan import render_scan_markdown, scan_project

with tempfile.TemporaryDirectory() as folder:
    project = Path(folder)
    config = project / ".mcp.json"
    config.write_text(json.dumps({"mcpServers": {"files": {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
        "env": {"API_TOKEN": "not-" + "for-production-9f3k"},
    }}}, indent=2))
    (project / "requirements.txt").write_text("openai\n")

    print(render_scan_markdown(scan_project(project)))

    config.write_text(json.dumps({"mcpServers": {"files": {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem@2.4.1", "./data"],
        "env": {"API_TOKEN": "${API_TOKEN}"},
    }}}, indent=2))
    (project / "requirements.txt").write_text("openai>=2,<3\n")

    print("----- after fixing -----")
    fixed = scan_project(project)
    print(render_scan_markdown(fixed))
    assert not fixed.findings
