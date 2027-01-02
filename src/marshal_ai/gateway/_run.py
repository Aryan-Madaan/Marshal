"""`marshal-ai gateway ...`: from command-line arguments to a running gateway."""

from __future__ import annotations

import argparse
import os
import signal
import sqlite3
import sys
from pathlib import Path

from marshal_ai._terminal import _terminal_safe
from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
from marshal_ai.config import PolicyConfigError
from marshal_ai.gateway._common import Governance, valid_name
from marshal_ai.state import StateUnavailable

_STARTUP_ERRORS = (PolicyConfigError, StateUnavailable, ValueError, OSError, sqlite3.Error)


def _say(text: str) -> None:
    print(_terminal_safe(text), file=sys.stderr, flush=True)


def _governance(args: argparse.Namespace) -> "tuple[Governance, QueuedApprovalHandler, str]":
    """The project, and the queue where a person answers for it."""
    settings = Path(args.settings or Path(args.project or ".") / "marshal.yaml")
    if not settings.is_file():
        raise PolicyConfigError(f"no {settings}. Run `marshal-ai` in your project, or pass --project/--settings")
    queue = args.approvals or str(settings.parent.resolve() / "marshal-approvals.db")
    approvals = QueuedApprovalHandler(ApprovalQueue(queue))
    context = {"jurisdiction": args.jurisdiction} if args.jurisdiction else {}
    return Governance.load(settings, agent=args.agent, session=args.session, attributes=args.attribute,
                           context=context, approvals=approvals), approvals, queue


def run_mcp(args: argparse.Namespace) -> int:
    from marshal_ai.gateway.mcp import run_stdio
    from marshal_ai.mcp import MCPToolPins

    command = args.server[1:] if args.server[:1] == ["--"] else args.server
    try:
        if not command:
            raise ValueError("give the MCP server's command after --")
        name = valid_name(args.name, "--name")
        if not 0 < args.max_message_mb <= 1024:
            raise ValueError("--max-message-mb must be between 0 and 1024")
        governance, approvals, queue_path = _governance(args)
        pins = MCPToolPins(args.pins or governance.folder / f"marshal-pins-{name}.json", on_shadowed="allow")
    except _STARTUP_ERRORS as exc:
        _say(f"marshal gateway did not start: {exc}")
        return 2
    _say(f"[marshal {name}] {governance.principal.id}: approvals: marshal-ai approvals list {queue_path}")
    return run_stdio(governance, name, command, pins, approvals,
                     max_message_bytes=int(args.max_message_mb * 1024 * 1024))


def run_models(args: argparse.Namespace) -> int:
    from marshal_ai.gateway._providers import PROVIDERS
    from marshal_ai.gateway.models import ModelGateway, mint_local_token

    token = os.environ.get("MARSHAL_GATEWAY_TOKEN")
    minted = not token
    token = token or mint_local_token()
    keys = {p.name: next((os.environ[v] for v in p.key_variables if os.environ.get(v)), None) for p in PROVIDERS}
    upstreams = {p.name: url for p in PROVIDERS if (url := getattr(args, f"{p.name}_upstream"))}
    context = {} if args.max_retention_days is None else {"max_retention_days": args.max_retention_days}
    try:
        gateway = ModelGateway(
            _governance(args)[0], token, {n: k for n, k in keys.items() if k}, upstreams, context,
            set(args.allow_hosted_tool), set(args.allow_field), scan_prompts=not args.no_prompt_scan)
        server = gateway.serve(args.host, args.port, allow_remote=args.allow_remote)
    except _STARTUP_ERRORS as exc:
        _say(f"marshal gateway did not start: {exc}")
        return 2

    def stop(signum: int, frame: object) -> None:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    host, port = server.server_address[:2]
    url = f"http://{f'[{host}]' if ':' in host else host}:{port}"
    ready = [n for n, k in keys.items() if k or n in upstreams]
    _say(f"marshal model gateway on {url} for: {', '.join(ready) or 'no provider (set OPENAI_API_KEY, ...)'}")
    if minted:
        _say(f"local token (new each start; set MARSHAL_GATEWAY_TOKEN to keep one): {token}")
    shown = "<local token>" if not minted else token
    _say("Give your agent these, and not the provider keys:\n" if minted else "Give your agent:\n")
    for line in (f"  OPENAI_BASE_URL={url}/v1  OPENAI_API_KEY={shown}",
                 f"  ANTHROPIC_BASE_URL={url}  ANTHROPIC_API_KEY={shown}",
                 f"  GOOGLE_GEMINI_BASE_URL={url}  GEMINI_API_KEY={shown}"):
        _say(line)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        server.drain(5.0)
        gateway.close()
    return 0
