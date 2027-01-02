"""The `marshal-ai` command (also `python -m marshal_ai.cli`).

There is deliberately no web dashboard: `marshal_ai/otel.py` exports to one
you already run.

Usage:
    marshal-ai init policies.yaml               # write a safe policy file by answering questions
    marshal-ai tail audit.jsonl
    marshal-ai tail audit.jsonl -n 20 --principal alice
    marshal-ai tail audit.jsonl --denied-only
    marshal-ai tail audit.jsonl --follow
    marshal-ai approvals list approvals.db
    marshal-ai approvals approve approvals.db apr-1234 --as maria@company
    marshal-ai approvals decline approvals.db apr-1234 --as maria@company --note "not eligible"
    marshal-ai quarantine add quarantine.db tool wire_transfer --as oncall@company --reason "INC-42"
    marshal-ai quarantine list quarantine.db
    marshal-ai grants issue grants.db support-agent issue_refund --as oncall@company \\
        --reason "backlog" --minutes 120 --uses 20 --min amount=0 --max amount=50 --any order_id
    marshal-ai grants list grants.db
    marshal-ai grants revoke grants.db g-1a2b --as oncall@company --reason "done"
    marshal-ai alerts list alerts.db
    marshal-ai alerts ack alerts.db health:tool:wire_transfer --as oncall@company --reason "on it"
    marshal-ai machine --update-db                # known holes and end-of-life software on this computer
    marshal-ai machine --sbom image.cdx.json --fail-on high
    marshal-ai health audit.db --window 900
    marshal-ai defend audit.db                   # what is attacking? (dry run)
    marshal-ai defend audit.db --quarantine quarantine.db --contain high --alerts alerts.db
    marshal-ai defend aws-prod=aws.db onprem=onprem.db   # several environments at once
    marshal-ai defend agents=audit.db aws=cloudtrail/ onprem=/var/log/auth.log   # exported logs too
    marshal-ai inventory audit.jsonl            # Mermaid graph
    marshal-ai archive audit.db 2026-q1.jsonl.gz --older-than-days 180
    marshal-ai verify audit.db 2026-q1.jsonl.gz 2026-q2.jsonl.gz
    marshal-ai redteam policies.yaml --send-external send_email --destructive delete_account
    marshal-ai replay audit.db new-policies.yaml --since-hours 168 --fail-on newly_allowed,newly_denied
    marshal-ai replay audit.db new-policies.yaml --principals principals.yaml
    marshal-ai serve-token                      # a client's token, and the digest to configure
    marshal-ai serve policies.yaml --clients service.yaml --audit audit.db --approvals approvals.db
    marshal-ai scan .                           # security check of an agent project
    marshal-ai plan plan.json --fail-on high    # what a Terraform change would do, before apply
    marshal-ai map . -o marshal-workflow.json   # the agent system in this folder, without running it
    marshal-ai review marshal-workflow.json --policy policies.yaml --fail-on high
    marshal-ai export python -o out             # or typescript, go, rules, ci

`health`, `inventory`, `replay` and `defend` read a JSONLAuditSink file or a
SQLiteAuditSink database (`.db`/`.sqlite`); `defend` also reads exported
logs (`marshal_ai.logs`). `redteam` exits non-zero when any
scenario fails, so it can gate CI; `verify` does when the audit chain (and
any archives, given oldest first) doesn't check out. `replay` shows what a
changed policy file would have decided differently on recorded traffic; with
`--fail-on` it exits non-zero when a listed change occurs, or when there was
nothing to compare. `defend` is one pass for cron: it exits 2 when it could
not run or a trail was unreadable or failed verification, otherwise 1 when
something high or critical was found.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import sqlite3
import sys
import time
from contextlib import closing
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from marshal_ai._terminal import _terminal_safe
from marshal_ai.audit import AuditableEvent, JSONLAuditSink, is_denied


def _summarize(entry: AuditableEvent) -> str:
    data = entry.to_dict()
    kind = data.get("kind", "unknown")
    if kind == "retrieval":
        return (
            f'query={data["query"]!r} allowed={len(data["allowed_ids"])} '
            f'denied={len(data["denied_ids"])}'
        )
    if kind == "tool_call":
        approver = f' by={data["approved_by"]}' if data.get("approved_by") else ""
        return f'tool={data["tool_name"]} outcome={data["outcome"]}{approver} — {data["reason"]}'
    if kind == "tool_result":
        return f'tool={data["tool_name"]} result {data["action"]} — {data["reason"]}'
    if kind == "model_call":
        return (
            f'{data["logical_name"]} -> {data.get("resolved_model") or "-"} '
            f'({data["outcome"]}) — {data["reason"]}'
        )
    if kind == "model_usage":
        return f'model={data["model"]} prompt={data["prompt_tokens"]} completion={data["completion_tokens"]}'
    if kind == "sensitive_data":
        return f'[{data["surface"]}] {data["location"]}: {data["findings"]} -> {data["action"]}'
    if kind == "egress":
        return f'[{data["surface"]}] {data["location"]}: {data["hosts"]} -> {data["action"]}'
    if kind == "flow_label":
        return f'{data["source"]} added {data["labels_added"]} (now {data["labels_now"]})'
    if kind == "gateway":
        return f'{data["gateway"]}: {data["action"]} {data["what"]} — {data["reason"]}'
    if kind == "mcp_tool_definition":
        return f'{data["server_id"]}/{data["tool_name"]}: {data["status"]} -> {data["action"]}'
    if kind == "policy_change":
        return f'rules {data["old_version"] or "-"} -> {data["policy_version"] or "-"}'
    if kind == "incident":
        return f'{data["incident_id"]} [{data["category"]}] {data["title"]}'
    return str(data)


def _format_row(entry: AuditableEvent) -> str:
    data = entry.to_dict()
    ts = datetime.fromtimestamp(entry.timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    kind = data.get("kind", "unknown")
    flag = "!" if is_denied(entry) else " "
    return _terminal_safe(f"{flag} {ts}  {kind:<12} {entry.principal_id:<12} {_summarize(entry)}")


def _print_entries(entries: list[AuditableEvent]) -> None:
    for entry in entries:
        print(_format_row(entry))


def cmd_tail(args: argparse.Namespace) -> None:
    sink = JSONLAuditSink(args.path)
    try:
        entries = sink.query(
            principal_id=args.principal,
            denied_only=args.denied_only,
        )
    except UnicodeDecodeError:
        raise SystemExit(_terminal_safe(
            f"{args.path} is not a .jsonl log. For a database such as audit.db, use `marshal-ai health`, or in "
            "Python: SQLiteAuditSink(path).tail(20)")) from None
    _print_entries(entries[-args.n :])

    if not args.follow:
        return

    seen = len(entries)
    print("-- following (Ctrl+C to stop) --", file=sys.stderr)
    try:
        while True:
            time.sleep(args.interval)
            current = sink.query(principal_id=args.principal, denied_only=args.denied_only)
            if len(current) > seen:
                _print_entries(current[seen:])
                seen = len(current)
    except KeyboardInterrupt:
        pass


def cmd_approvals(args: argparse.Namespace) -> None:
    from marshal_ai.approvals import ApprovalQueue

    if args.path.startswith(("https://", "http://")):
        _service_approvals(args)
        return
    queue = ApprovalQueue(args.path)
    try:
        if args.action == "list":
            pending = queue.pending()
            if not pending:
                print("no pending approvals")
            for item in pending:
                chain = f" for {'/'.join(item.on_behalf_of)}" if item.on_behalf_of else ""
                left = max(0, int(item.expires_at - time.time()))
                print(_terminal_safe(
                    f"{item.id}  {item.tool_name}  by {item.principal_id}{chain}  tier={item.risk_tier}  "
                    f"expires in {left}s  args={item.redacted_arguments}  why: {item.reason or 'not recorded'}"
                ))
            return
        if not args.id or not getattr(args, "approver", None):
            raise SystemExit("approve/decline need an approval id and --as <your name>")
        decide = queue.approve if args.action == "approve" else queue.decline
        try:
            result = decide(args.id, approver=args.approver, note=args.note)
        except (KeyError, ValueError) as exc:
            raise SystemExit(_terminal_safe(str(exc)))
        print(_terminal_safe(f"{result.id} {result.status} by {result.decided_by}"))
    finally:
        queue.close()


def _service_approvals(args: argparse.Namespace) -> None:
    """Through a decision service, which checks who is asking and their roles."""
    from marshal_ai.people import ApprovalsClient

    if args.approver:
        raise SystemExit("--as is for a local file; a service knows you by your token")
    try:
        client = ApprovalsClient(args.path, os.environ.get("MARSHAL_APPROVER_TOKEN", ""))
        if args.action == "list":
            pending = client.pending()
            if not pending:
                print("no pending approvals")
            for item in pending:
                chain = f" for {'/'.join(item['on_behalf_of'])}" if item["on_behalf_of"] else ""
                print(_terminal_safe(
                    f"{item['approval_id']}  {item['tool']}  by {item['principal']}{chain}  tier={item['risk_tier']}  "
                    f"args={item['arguments']}  why: {item['reason'] or 'not recorded'}"
                    + ("" if item["may_decide"] else "  (view only)")))
            return
        if not args.id:
            raise SystemExit("approve/decline need an approval id")
        done = client.decide(args.id, args.action == "approve", args.note)
        print(_terminal_safe(f"{done['approval_id']} {done['status']}"))
    except (ValueError, KeyError, TypeError) as exc:
        raise SystemExit(_terminal_safe(str(exc)))


def _print_safe_lines(text: str) -> None:
    for line in text.splitlines():
        print(_terminal_safe(line))


def _open_sink(path: str):
    if path.endswith((".db", ".sqlite", ".sqlite3")):
        from marshal_ai.sinks import SQLiteAuditSink

        return SQLiteAuditSink(path)
    return JSONLAuditSink(path)


def cmd_quarantine(args: argparse.Namespace) -> None:
    from marshal_ai.quarantine import Quarantine

    # A mistyped path must not look like a stop that worked.
    if not Path(args.path).is_file() and not args.create:
        _cannot_run(f"NOTHING WAS CHANGED: there is no {args.path}, so no agent is checking it. "
                    "To make a new one for your agents to use, add --create")
    q = Quarantine(args.path, audit_sink=_open_sink(args.audit) if args.audit else None)
    try:
        if args.action == "list":
            records = q.active()
            if not records:
                print("nothing quarantined")
            for r in records:
                print(_terminal_safe(f"{r.kind:<6} {r.name}  by {r.by}  since "
                                     f"{datetime.fromtimestamp(r.since, tz=timezone.utc):%Y-%m-%d %H:%M} UTC  — {r.reason}"))
            return
        if args.action == "history":
            for h in q.history():
                print(_terminal_safe(f"{datetime.fromtimestamp(h['at'], tz=timezone.utc):%Y-%m-%d %H:%M:%S} UTC  "
                                     f"{h['action']:<10} {h['kind']} {h['name']}  by {h['by']}  — {h['reason']}"))
            return
        if not (args.kind and args.name and args.by and args.reason):
            raise SystemExit("add/release need: <kind> <name> --as <you> --reason <why>")
        try:
            if args.action == "add":
                q.quarantine(args.kind, args.name, reason=args.reason, by=args.by)
            else:
                q.release(args.kind, args.name, by=args.by, reason=args.reason)
        except (KeyError, ValueError) as exc:
            raise SystemExit(_terminal_safe(str(exc)))
        print(_terminal_safe(f"{args.action}: {args.kind} {args.name}"))
        if args.action == "add":
            print("It applies to exactly this name, as spelled in the audit trail"
                  + (", and to its conversations (name/...)." if args.kind == "agent" else "."))
    finally:
        q.close()


def cmd_switch(args: argparse.Namespace) -> None:
    """`stop` and `resume`: everything that checks one quarantine database."""
    import getpass

    from marshal_ai.quarantine import EVERYTHING, Quarantine
    from marshal_ai.setup_guide import _inside, find_settings, load_settings

    audit = args.audit
    if args.path is None:
        name = find_settings()
        settings = load_settings(name) if name else {"quarantine": None}
        args.path = settings["quarantine"]
        if args.path is None:
            _cannot_run("which agents? Name the quarantine database they check: "
                        f"marshal-ai {args.command} quarantine.db")
        trail = settings["trails"].get("app")
        if audit is None and trail and _inside(trail) and Path(trail).is_file():
            audit = trail
    if not Path(args.path).is_file():
        _cannot_run(f"NOTHING WAS CHANGED: there is no {args.path} here, so no agent is checking it.")
    by = args.by or getpass.getuser()
    q = Quarantine(args.path)
    try:
        if args.command == "stop":
            q.quarantine("all", EVERYTHING, reason=args.reason or "stopped by hand", by=by)
        else:
            try:
                q.release("all", EVERYTHING, by=by, reason=args.reason or "resumed by hand")
            except KeyError:
                _cannot_run(f"{args.path} is not stopped, so there is nothing to resume.")
        last = q.history()[-1]
        left = len(q.active())
    finally:
        q.close()
    where = _terminal_safe(str(Path(args.path).resolve()))
    if args.command == "stop":
        print(f"STOPPED. Every agent that checks {where} is now refused its tools and models.\n"
              "An action already running is not interrupted, and agents that don't check this file are not affected.\n"
              "To start again: marshal-ai resume")
    else:
        print(f"RESUMED. Agents that check {where} can work again.")
        if left:
            print(f"{left} tool(s), agent(s) or model(s) are still stopped one by one: marshal-ai quarantine list ...")
    print(f"Recorded as done by {_terminal_safe(by)}. See it: marshal-ai quarantine history {where}")
    if audit:
        from marshal_ai.quarantine import QuarantineEntry

        # The stop has already taken effect; a trail that can't be written must not hide that.
        try:
            _open_sink(audit).write(QuarantineEntry(last["at"], by, last["action"], "all", EVERYTHING, last["reason"]))
        except Exception as exc:
            _cannot_run(f"But it could not be written to the audit trail {audit} ({type(exc).__name__}).")


def cmd_about(args: argparse.Namespace) -> None:
    from marshal_ai import __version__
    from marshal_ai.project import code_fingerprint, install_source

    source = install_source()
    print(f"Marshal {__version__}")
    print(_terminal_safe(f"Installed from:    {source.get('url', 'not recorded (a package index, or a plain copy)')}"))
    if "commit" in source:
        print(_terminal_safe(f"Commit:            {source['commit']}"))
    print(f"Code fingerprint:  {code_fingerprint()}")
    print("The real project:  https://github.com/Aryan-Madaan/marshal")
    print("\nA malicious copy could print anything here. To be sure, check it before you run it:\n"
          "https://github.com/Aryan-Madaan/marshal/blob/master/docs/getting-started/verify-your-copy.md")


def _grant_constraints(args: argparse.Namespace) -> dict:
    """`--max amount=50` and friends, merged into `Grants.issue` constraints.
    A value is read as JSON when it parses (50, true), else as a string."""
    constraints: dict = {}
    pairs = [(op, item) for op in ("max", "min", "equals") for item in getattr(args, op)]
    pairs += [("any", f"{name}=true") for name in args.any]
    for op, item in pairs:
        name, separator, raw = item.partition("=")
        if not name or not separator or op in constraints.get(name, {}):
            raise ValueError(f"--{op} takes name=value, once per name: {item!r}")
        try:
            value = json.loads(raw)
        except ValueError:
            value = raw
        constraints.setdefault(name, {})[op] = value
    return constraints


def cmd_grants(args: argparse.Namespace) -> None:
    from marshal_ai.grants import Grants

    audit = getattr(args, "audit", None)
    grants = Grants(args.path, audit_sink=_open_sink(audit) if audit else None)
    try:
        if args.action == "list":
            records = grants.active()
            if not records:
                print("no active grants")
            for g in records:
                subject = " for anyone" if g.any_subject else f" for {'/'.join(g.on_behalf_of)}" if g.on_behalf_of else ""
                server = f" on MCP server {g.mcp_server}" if g.mcp_server else ""
                print(_terminal_safe(
                    f"{g.id}  {g.agent}{subject} may call {g.tool}{server}  "
                    f"args={'any' if g.constraints is None else g.constraints}  used {g.uses}/{g.max_uses}  "
                    f"until {datetime.fromtimestamp(g.expires_at, tz=timezone.utc):%Y-%m-%d %H:%M} UTC  "
                    f"by {g.by}  — {g.reason}"
                ))
            return
        try:
            if args.action == "revoke":
                grants.revoke(args.id, by=args.by, reason=args.reason)
                message = f"revoked: {args.id}"
            else:
                grant = grants.issue(
                    args.agent, args.tool, by=args.by, reason=args.reason,
                    expires_in_seconds=args.minutes * 60, max_uses=args.uses,
                    constraints=_grant_constraints(args) or None, any_arguments=args.any_arguments,
                    on_behalf_of=args.on_behalf_of, any_subject=args.any_subject, mcp_server=args.mcp_server,
                )
                message = f"issued: {grant.id}"
        except (KeyError, ValueError) as exc:
            raise SystemExit(_terminal_safe(str(exc)))
        print(_terminal_safe(message))
    finally:
        grants.close()


def cmd_alerts(args: argparse.Namespace) -> None:
    from marshal_ai.alerts import AlertManager

    manager = AlertManager(args.path, audit_sink=_open_sink(args.audit) if args.audit else None)
    try:
        if args.action == "ack":
            if not (args.key and args.by and args.reason):
                raise SystemExit("ack needs: <key> --as <you> --reason <why>")
            try:
                manager.acknowledge(args.key, by=args.by, reason=args.reason)
            except (KeyError, ValueError) as exc:
                raise SystemExit(_terminal_safe(str(exc)))
            print(_terminal_safe(f"acknowledged: {args.key}"))
        elif args.action == "dead":
            rows = manager.dead_letters()
            if not rows:
                print("no dead letters")
            for r in rows:
                print(_terminal_safe(f"{r['delivery_id']}  {r['notifier']}  {r['key']}  "
                                     f"{r['attempts']} attempts, last error {r['last_error']}"))
        else:
            records = manager.alerts(include_resolved=args.all)
            if not records:
                print("no open alerts")
            for r in records:
                ack = f"  (acked by {r.acknowledged_by}: {r.acknowledged_reason})" if r.acknowledged_by else ""
                print(_terminal_safe(f"{r.state:<12} {r.severity:<8} {r.key}  — {r.title}{ack}"))
    finally:
        manager.close()


def _existing_sink(path: str):
    """Opening a mistyped path would create an empty trail that looks healthy."""
    if not os.path.isfile(path):
        raise SystemExit(_terminal_safe(f"no such audit trail: {path}"))
    return _open_sink(path)


def _existing_database(path: str):
    sink = _existing_sink(path)
    if isinstance(sink, JSONLAuditSink):
        raise SystemExit(_terminal_safe(f"{path}: only a .db audit trail has a hash chain"))
    return sink


def cmd_health(args: argparse.Namespace) -> None:
    from marshal_ai.health import assess, render_health_markdown

    _print_safe_lines(render_health_markdown(assess(_existing_sink(args.path), window_seconds=args.window)))


def _cannot_run(message: str) -> None:
    print(_terminal_safe(message), file=sys.stderr)
    raise SystemExit(2)


def _labelled_trails(arguments: list[str]) -> dict[str, str]:
    """`label=path` arguments, or one bare path under the empty label."""
    trails: dict[str, str] = {}
    for argument in arguments:
        match = re.match(r"([A-Za-z0-9_.-]+)=(.+)", argument)
        label, path = match.groups() if match and not Path(argument).is_file() else ("", argument)
        if not label and len(arguments) > 1:
            _cannot_run(f"with several trails, label each one: <name>={path}")
        if label in trails:
            _cannot_run(f"duplicate trail label {label!r}")
        if Path(path).resolve() in [Path(other).resolve() for other in trails.values()]:
            _cannot_run(f"{path} is given twice, which would count every event twice")
        trails[label] = path
    return trails


def _read_trail(path: str, since: float) -> "tuple[Optional[list[AuditableEvent]], Optional[str]]":
    """(entries, problem). Entries are None when nothing could be read; a
    trail that fails its hash chain is still read, and reported."""
    try:
        if not Path(path).is_file():
            return None, "no such file"
        if not path.endswith((".db", ".sqlite", ".sqlite3")):
            return JSONLAuditSink(path).query(since=since), None
        # Opening a SQLiteAuditSink creates its table, which would turn the wrong database into a clean trail.
        with closing(sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)) as conn:
            if not conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'audit_entries'").fetchone():
                return None, "not a Marshal audit database"
        sink = _open_sink(path)
        try:
            chain = sink.verify()
            problem = None if chain.ok else f"FAILED hash-chain verification (tampered?): {chain.reason}"
            return sink.query(since=since), problem
        finally:
            sink.close()
    except Exception as exc:  # whatever stops the read, this environment is not covered
        return None, f"could not be read ({type(exc).__name__})"


def cmd_defend(args: argparse.Namespace) -> None:
    from marshal_ai.alerts import Alert, AlertManager
    from marshal_ai.defend import (
        HISTORY_SECONDS, _latest_alerts, contain, defense_alerts, detect, render_defense_report,
    )
    from marshal_ai.findings import VendorAlert
    from marshal_ai.logs import _looks_like_logs, read_logs
    from marshal_ai.quarantine import Quarantine
    from marshal_ai.setup_guide import no_trail_message, nothing_recorded

    paths = _labelled_trails(args.trails)
    # Run without naming a trail: one that never recorded anything must not read as "all quiet".
    silent = args.from_settings and all(nothing_recorded(p) for p in paths.values())
    if silent and not (paths and args.alerts and Path(args.alerts).exists()):
        _print_safe_lines(no_trail_message(paths))
        raise SystemExit(2)
    if args.contain and not args.quarantine:
        _cannot_run("--contain needs --quarantine <the database your agents check>")
    # A mistyped path must not quarantine into a file nobody checks.
    if args.quarantine and not Path(args.quarantine).is_file():
        _cannot_run(f"no quarantine database at {args.quarantine}; use the one your agents' policies open")

    now = time.time()
    trails, problems, logs = {}, {}, {}
    for label, path in paths.items():
        if _looks_like_logs(path):
            logs[label] = read = read_logs(path)
            if read.events or read.records:
                trails[label] = read.events
            if read.problems:
                more = f" (and {len(read.problems) - 5} more)" if len(read.problems) > 5 else ""
                problems[label or path] = "; ".join(read.problems[:5]) + more
            continue
        entries, problem = _read_trail(path, now - args.window - HISTORY_SECONDS)
        if entries is not None:
            trails[label] = entries
        if problem:
            problems[label or path] = problem
    detections = detect(trails, window_seconds=args.window, now=now,
                        terraform_accounts=args.terraform_account) if trails else []
    closed = _latest_alerts(
        ("", entry) for entries in trails.values() for entry in entries if isinstance(entry, VendorAlert)
    )[1]

    # A single sound trail takes the actions itself. With several none is the obvious place, and one that is
    # unreadable or fails verification must not be written to.
    record = None
    if args.quarantine:
        only = paths.get("") if not problems and not logs else None  # never write into somebody's log
        record = _open_sink(only or f"{args.quarantine}.audit.jsonl")
    quarantine = Quarantine(args.quarantine, audit_sink=record) if args.quarantine else None
    try:
        actions = []
        if quarantine is not None:
            try:
                actions = contain(detections, quarantine, threshold=args.contain or "high",
                                  dry_run=not args.contain, never=args.never, now=now)
            except ValueError as exc:
                _cannot_run(str(exc))
        sources = {label or paths[label]: "logs" if label in logs else "audit trail" for label in paths}
        for label, problem in problems.items():
            _print_safe_lines(f"PROBLEM: {sources[label]} {label}: {problem}. Findings may be incomplete or wrong.")
        for label, read in logs.items():
            span = ""
            if read.first is not None:
                span = (f", {time.strftime('%Y-%m-%d %H:%M', time.gmtime(read.first))} to "
                        f"{time.strftime('%Y-%m-%d %H:%M', time.gmtime(read.last))} UTC")
            _print_safe_lines(f"Read {label or paths[label]}: {read.records} record(s) in {read.files} "
                              f"file(s){span}.")
            if read.assumed_utc:
                print("  Times without a year or zone were read as UTC, with the year taken from the file's date.")
        for label, entries in trails.items():
            if label and label not in logs:
                _print_safe_lines(f"Read {label}: {len(entries)} entries.")
        if silent:
            _print_safe_lines(no_trail_message(paths))
        elif trails:
            _print_safe_lines(render_defense_report(detections, actions, args.quarantine or "quarantine.db"))
        if closed:
            print(f"Left out: {closed} alert(s) the vendor marks resolved, suppressed, archived, muted or passed.")
        if args.alerts:
            alerts = defense_alerts(detections, actions, quarantine, args.quarantine or "quarantine.db")
            alerts += [
                Alert(f"defend:trail:{label}", "critical", f"{sources[label]} {label} is not trustworthy", problem,
                      "defend")
                for label, problem in problems.items()
            ]
            manager = AlertManager(args.alerts, audit_sink=record)
            try:
                manager.process(alerts, source="defend", resolve=not problems)
            finally:
                manager.close()
    finally:
        if quarantine is not None:
            quarantine.close()
    if problems:
        raise SystemExit(2)
    if any(d.rule.severity in ("high", "critical") for d in detections):
        raise SystemExit(1)


def cmd_inventory(args: argparse.Namespace) -> None:
    from marshal_ai.inventory import build_inventory, render_mermaid

    _print_safe_lines(render_mermaid(build_inventory(_existing_sink(args.path))))


def cmd_archive(args: argparse.Namespace) -> None:
    sink = _existing_database(args.path)
    try:
        result = sink.archive(time.time() - args.older_than_days * 86400, args.to)
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        raise SystemExit(_terminal_safe(str(exc)))
    finally:
        sink.close()
    if not result.count:
        print("nothing old enough to archive")
        return
    print(_terminal_safe(f"archived {result.count} records to {result.path}"))
    print(f"anchor (keep it elsewhere): {result.anchor.count}:{result.anchor.head_hash}")


def _anchor(text: str):
    from marshal_ai.sinks import ChainAnchor

    match = re.fullmatch(r"([0-9]{1,18}):([0-9a-f]{64})", text)
    if match is None:
        raise argparse.ArgumentTypeError("expected COUNT:HASH, as `archive` and `verify` print it")
    return ChainAnchor(int(match[1]), match[2])


def cmd_verify(args: argparse.Namespace) -> None:
    from marshal_ai.sinks import verify_archive

    sink = _existing_database(args.path)
    try:
        # Taken first: a record written meanwhile is then simply not in it.
        anchor = sink.anchor()
        result = (
            verify_archive(*args.archives, sink=sink, anchor=args.anchor)
            if args.archives
            else sink.verify(anchor=args.anchor)
        )
    finally:
        sink.close()
    if not result.ok:
        where = f" at record {result.broken_at_seq}" if result.broken_at_seq is not None else ""
        raise SystemExit(_terminal_safe(f"FAILED{where}: {result.reason}"))
    print(f"ok: {result.checked} records verified")
    print(f"anchor (keep it elsewhere): {anchor.count}:{anchor.head_hash}")


def cmd_redteam(args: argparse.Namespace) -> None:
    from marshal_ai.config import load_policies
    from marshal_ai.redteam import RedTeamTargets, render_redteam_markdown, run_redteam

    loaded = load_policies(args.path)  # fail fast on a broken file
    targets = RedTeamTargets(
        send_external=args.send_external, read_untrusted=args.read_untrusted, read_private=args.read_private,
        destructive=args.destructive, destructive_tier=args.destructive_tier, default_tier=args.default_tier,
    )
    report = run_redteam(
        tool_policy=(lambda: load_policies(args.path).tool_policy) if loaded.tool_policy is not None else None,
        retrieval_policy=(lambda: load_policies(args.path).retrieval_policy) if loaded.retrieval_policy is not None else None,
        targets=targets,
    )
    print(render_redteam_markdown(report), end="")
    if not report.passed:
        raise SystemExit(1)


_ANSWERS = {"allow": "allowed", "deny": "refused", "require_approval": "asks a person"}


def cmd_explain(args: argparse.Namespace) -> None:
    """Which rules apply to one call. Nothing is run, counted or recorded."""
    from marshal_ai._hints import did_you_mean
    from marshal_ai.config import PolicyConfigError, load_policies
    from marshal_ai.layers import LayerAnswer
    from marshal_ai.models import ModelCallRequest
    from marshal_ai.policy import Principal
    from marshal_ai.quarantine import Quarantine, _stopped
    from marshal_ai.setup_guide import find_settings, load_settings
    from marshal_ai.starter import risk_tiers
    from marshal_ai.tools import ToolCallRequest

    try:
        found = find_settings()
        settings = load_settings(found) if found else {"policy": None, "tools": {}, "quarantine": None}
        path = args.policy or settings["policy"]
        if path is None:
            raise PolicyConfigError("no rules file. Run `marshal-ai` to set one up, or add --policy policies.yaml")
        loaded = load_policies(path)
        policy = loaded.model_policy if args.model else loaded.tool_policy
        if policy is None:
            raise PolicyConfigError(f"{path} has no rules about {'models' if args.model else 'tools'}")
        person = Principal("the person", frozenset(args.person_attribute)) if args.person_attribute else None
        caller = Principal(args.agent, frozenset(args.attribute), person)
        context = {"jurisdiction": args.jurisdiction} if args.jurisdiction else {}
        stop = None
        if settings["quarantine"] is not None:
            stop = _stopped(Quarantine(settings["quarantine"]), caller)
    except (PolicyConfigError, OSError, RuntimeError) as exc:
        raise SystemExit(_terminal_safe(str(exc))) from exc

    if args.model:
        request: ModelCallRequest | ToolCallRequest = ModelCallRequest(args.name, caller, context, peek=True)
        decide = policy.resolve
    else:
        listed = risk_tiers(settings["tools"]) if settings["tools"] else {}
        tier = args.tier or listed.get(args.name, "unlisted" if listed else "low")
        request = ToolCallRequest(args.name, {}, caller, tier, context)
        decide = policy.evaluate
    if hasattr(policy, "explain"):
        answers = policy.explain(request)
    else:
        alone = decide(request)
        answers = [LayerAnswer(str(path), True, "the only rules in use", alone.outcome, alone.reason)]
    # A fresh copy: the answers above were counted by this one's limits.
    fresh = load_policies(path)
    final = fresh.model_policy.resolve(request) if args.model else fresh.tool_policy.evaluate(request)  # type: ignore[union-attr]

    lines = [f"{_ANSWERS.get(final.outcome, 'refused').capitalize()}: {args.agent} using {args.name}"]
    if args.model and final.outcome == "allow" and final.resolved_model != args.name:
        lines[0] += f", which means {final.resolved_model}"
    if stop is not None:
        lines = [f"Refused: {args.agent} is stopped ({stop.reason}). Without the stop: "
                 f"{_ANSWERS.get(final.outcome, 'refused')}"]
    lines.append("")
    for answer in answers:
        if answer.applies:
            lines.append(f"  {answer.layer}: {_ANSWERS.get(answer.outcome or '', 'refused')}. {answer.reason}")
            lines.append(f"    applies: {answer.why}")
        else:
            lines.append(f"  {answer.layer}: doesn't apply, {answer.why}")
    if final.outcome == "deny" and all(a.outcome in ("allow", None) for a in answers) and any(a.applies for a in answers):
        lines.append(f"  Together: {final.reason}")
    if not args.model and settings["tools"] and args.name not in settings["tools"]:
        lines.append(f"  {args.name} is not a tool in {found}{did_you_mean(args.name, settings['tools'])}")
    if not any(a.applies for a in answers):
        lines.append("  No rules apply to this call, so it is refused.")
    if args.json:
        print(json.dumps({
            "version": 1, "name": args.name, "agent": args.agent, "kind": "model" if args.model else "tool",
            "outcome": "deny" if stop is not None else final.outcome,
            "stopped": stop.reason if stop is not None else None,
            "layers": [asdict(a) for a in answers], "rules_version": loaded.version,
        }, indent=2))
        return
    lines += ["", f"Rules version {loaded.version}. Checked with no arguments and unused limits: a real call can",
              "still be refused for what it contains or for how many came before it."]
    print("\n".join(_terminal_safe(line) for line in lines))


def _default_policy(given: Optional[str]) -> Optional[str]:
    """The rules file named, else the one `marshal.yaml` points to, else policies.yaml here."""
    from marshal_ai.setup_guide import find_settings, load_settings

    if given:
        return given
    found = find_settings()
    if found and (policy := load_settings(found)["policy"]):
        return policy
    return "policies.yaml" if os.path.isfile("policies.yaml") else None


def _workflow_or_here(path: Optional[str]):
    from marshal_ai.workflow import discover, load_workflow

    if path:
        return load_workflow(path)
    return load_workflow("marshal-workflow.json") if os.path.isfile("marshal-workflow.json") else discover(".")


def _document(**values: object) -> None:
    print(json.dumps({"version": 1, **values}, indent=2))


def cmd_map(args: argparse.Namespace) -> None:
    from marshal_ai.workflow import discover, from_trail, merge_trail
    from marshal_ai.workflow.export.base import Export

    workflow = discover(args.folder)
    if args.from_trail:
        workflow = merge_trail(workflow, from_trail(_existing_sink(args.from_trail).query()))
    data = workflow.to_dict()
    if args.output:
        target = Path(args.output)
        _write_files(str(target.parent), {target.name: json.dumps(data, indent=2) + "\n"}, args.force)
    if args.json:
        print(json.dumps(data, indent=2))
        return
    count = {kind: sum(n.kind == kind for n in workflow.nodes) for kind in ("agent", "tool", "model", "person")}
    lines = [f"Found {count['agent']} agent(s), {count['tool']} tool(s), {count['model']} model(s) and "
             f"{count['person']} step(s) where a person is asked."]
    for name, traits in Export(workflow, None, {}).tools.items():
        lines.append(f"  tool {name}: {', '.join(traits)}")
    if workflow.notes:
        lines += ["", "The map may be incomplete:", *(f"  - {note}" for note in workflow.notes)]
    lines += ["", f"Written to {args.output}. Next: marshal-ai review {args.output}" if args.output
              else "To keep it: marshal-ai map -o marshal-workflow.json"]
    print("\n".join(_terminal_safe(line) for line in lines))


def cmd_review(args: argparse.Namespace) -> None:
    from marshal_ai.workflow import review
    from marshal_ai.workflow.review import SEVERITIES

    workflow = _workflow_or_here(args.map)
    policy = _default_policy(args.policy)
    risks = review(workflow, policy)
    if args.json:
        _document(policy=policy, risks=[r.to_dict() for r in risks], notes=list(workflow.notes))
    else:
        lines = [f"Judged against: {policy}" if policy else "No rules file, so everything is treated as allowed."]
        for risk in risks:
            lines += ["", f"[{risk.severity.upper()}] {risk.title}", f"  {risk.why}"]
            if risk.path:
                lines.append("  How: " + ", ".join(f"{e['from']} -> {e['to']}" for e in risk.path))
            if risk.fix:
                lines.append(f"  Fix: {json.dumps(risk.fix)}")
        lines += ["", f"{len(risks)} risk(s) found." if risks else
                  "These checks found nothing. That does not mean the system is secure."]
        print("\n".join(_terminal_safe(line) for line in lines))
    if args.fail_on and any(SEVERITIES.index(r.severity) <= SEVERITIES.index(args.fail_on) for r in risks):
        raise SystemExit(1)


def _write_files(folder: str, files: dict[str, str], force: bool) -> None:
    """All or nothing, and never over a file or through a link without --force."""
    root = Path(folder).resolve()
    paths = {name: root / name for name in files}
    if not force and (there := [name for name, path in paths.items() if os.path.lexists(path)]):
        raise SystemExit(_terminal_safe(f"not overwriting: {', '.join(there)} (use --force, or -o another folder)"))
    for name, path in paths.items():
        if path.is_symlink() or not path.parent.resolve().is_relative_to(root):
            raise SystemExit(_terminal_safe(f"{name}: a link, so it is not written through"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(files[name], encoding="utf-8")


def cmd_export(args: argparse.Namespace) -> None:
    from marshal_ai.workflow import export

    files = export(_workflow_or_here(args.map), _default_policy(args.policy), args.target)
    if args.output:
        _write_files(args.output, files, args.force)
    if args.json:
        _document(files=files)
    elif args.output:
        print(_terminal_safe(f"Wrote {', '.join(files)} in {args.output}"))
    else:
        for name, text in files.items():
            print(_terminal_safe(f"----- {name}"))
            for line in text.split("\n"):
                print("\t".join(_terminal_safe(part) for part in line.split("\t")))


def _load_principals(path: str):
    """`{principal id: [attributes]}` from a .json/.yaml file, for replay.
    Strict: a typo here would quietly change what the gate compares."""
    from marshal_ai.config import PolicyConfigError, _load_source
    from marshal_ai.policy import Principal

    raw = _load_source(path)
    if not isinstance(raw, dict):
        raise PolicyConfigError(f"{path}: expected a mapping of principal id to a list of attributes")
    principals = {}
    for pid, attributes in raw.items():
        if not isinstance(pid, str) or not pid:
            raise PolicyConfigError(f"{path}: principal ids must be non-empty strings, got {pid!r}")
        if not isinstance(attributes, list) or not all(isinstance(a, str) for a in attributes):
            raise PolicyConfigError(f"{path}: attributes of {pid!r} must be a list of strings")
        principals[pid] = Principal(pid, frozenset(attributes))
    return principals


def cmd_replay(args: argparse.Namespace) -> None:
    from marshal_ai.config import PolicyConfigError, load_policies
    from marshal_ai.replay import CHANGE_KINDS, render_replay_markdown, replay

    fail_on = [kind for kind in (args.fail_on or "").split(",") if kind]
    allowed = (*CHANGE_KINDS, "needs_context")
    unknown = sorted(set(fail_on) - set(allowed))
    if unknown:
        raise SystemExit(_terminal_safe(f"unknown --fail-on value(s) {unknown}; choose from {', '.join(allowed)}"))
    # A missing trail would open as an empty one and pass any gate.
    if not os.path.isfile(args.path):
        raise SystemExit(_terminal_safe(f"no audit trail at {args.path}"))
    since = time.time() - args.since_hours * 3600 if args.since_hours is not None else None
    try:
        principals = _load_principals(args.principals) if args.principals is not None else None
        report = replay(
            _open_sink(args.path), lambda clock: load_policies(args.policies, clock=clock),
            since=since, principals=principals,
        )
    except PolicyConfigError as exc:
        raise SystemExit(_terminal_safe(str(exc)))
    _print_safe_lines(render_replay_markdown(report))
    if not fail_on:
        return
    counts = {**report.changes, "needs_context": report.needs_context}
    hit = [f"{kind}={counts[kind]}" for kind in fail_on if counts[kind]]
    if hit:
        raise SystemExit(f"replay gate failed: {', '.join(hit)}")
    if not report.total + report.needs_context:
        raise SystemExit("replay gate failed: no recorded decisions to compare")


def cmd_serve(args: argparse.Namespace) -> None:
    from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
    from marshal_ai.config import PolicyConfigError, load_policies
    from marshal_ai.quarantine import Quarantine, QuarantineModelPolicy, QuarantineToolPolicy
    from marshal_ai.service import DecisionService, load_service_config
    from marshal_ai.state import SQLiteState, StateUnavailable

    try:
        config = load_service_config(args.clients)
        state = SQLiteState(args.state) if args.state else None
        sink = _open_sink(args.audit)
        policies = load_policies(args.policies, state=state, audit_sink=sink)
        if args.quarantine:
            quarantine = Quarantine(args.quarantine, audit_sink=sink)
            # A surface the file doesn't configure stays None: the service denies it.
            policies = replace(
                policies,
                tool_policy=policies.tool_policy and QuarantineToolPolicy(policies.tool_policy, quarantine),
                model_policy=policies.model_policy and QuarantineModelPolicy(policies.model_policy, quarantine),
            )
        queue = ApprovalQueue(args.approvals) if args.approvals else None
        service = DecisionService(
            policies, audit_sink=sink,
            approval_handler=QueuedApprovalHandler(queue) if queue else None, **config,
        )
        server = service.serve(args.host, args.port, allow_remote=args.allow_remote)
    except (PolicyConfigError, StateUnavailable, ValueError, OSError, sqlite3.Error) as exc:
        raise SystemExit(_terminal_safe(str(exc)))

    def stop(signum: int, frame: object) -> None:
        # A second signal must not interrupt the wait for requests in flight.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    host, port = server.server_address[:2]
    print(f"marshal decision service listening on http://{f'[{host}]' if ':' in host else host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def cmd_serve_token(args: argparse.Namespace) -> None:
    from marshal_ai.service import mint_token

    token, digest = mint_token()
    print(f"token (give to the client, shown once): {token}")
    print(f"token_sha256 (put in the service config): {digest}")


def cmd_gateway_mcp(args: argparse.Namespace) -> None:
    from marshal_ai.gateway._run import run_mcp

    raise SystemExit(run_mcp(args))


def cmd_gateway_models(args: argparse.Namespace) -> None:
    from marshal_ai.gateway._run import run_models

    raise SystemExit(run_models(args))


def cmd_schema(args: argparse.Namespace) -> None:
    from marshal_ai.schema import policy_schema, settings_schema

    print(json.dumps((settings_schema if args.file == "settings" else policy_schema)(), indent=2))


def cmd_scan(args: argparse.Namespace) -> None:
    from marshal_ai.scan import render_scan_markdown, scan_project

    try:
        report = scan_project(args.path, user_config=args.user_config)
    except OSError as exc:
        print(_terminal_safe(str(exc)), file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(report.to_dict(), indent=2) + "\n" if args.json else render_scan_markdown(report), end="")
    if args.fail_on and report.failed(args.fail_on):
        raise SystemExit(1)


def cmd_machine(args: argparse.Namespace) -> None:
    from marshal_ai.machine import check
    from marshal_ai.osv import ECOSYSTEMS, update
    from marshal_ai.scan import render_scan_markdown
    from marshal_ai.software import Inventory, read_machine, read_project, read_sbom

    inventory = Inventory()
    try:
        for file in args.sbom:
            inventory.extend(read_sbom(file))
        if args.project:
            inventory.extend(read_project(args.project))
    except (OSError, ValueError) as exc:
        print(_terminal_safe(str(exc)), file=sys.stderr)
        raise SystemExit(2)
    if args.sbom or args.project:
        inventory.not_checked.append("this computer itself (run without --sbom and --project to check it)")
    else:
        inventory.extend(read_machine())

    if args.update_db:
        needed = sorted({s.ecosystem.split(":")[0] for s in inventory.software} & set(ECOSYSTEMS))
        print(f"Downloading the vulnerability list for: {', '.join(needed) or 'nothing (no packages found)'}",
              file=sys.stderr)
        for ecosystem, error in update(needed).items():
            if error:
                print(_terminal_safe(f"{ecosystem}: download failed, {error}"), file=sys.stderr)
    result = check(inventory)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        warning = "" if result.complete else "Vulnerabilities were NOT fully checked: see what was not checked."
        print(render_scan_markdown(result.report, "Installed software check", warning), end="")
    if args.fail_on:
        if result.report.failed(args.fail_on):
            raise SystemExit(1)
        if not result.complete:  # a check that did not happen must not pass a build
            raise SystemExit(2)


def cmd_plan(args: argparse.Namespace) -> None:
    from marshal_ai.scan import render_scan_markdown
    from marshal_ai.terraform import PlanError, check_plan_file

    try:
        report = check_plan_file(args.path, sys.stdin.buffer)
    except (PlanError, OSError) as exc:
        print("\n".join(_terminal_safe(line) for line in str(exc).split("\n")), file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(report.to_dict(), indent=2) + "\n" if args.json
          else render_scan_markdown(report, "Terraform plan check"), end="")
    if args.fail_on and report.failed(args.fail_on):
        raise SystemExit(1)


def cmd_init(args: argparse.Namespace) -> None:
    from marshal_ai.starter import run_init

    try:
        status = run_init(
            args.path, args.tool, args.allow_host, args.daily_budget, args.model_price, sys.stdin.isatty()
        )
    except (ValueError, OSError) as exc:
        raise SystemExit("\n".join(_terminal_safe(line) for line in str(exc).split("\n")))
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("\nstopped; nothing was written")
    if status:
        raise SystemExit(status)


def cmd_ui(args: argparse.Namespace) -> None:
    from marshal_ai.ui.server import run

    try:
        run(args.folder, policy=args.policy, port=args.port, read_only=args.read_only,
            open_browser=not args.no_open, by=args.by)
    except (ValueError, OSError) as exc:
        raise SystemExit(_terminal_safe(str(exc)))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="marshal-ai", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Security for AI agents. New here? Run `marshal-ai` with nothing after it for a guided setup.\n"
                    "Or run these in order:\n"
                    "  marshal-ai scan .               what is already wrong in this project\n"
                    "  marshal-ai init policies.yaml   write safety rules by answering questions\n"
                    "  marshal-ai defend audit.db      what is attacking, from your agents' audit trail",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser(
        "init", help="Write a safe policy file from plain answers about your agent's tools"
    )
    init_parser.add_argument("path", help="New file to write: policies.yaml (or .json)")
    init_parser.add_argument(
        "--tool", action="append", default=[], metavar="NAME=TRAIT[,TRAIT]",
        help="A tool and what it does: reads_private, reads_outside, sends_out, changes_things, irreversible, "
             "none, or unsure. Repeat for each tool; leave out to be asked",
    )
    init_parser.add_argument(
        "--allow-host", action="append", default=[], metavar="HOST",
        help="A website tools may contact, e.g. api.ourco.example or *.ourco.example (repeatable)",
    )
    init_parser.add_argument(
        "--daily-budget", type=float, metavar="USD", help="Most one conversation may spend on models per day"
    )
    init_parser.add_argument(
        "--model-price", action="append", default=[], metavar="NAME=INPUT,OUTPUT",
        help="Your model's price in USD per million tokens (needed for --daily-budget to apply)",
    )
    init_parser.set_defaults(func=cmd_init)

    tail_parser = subparsers.add_parser("tail", help="Print entries from a JSONL audit log")
    tail_parser.add_argument("path", help="Path to the JSONLAuditSink file")
    tail_parser.add_argument("-n", type=int, default=20, help="Show the last N entries (default 20)")
    tail_parser.add_argument("--principal", default=None, help="Filter to one principal id")
    tail_parser.add_argument(
        "--denied-only", action="store_true", help="Show only denied/declined entries"
    )
    tail_parser.add_argument(
        "--follow", action="store_true", help="Keep watching the file for new entries"
    )
    tail_parser.add_argument(
        "--interval", type=float, default=1.0, help="Poll interval in seconds for --follow"
    )
    tail_parser.set_defaults(func=cmd_tail)

    approvals_parser = subparsers.add_parser("approvals", help="Review a marshal_ai.approvals queue")
    approvals_parser.add_argument("action", choices=["list", "approve", "decline"])
    approvals_parser.add_argument("path", help="The queue's file, or a decision service's address (your token in "
                                  "MARSHAL_APPROVER_TOKEN)")
    approvals_parser.add_argument("id", nargs="?", help="Approval id (approve/decline)")
    approvals_parser.add_argument("--as", dest="approver", help="Who is deciding (recorded in the audit trail)")
    approvals_parser.add_argument("--note", default=None, help="Optional note recorded with the decision")
    approvals_parser.set_defaults(func=cmd_approvals)

    for command, text in (("stop", "STOP EVERYTHING: refuse every tool and model to all agents, now"),
                          ("resume", "Undo `stop`")):
        switch = subparsers.add_parser(command, help=text)
        switch.add_argument("path", nargs="?", help="The quarantine database your agents check; "
                                                    "default: the one in marshal.yaml")
        switch.add_argument("--reason", help="Why (recorded)")
        switch.add_argument("--as", dest="by", help="Who is acting (recorded); default: your user name")
        switch.add_argument("--audit", help="Also write it to this audit trail; default: the one in marshal.yaml")
        switch.set_defaults(func=cmd_switch)

    subparsers.add_parser("about", help="Which copy of Marshal this is").set_defaults(func=cmd_about)

    q_parser = subparsers.add_parser("quarantine", help="Quarantine or release a tool, agent or model")
    q_parser.add_argument("action", choices=["add", "release", "list", "history"])
    q_parser.add_argument("path", help="Path to the Quarantine database")
    q_parser.add_argument("kind", nargs="?", choices=["tool", "agent", "model"])
    q_parser.add_argument("name", nargs="?")
    q_parser.add_argument("--as", dest="by", help="Who is acting (recorded)")
    q_parser.add_argument("--reason", help="Why (recorded)")
    q_parser.add_argument("--create", action="store_true", help="Make the database if it doesn't exist yet")
    q_parser.add_argument("--audit", help="Also write the action to this audit trail (.jsonl or .db)")
    q_parser.set_defaults(func=cmd_quarantine)

    g_parser = subparsers.add_parser("grants", help="Issue, revoke or list time- and use-limited standing approvals")
    g_actions = g_parser.add_subparsers(dest="action", required=True)
    g_issue = g_actions.add_parser("issue", help="Pre-approve one tool for one agent, within bounds")
    g_revoke = g_actions.add_parser("revoke", help="Withdraw a grant, effective immediately")
    g_list = g_actions.add_parser("list", help="Grants that can still be used")
    for sub in (g_issue, g_revoke, g_list):
        sub.add_argument("path", help="Path to the Grants database")
        sub.set_defaults(func=cmd_grants)
    g_issue.add_argument("agent")
    g_issue.add_argument("tool")
    g_revoke.add_argument("id")
    for sub in (g_issue, g_revoke):
        sub.add_argument("--as", dest="by", required=True, help="Who is acting (recorded)")
        sub.add_argument("--reason", required=True, help="Why (recorded)")
        sub.add_argument("--audit", help="Also write the action to this audit trail (.jsonl or .db)")
    g_issue.add_argument("--minutes", type=float, required=True, help="Lifetime, at most 1440")
    g_issue.add_argument("--uses", type=int, required=True, help="How many calls it covers")
    for flag, metavar, text in (
        ("--max", "NAME=N", "Numeric upper bound on an argument"),
        ("--min", "NAME=N", "Numeric lower bound on an argument"),
        ("--equals", "NAME=VALUE", "Exact value of an argument (JSON, else a string)"),
        ("--any", "NAME", "An argument that may take any value"),
    ):
        g_issue.add_argument(flag, action="append", default=[], metavar=metavar, help=text)
    g_issue.add_argument("--any-arguments", action="store_true", help="No constraints: cover any arguments")
    g_issue.add_argument("--on-behalf-of", action="append", help="Delegation chain, nearest first (repeatable)")
    g_issue.add_argument("--mcp-server", help="The MCP server_id offering the tool (omit for non-MCP tools)")
    g_issue.add_argument("--any-subject", action="store_true", help="Whoever the agent is acting for")

    a_parser = subparsers.add_parser("alerts", help="List, acknowledge, or inspect undeliverable alerts")
    a_parser.add_argument("action", choices=["list", "ack", "dead"])
    a_parser.add_argument("path", help="Path to the AlertManager database")
    a_parser.add_argument("key", nargs="?", help="Alert key (ack)")
    a_parser.add_argument("--as", dest="by", help="Who is acknowledging (recorded)")
    a_parser.add_argument("--reason", help="Why (recorded)")
    a_parser.add_argument("--all", action="store_true", help="Include resolved alerts in list")
    a_parser.add_argument("--audit", help="Also write the acknowledgement to this audit trail (.jsonl or .db)")
    a_parser.set_defaults(func=cmd_alerts)

    h_parser = subparsers.add_parser("health", help="Operational health from an audit trail")
    h_parser.add_argument("path")
    h_parser.add_argument("--window", type=float, default=900.0, help="Trailing window in seconds (default 900)")
    h_parser.set_defaults(func=cmd_health)

    d_parser = subparsers.add_parser("defend", help="Find attacks in audit trails, exported logs and cloud alerts")
    d_parser.add_argument("trails", nargs="*", metavar="[name=]path",
                          help="Audit trails (.jsonl or .db); exported log and alert files or folders; - for stdin; "
                               "default: those in marshal.yaml")
    d_parser.add_argument("--window", type=float, help="Trailing window in seconds (default 900)")
    d_parser.add_argument("--quarantine", help="Quarantine database; without --contain, only preview")
    d_parser.add_argument("--contain", choices=["off", "low", "medium", "high", "critical"],
                          help="Quarantine agents found at this severity or above")
    d_parser.add_argument("--alerts", help="Record the findings in this AlertManager database")
    d_parser.add_argument("--never", action="append", default=[], metavar="agent:ID", help="Never contain (repeatable)")
    d_parser.add_argument("--terraform-account", action="append", default=[], metavar="ID",
                          help="The account Terraform runs as; report cloud changes by others (repeatable)")
    d_parser.set_defaults(func=cmd_defend)

    i_parser = subparsers.add_parser("inventory", help="Agents, tools, MCP servers and models as a Mermaid graph")
    i_parser.add_argument("path")
    i_parser.set_defaults(func=cmd_inventory)

    ar_parser = subparsers.add_parser("archive", help="Move old audit records to a compressed archive file")
    ar_parser.add_argument("path", help="SQLiteAuditSink database")
    ar_parser.add_argument("to", help="New archive file (.jsonl.gz); never overwritten")
    ar_parser.add_argument("--older-than-days", type=float, required=True)
    ar_parser.set_defaults(func=cmd_archive)

    v_parser = subparsers.add_parser("verify", help="Verify an audit database's hash chain, and archives")
    v_parser.add_argument("path", help="SQLiteAuditSink database")
    v_parser.add_argument("archives", nargs="*", help="Archive files, oldest first")
    v_parser.add_argument(
        "--anchor", type=_anchor, metavar="COUNT:HASH",
        help="An anchor printed earlier: also catches the newest records being deleted or the file rolled back",
    )
    v_parser.set_defaults(func=cmd_verify)

    r_parser = subparsers.add_parser("redteam", help="Run the deterministic attack battery against a policy file")
    r_parser.add_argument("path", nargs="?", help="policies.yaml / .json; default: the one in marshal.yaml")
    r_parser.add_argument("--send-external")
    r_parser.add_argument("--read-untrusted")
    r_parser.add_argument("--read-private")
    r_parser.add_argument("--destructive")
    r_parser.add_argument("--destructive-tier", help="default: high")
    r_parser.add_argument("--default-tier", help="default: low")
    r_parser.set_defaults(func=cmd_redteam)

    e_parser = subparsers.add_parser("explain", help="Which rules apply to one call, and what each one says")
    e_parser.add_argument("name", help="A tool, or with --model a model name")
    e_parser.add_argument("--agent", default="agent", help="The agent's name (default: agent)")
    e_parser.add_argument("--attribute", action="append", default=[], metavar="KEY:VALUE",
                          help="Something true of the agent, such as team:payments (repeatable)")
    e_parser.add_argument("--person-attribute", action="append", default=[], metavar="KEY:VALUE",
                          help="Something true of the person it works for, such as region:eu (repeatable)")
    e_parser.add_argument("--jurisdiction", help="Whose law covers this call, such as EU")
    e_parser.add_argument("--tier", help="The tool's risk tier (default: from marshal.yaml, else low)")
    e_parser.add_argument("--model", action="store_true", help="NAME is a model, not a tool")
    e_parser.add_argument("--policy", help="Rules file (default: the one in marshal.yaml)")
    e_parser.add_argument("--json", action="store_true", help="Machine-readable output")
    e_parser.set_defaults(func=cmd_explain)

    map_parser = subparsers.add_parser("map", help="Draw the agent system in a folder, without running it")
    map_parser.add_argument("folder", nargs="?", default=".", help="Project folder (default: here)")
    map_parser.add_argument("--from-trail", metavar="AUDIT", help="Also add what an audit trail shows really ran")
    map_parser.add_argument("-o", "--output", help="Write the map here, such as marshal-workflow.json")
    map_parser.add_argument("--force", action="store_true", help="Overwrite an existing file")
    map_parser.add_argument("--json", action="store_true", help="Machine-readable output")
    map_parser.set_defaults(func=cmd_map)

    rv_parser = subparsers.add_parser("review", help="What is dangerous in an agent system, judged against your rules")
    rv_parser.add_argument("map", nargs="?", help="A map file (default: marshal-workflow.json, else this folder)")
    rv_parser.add_argument("--policy", help="Rules file (default: the one in marshal.yaml, else policies.yaml)")
    rv_parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                           help="Exit 1 if anything this serious is found (for CI)")
    rv_parser.add_argument("--json", action="store_true", help="Machine-readable output")
    rv_parser.set_defaults(func=cmd_review)

    x_parser = subparsers.add_parser("export", help="Rules and starter code from a map")
    x_parser.add_argument("target", choices=["rules", "python", "typescript", "go", "ci"])
    x_parser.add_argument("--map", help="A map file (default: marshal-workflow.json, else this folder)")
    x_parser.add_argument("--policy", help="Rules file (default: the one in marshal.yaml, else policies.yaml)")
    x_parser.add_argument("-o", "--output", help="Folder to write into (default: print)")
    x_parser.add_argument("--force", action="store_true", help="Overwrite existing files")
    x_parser.add_argument("--json", action="store_true", help="Machine-readable output")
    x_parser.set_defaults(func=cmd_export)

    p_parser = subparsers.add_parser("replay", help="What a changed policy file would do to recorded traffic")
    p_parser.add_argument("path", help="audit.jsonl or audit.db")
    p_parser.add_argument("policies", help="The new policies.yaml / .json")
    p_parser.add_argument("--since-hours", type=float, help="Compare only the last N hours")
    p_parser.add_argument("--fail-on", help="Comma-separated changes that exit 1, e.g. newly_allowed,newly_denied")
    p_parser.add_argument("--principals", help="yaml/json file: principal id (as in the trail) -> list of attributes")
    p_parser.set_defaults(func=cmd_replay)
    s_parser = subparsers.add_parser("serve", help="HTTP decision service for agents not written in Python")
    s_parser.add_argument("policies", help="policies.yaml / .json")
    s_parser.add_argument("--clients", required=True, help="Service config: clients, tool tiers, context keys")
    s_parser.add_argument("--audit", required=True, help="Audit trail (.db or .jsonl)")
    s_parser.add_argument("--state", help="SQLite state database, so limits survive restarts")
    s_parser.add_argument("--approvals", help="ApprovalQueue database; without it, approval-required calls are denied")
    s_parser.add_argument("--quarantine", help="Quarantine database: refuse the agents and tools stopped in it")
    s_parser.add_argument("--host", default="127.0.0.1")
    s_parser.add_argument("--port", type=int, default=8787)
    s_parser.add_argument("--allow-remote", action="store_true", help="Allow a non-loopback --host (plain HTTP)")
    s_parser.set_defaults(func=cmd_serve)

    t_parser = subparsers.add_parser("serve-token", help="Mint a client token for `serve`")
    t_parser.set_defaults(func=cmd_serve_token)

    gw_parser = subparsers.add_parser("gateway", help="Put Marshal in front of an agent without changing its code")
    gateways = gw_parser.add_subparsers(dest="front", required=True)
    gw_mcp = gateways.add_parser("mcp", help="In front of an MCP server: put this before its command")
    gw_models = gateways.add_parser("models", help="In front of model APIs: point the SDK's base URL here")
    for sub in (gw_mcp, gw_models):
        where = sub.add_mutually_exclusive_group()
        where.add_argument("--project", metavar="DIR", help="Folder holding marshal.yaml (default: here)")
        where.add_argument("--settings", metavar="FILE", help="The settings file itself")
        sub.add_argument("--agent", default="agent", help="The agent's name (default: agent)")
        sub.add_argument("--session", default="gateway", help="Limits count per <agent>/<session> (default: gateway)")
        sub.add_argument("--attribute", action="append", default=[], metavar="KEY:VALUE",
                         help="Something true of the agent, such as team:payments, for rules that depend on it")
        sub.add_argument("--jurisdiction", help="Whose law covers its calls, such as EU")
        sub.add_argument("--approvals", help="Approval queue (default: marshal-approvals.db in the project)")
    gw_mcp.add_argument("--name", required=True, help="A name for this server, used in the record and the pins")
    gw_mcp.add_argument("--pins", help="Tool definitions seen (default: marshal-pins-<name>.json in the project)")
    gw_mcp.add_argument("--max-message-mb", type=float, default=16.0, help="Largest message either way (default 16)")
    gw_mcp.add_argument("server", nargs=argparse.REMAINDER, metavar="-- COMMAND ...", help="The MCP server to run")
    gw_mcp.set_defaults(func=cmd_gateway_mcp)
    gw_models.add_argument("--host", default="127.0.0.1")
    gw_models.add_argument("--port", type=int, default=8788)
    gw_models.add_argument("--allow-remote", action="store_true", help="Allow a non-loopback --host (plain HTTP)")
    for provider in ("openai", "anthropic", "gemini"):
        gw_models.add_argument(f"--{provider}-upstream", metavar="URL", help="Use this address for the provider")
    gw_models.add_argument("--max-retention-days", type=int, help="What retention rules read")
    gw_models.add_argument("--allow-hosted-tool", action="append", default=[], metavar="KIND",
                           help="Let the provider run this kind of tool itself (repeatable)")
    gw_models.add_argument("--allow-field", action="append", default=[], metavar="NAME",
                           help="Forward a request field this version does not know (repeatable)")
    gw_models.add_argument("--no-prompt-scan", action="store_true", help="Do not look for secrets in prompts")
    gw_models.set_defaults(func=cmd_gateway_models)

    sch_parser = subparsers.add_parser(
        "schema", help="Print the JSON Schema of policy files, for editors and AI coding tools")
    sch_parser.add_argument("file", nargs="?", choices=["policy", "settings"], default="policy",
                            help="policy: policies.yaml (default); settings: marshal.yaml")
    sch_parser.set_defaults(func=cmd_schema)

    sc_parser = subparsers.add_parser("scan", help="Check an AI-agent project for security problems, in plain language")
    sc_parser.add_argument("path", nargs="?", default=".", help="Project folder or file (default: here)")
    sc_parser.add_argument("--user-config", action="store_true",
                          help="Also read your own AI tool settings in your home folder")
    sc_parser.add_argument("--json", action="store_true", help="Machine-readable output")
    sc_parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                          help="Exit 1 if anything this serious is found (for CI)")
    sc_parser.set_defaults(func=cmd_scan)

    m_parser = subparsers.add_parser(
        "machine", help="Check installed software for known vulnerabilities and versions no longer supported")
    m_parser.add_argument("--sbom", action="append", default=[], metavar="FILE",
                          help="Check a CycloneDX or SPDX JSON file (from Syft, Trivy, ...) instead of this computer")
    m_parser.add_argument("--project", metavar="DIR",
                          help="Check a project's lock files instead of this computer")
    m_parser.add_argument("--update-db", action="store_true",
                          help="First download the public vulnerability list (your package list is not sent)")
    m_parser.add_argument("--json", action="store_true", help="Machine-readable output")
    m_parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                          help="Exit 1 if anything this serious is found, 2 if the check was incomplete")
    m_parser.set_defaults(func=cmd_machine)

    plan_parser = subparsers.add_parser("plan", help="Say what a Terraform change would do to your cloud, before apply")
    plan_parser.add_argument("path", help="Output of `terraform show -json plan.bin`, or - to read it from stdin")
    plan_parser.add_argument("--json", action="store_true", help="Machine-readable output")
    plan_parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                             help="Exit 1 if anything this serious is found (for CI)")
    plan_parser.set_defaults(func=cmd_plan)

    ui_parser = subparsers.add_parser("ui", help="See your agents on a map and add guardrails, in the browser")
    ui_parser.add_argument("folder", nargs="?", default=".", help="The project folder (default: this one)")
    ui_parser.add_argument("--policy", help="Rules file inside that folder (default: from marshal.yaml, else policies.yaml)")
    ui_parser.add_argument("--port", type=int, default=0, help="Port on this computer (default: any free one)")
    ui_parser.add_argument("--read-only", action="store_true", help="Look only: nothing can be written")
    ui_parser.add_argument("--no-open", action="store_true", help="Print the address instead of opening a browser")
    ui_parser.add_argument("--by", help="Your name, recorded in the audit trail when you save")
    ui_parser.set_defaults(func=cmd_ui)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    if not argv and sys.stdin.isatty() and sys.stdout.isatty():
        from marshal_ai.setup_guide import run

        run()
        return
    args = parser.parse_args(argv)
    if args.command in ("scan", "defend", "redteam"):
        from marshal_ai.config import PolicyConfigError
        from marshal_ai.setup_guide import apply_settings

        try:
            apply_settings(args)
        except PolicyConfigError as exc:
            _cannot_run(" ".join(str(exc).split()))
    if args.command in ("map", "review", "export"):
        from marshal_ai.config import PolicyConfigError
        from marshal_ai.workflow import WorkflowError

        try:
            args.func(args)
        except (WorkflowError, PolicyConfigError, OSError) as exc:
            # Exit 2: the check did not run, which is not the same as finding something.
            print(_terminal_safe(" ".join(str(exc).split())), file=sys.stderr)
            raise SystemExit(2) from exc
        return
    args.func(args)


if __name__ == "__main__":
    main()
