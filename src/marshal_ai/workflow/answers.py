"""Which layers of rules apply to each call in a map, and what they say."""

from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Iterable, Optional

from marshal_ai.layers import _expiry, _is_agent
from marshal_ai.workflow.graph import Call, Graph
from marshal_ai.workflow.model import Workflow
from marshal_ai.workflow.rules import SEVERITY, Judge, tool_tier


def exceptions_for(judge: Judge, agent: str, tool: str) -> list[dict[str, Any]]:
    now = time.time()
    return [{**x, "active": _expiry(x["expires"], "expires") > now}
            for x in (judge.rules or {}).get("exceptions", []) if x["tool"] == tool and _is_agent(agent, x["agent"])]


def answers(workflow: Workflow, rules: "str | Path | dict[str, Any] | None", *, attributes: Iterable[str] = (),
            jurisdiction: Optional[str] = None) -> dict[str, dict[str, Any]]:
    """What the rules say for each call. An agent using a tool or model is keyed
    `"from->to"`; a tool or model reached as a step of the flow, by its id.
    Without a `jurisdiction` the most permissive place is shown."""
    judge = Judge(rules)
    attributes = tuple(attributes)
    found: dict[str, dict[str, Any]] = {}
    for call in Graph(workflow).calls:
        key, entry = _entry(judge, call, attributes, jurisdiction)
        old = found.get(key)
        if old is None:
            found[key] = entry
        elif SEVERITY[entry["outcome"]] < SEVERITY[old["outcome"]]:
            found[key] = {**entry, "also": [old["agent"], *old.get("also", [])]}
        else:
            old.setdefault("also", []).append(entry["agent"])
    return found


def _entry(judge: Judge, call: Call, attributes: tuple[str, ...],
           jurisdiction: Optional[str]) -> tuple[str, dict[str, Any]]:
    node, agent = call.target, call.agent_name
    direct = len(call.path) == 1 and call.path[0].kind == "uses"
    key = call.path[0].key if direct else node.id
    if node.kind == "model":
        answer = judge.model(agent, node.name, attributes, jurisdiction)
    else:
        answer = judge.tool(agent, node, attributes, jurisdiction)
    entry: dict[str, Any] = {
        "from": call.path[-1].source if call.path else None, "to": node.id, "agent": agent, node.kind: node.name,
        "outcome": answer.outcome, "reason": answer.reason, "jurisdiction": answer.jurisdiction,
        "layers": [asdict(x) for x in answer.layers],
    }
    if node.kind == "tool":
        entry["tier"] = tool_tier(node, judge.rules)
        entry["exceptions"] = exceptions_for(judge, agent, node.name)
    if judge.not_judged:
        entry["not_judged"] = judge.not_judged
    return key, entry
