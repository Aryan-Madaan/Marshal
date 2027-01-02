"""The map of what really happened, from the audit trail.

Only names are used: no arguments, no results, and no people's names.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Iterable

from marshal_ai.workflow.discovery.base import MapBuilder
from marshal_ai.workflow.model import MAX_EDGES, MAX_NODES, Edge, Node, Workflow

MAX_ENTRIES = 1_000_000
_ASKED = ("approved", "declined", "pending_approval", "deferred_to_host")


def _agent(principal: Any) -> str:
    """`support/chat-1` is a conversation of `support`."""
    return str(principal).split("/")[0]


def from_trail(entries: Iterable[Any]) -> Workflow:
    """What ran, from audit entries (objects or their dicts)."""
    out = MapBuilder("what happened")
    calls: dict[tuple[str, str, str], list[int]] = {}  # (agent, kind, name) -> [times, times a person was asked]
    chains: set[tuple[str, ...]] = set()
    runs: dict[str, str] = {}
    parents: set[tuple[str, str]] = set()
    for number, entry in enumerate(entries):
        if number >= MAX_ENTRIES:
            out.plain_note(f"Only the first {MAX_ENTRIES} entries of the trail were read.")
            break
        data = entry if isinstance(entry, dict) else entry.to_dict()
        kind = data.get("kind")
        if kind not in ("tool_call", "model_call"):
            continue
        agent = _agent(data.get("principal_id", ""))
        name = data.get("tool_name") if kind == "tool_call" else data.get("logical_name")
        if not isinstance(name, str) or not name or not agent:
            continue
        if len(calls) < MAX_EDGES:
            seen = calls.setdefault((agent, kind, name), [0, 0])
            seen[0] += 1
            seen[1] += data.get("outcome") in _ASKED
        if data.get("on_behalf_of"):
            chains.add((agent, *(_agent(x) for x in data["on_behalf_of"][:20])))
        if data.get("run_id"):
            runs[str(data["run_id"])] = agent
        if data.get("parent_run_id"):
            parents.add((str(data["parent_run_id"]), agent))

    edges: dict[tuple[str, str, str, str], None] = {}
    agents = {agent for agent, _, _ in calls}
    for (agent, kind, name), (times, asked) in calls.items():
        source = out.node("agent", agent, name=agent)
        target = out.node("tool" if kind == "tool_call" else "model", name, name=name)
        if not source or not target:
            continue
        if kind == "tool_call" and asked == times:
            person = out.node("person", f"approve:{target}", label="A person is asked first")
            edges[(source, person, "uses", "")] = None
            edges[(person, target, "uses", "")] = None
        else:
            edges[(source, target, "uses", "")] = None
    # Only another agent counts as a hand-over: the chain also holds people.
    handed = {(over, actor) for chain in chains for actor, over in zip(chain, chain[1:])}
    handed |= {(runs[parent], child) for parent, child in parents if parent in runs}
    for first, second in sorted(handed):
        if first != second and first in agents and second in agents:
            edges[(out.node("agent", first, name=first), out.node("agent", second, name=second), "hands_over", "")] = None
    out.plain_note("This map comes from the audit trail. It shows only what ran and was checked by Marshal.")
    return Workflow(out.name, tuple(Node(**d) for d in out.nodes.values()), tuple(Edge(*e) for e in edges),
                    notes=tuple(out.notes))


def merge_trail(code: Workflow, trail: Workflow) -> Workflow:
    """The code's map plus what only the trail saw, with notes on both
    differences. Things are matched by the names the rules use."""
    nodes = list(code.nodes)
    ids = {n.id for n in nodes}
    known = {(n.kind, n.name.casefold()): n.id for n in code.nodes if n.kind in ("agent", "tool", "model")}
    same: dict[str, str] = {}
    added: list[str] = []
    for node in trail.nodes:
        if found := known.get((node.kind, node.name.casefold())):
            same[node.id] = found
            continue
        new_id, number = node.id, 1
        while new_id in ids:
            number += 1
            new_id = f"{node.id}:{number}"
        if len(nodes) >= MAX_NODES:
            break
        ids.add(new_id)
        same[node.id] = new_id
        nodes.append(replace(node, id=new_id, label=f"{node.label} (only in the trail)"[:500]))
        if node.kind != "person":
            added.append(f"{node.kind} {node.name!r}")
    edges = list(code.edges)
    have = {(e.source, e.target) for e in edges}
    for edge in trail.edges:
        pair = (same.get(edge.source), same.get(edge.target))
        if all(pair) and pair not in have and len(edges) < MAX_EDGES:
            have.add(pair)  # type: ignore[arg-type]
            edges.append(replace(edge, source=pair[0], target=pair[1]))  # type: ignore[arg-type]
    ran = {(n.kind, n.name.casefold()) for n in trail.nodes}
    unseen = [f"{n.kind} {n.name!r}" for n in code.nodes
              if n.kind in ("agent", "tool", "model") and (n.kind, n.name.casefold()) not in ran]
    notes = list(code.notes)
    if added:
        notes.append(f"Seen in the trail but not found in the code: {', '.join(added)[:900]}")
    if unseen:
        notes.append(f"In the code but never seen in the trail: {', '.join(unseen)[:900]}")
    return replace(code, nodes=tuple(nodes), edges=tuple(edges), notes=tuple(notes))
