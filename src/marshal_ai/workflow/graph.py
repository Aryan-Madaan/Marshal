"""Walking a map. Loops are normal, so nothing here recurses."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Iterable, Optional

from marshal_ai.workflow.model import Edge, Node, Workflow

MAX_VISITS = 400_000
_RELAYS_ONLY_FORWARD = ("tool", "data", "model")


@dataclass(frozen=True)
class Call:
    """One way one agent reaches one tool or model."""

    agent: Optional[Node]
    target: Node
    path: tuple[Edge, ...]

    @property
    def agent_name(self) -> str:
        return self.agent.name if self.agent else "agent"


Parents = "dict[str, Optional[Edge]]"


class Graph:
    def __init__(self, workflow: Workflow) -> None:
        self.nodes = {n.id: n for n in workflow.nodes}
        self.out: dict[str, list[Edge]] = {n: [] for n in self.nodes}
        self.into: dict[str, list[Edge]] = {n: [] for n in self.nodes}
        for edge in workflow.edges:
            self.out[edge.source].append(edge)
            self.into[edge.target].append(edge)
        self.truncated = False
        self.calls = self._calls()

    def of_kind(self, *kinds: str) -> list[Node]:
        return [n for n in self.nodes.values() if n.kind in kinds]

    def _calls(self) -> list[Call]:
        """Each agent's own tools and models, including ones reached through
        plain steps and decisions after it."""
        calls: list[Call] = []
        visits = 0
        for agent in self.of_kind("agent"):
            seen = {agent.id}
            queue: deque[tuple[str, tuple[Edge, ...]]] = deque([(agent.id, ())])
            while queue:
                current, path = queue.popleft()
                for edge in self.out[current]:
                    node = self.nodes[edge.target]
                    if node.id in seen or node.kind in ("agent", "start", "end") or edge.kind == "hands_over":
                        continue
                    visits += 1
                    if visits > MAX_VISITS:
                        self.truncated = True
                        return calls
                    seen.add(node.id)
                    longer = (*path, edge)
                    if node.kind in ("tool", "model"):
                        calls.append(Call(agent, node, longer))
                    queue.append((node.id, longer))
        called = {c.target.id for c in calls}
        calls += [Call(None, n, ()) for n in self.of_kind("tool", "model") if n.id not in called]
        return calls

    def flow(self, sources: Iterable[str]) -> "dict[str, Optional[Edge]]":
        """Every step that what the `sources` read can reach, with the edge it
        came by. What a tool or data source returns goes back to whoever uses
        it; a sub-agent's answer goes back to its caller. A tool used by two
        agents doesn't pass one agent's data to the other."""
        parents: dict[str, Optional[Edge]] = {s: None for s in sources}
        starts = set(parents)
        queue = deque(parents)
        while queue:
            current = queue.popleft()
            kind = self.nodes[current].kind
            relay = kind in _RELAYS_ONLY_FORWARD
            steps = [(e, e.target) for e in self.out[current] if not relay or e.kind == "next"]
            if current in starts or not relay:
                steps += [(e, e.source) for e in self.into[current]
                          if e.kind == "uses" and (relay or kind == "agent")]
            for edge, following in steps:
                if following not in parents:
                    parents[following] = edge
                    queue.append(following)
        return parents

    def trace(self, parents: "dict[str, Optional[Edge]]", node_id: str) -> list[Edge]:
        path: list[Edge] = []
        current = node_id
        while (edge := parents[current]) is not None:
            path.append(edge)
            current = edge.source if edge.target == current else edge.target
        return path[::-1]

    def control(self, starts: Iterable[str], stop_at_people: bool) -> "dict[str, Optional[Edge]]":
        """Every step the program can get to from `starts`."""
        parents: dict[str, Optional[Edge]] = {
            s: None for s in starts if not (stop_at_people and self.nodes[s].kind == "person")}
        queue = deque(parents)
        while queue:
            for edge in self.out[queue.popleft()]:
                if edge.target in parents or (stop_at_people and self.nodes[edge.target].kind == "person"):
                    continue
                parents[edge.target] = edge
                queue.append(edge.target)
        return parents

    def without_a_person(self) -> "dict[str, Optional[Edge]]":
        """Steps reachable with nobody in between. Agents nothing leads to are
        entry points, and so is anything no entry leads to at all."""
        entries = [n.id for n in self.nodes.values()
                   if n.kind == "start" or (n.kind == "agent" and not self.into[n.id])]
        anyhow = self.control(entries, stop_at_people=False)
        entries += [n.id for n in self.of_kind("agent") if n.id not in anyhow]
        return self.control(entries, stop_at_people=True)

    def loops(self, skip: Iterable[str] = ()) -> list[list[str]]:
        """Groups of steps that can come back to themselves (Tarjan)."""
        skipped = set(skip)
        index: dict[str, int] = {}
        low: dict[str, int] = {}
        stack: list[str] = []
        on_stack: set[str] = set()
        found: list[list[str]] = []
        for root in self.nodes:
            if root in index or root in skipped:
                continue
            work = [(root, iter(self.out[root]))]
            index[root] = low[root] = len(index)
            stack.append(root)
            on_stack.add(root)
            while work:
                current, edges = work[-1]
                for edge in edges:
                    following = edge.target
                    if following in skipped:
                        continue
                    if following not in index:
                        index[following] = low[following] = len(index)
                        stack.append(following)
                        on_stack.add(following)
                        work.append((following, iter(self.out[following])))
                        break
                    if following in on_stack:
                        low[current] = min(low[current], index[following])
                else:
                    work.pop()
                    if work:
                        low[work[-1][0]] = min(low[work[-1][0]], low[current])
                    if low[current] == index[current]:
                        members = []
                        while True:
                            members.append(stack.pop())
                            on_stack.discard(members[-1])
                            if members[-1] == current:
                                break
                        if len(members) > 1 or any(e.target == current for e in self.out[current]):
                            found.append(members[::-1])
        return found
