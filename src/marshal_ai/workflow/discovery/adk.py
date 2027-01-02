"""Google Agent Development Kit."""

from __future__ import annotations

from typing import Any

from marshal_ai.workflow.discovery.base import MapBuilder, Reader, SourceFile, argument, kw, last

_WORKFLOWS = ("SequentialAgent", "ParallelAgent", "LoopAgent")


class AdkReader(Reader):
    framework = "adk"

    def __init__(self) -> None:
        self._flows: list[tuple[str, str, list[Any]]] = []  # (node id, kind, members)

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        if not source.uses("google.adk"):
            return
        out.functions(source)
        for found in source.calls:
            call = found.call
            kind = last(call.func)
            if not source.origin(call.func).startswith("google.adk"):
                continue
            name = source.text_of(argument(call, 0, "name")) or found.target or "agent"
            children, complete = source.items(kw(call, "sub_agents"))
            if kind in ("Agent", "LlmAgent"):
                node = out.agent(source, found, name, tools=kw(call, "tools"), model=kw(call, "model"))
            elif kind in _WORKFLOWS:
                node = out.node("decision", f"adk:{name}", label=f"{name} ({kind})", name=name,
                                source=f"{source.rel}:{call.lineno}", max_turns=source.number_of(kw(call, "max_iterations")))
                out.bind(source.rel, found.target, node)
            else:
                continue
            if not node:
                continue
            members = [m for m in (out.ref(source, c, "agent") for c in children) if m]
            if not complete:
                out.note(source.rel, call.lineno, f"some sub-agents of {name!r} are chosen when the program runs")
            if kind in _WORKFLOWS:
                self._flows.append((node, kind, members))
            else:
                for member in members:
                    out.link(node, member, "hands_over")

    def finish(self, out: MapBuilder) -> None:
        flows = {node: (kind, [out._resolve(m) for m in members]) for node, kind, members in self._flows}

        def exits(node: str, depth: int = 0) -> list[str]:
            """Where the flow is when a workflow agent is done."""
            if node not in flows or depth > 20 or not flows[node][1]:
                return [node]
            kind, members = flows[node]
            chosen = members if kind == "ParallelAgent" else members[-1:]
            return [x for m in chosen for x in exits(m, depth + 1)][:200]

        for node, (kind, members) in flows.items():
            members = [m for m in members if m]
            if not members:
                continue
            if kind == "ParallelAgent":
                for member in members:
                    out.link(node, member, "next", "at the same time")
            else:
                out.link(node, members[0])
                for before, after in zip(members, members[1:]):
                    for end in exits(before):
                        out.link(end, after)
                if kind == "LoopAgent":
                    for end in exits(members[-1]):
                        out.link(end, members[0], "next", "again")
                    if limit := out.nodes[node].get("max_turns"):
                        for member in members:
                            out.nodes[member]["max_turns"] = limit
            out.group(out.nodes[node]["label"], [node, *members])
