"""What every exporter works from."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from typing import Any, Optional

from marshal_ai.starter import TRAITS, starter_policy
from marshal_ai.workflow.graph import Graph
from marshal_ai.workflow.model import Node, Workflow, WorkflowError
from marshal_ai.workflow.rules import documents, tool_tier


@dataclass
class Export:
    workflow: Workflow
    given: Optional[dict[str, Any]]  # the rules, if there were any
    files: dict[str, str]

    @cached_property
    def tools(self) -> dict[str, list[str]]:
        """`{tool name: traits}` for every tool in the map."""
        found: dict[str, set[str]] = {}
        for node in self.workflow.nodes:
            if node.kind == "tool":
                found.setdefault(node.name, set()).update(node.traits or ("unsure",))
        out = {}
        for name, traits in found.items():
            if "unsure" in traits:
                out[name] = ["unsure"]
            else:
                out[name] = [t for t in TRAITS if t in traits] or ["none"]
        return out

    @cached_property
    def agents(self) -> list[str]:
        return list(dict.fromkeys(n.name for n in self.workflow.nodes if n.kind == "agent"))

    @cached_property
    def starter_text(self) -> str:
        if not self.tools:
            raise WorkflowError("there are no rules and the map has no tools, so there is nothing to write rules from")
        try:
            return starter_policy(self.tools)
        except ValueError as exc:
            raise WorkflowError(str(exc)) from exc

    @cached_property
    def rules(self) -> dict[str, Any]:
        if self.given is not None:
            return self.given
        import yaml  # only to read back what `starter_policy` wrote

        return yaml.safe_load(self.starter_text)

    @cached_property
    def tiers(self) -> dict[str, str]:
        """The risk tier the code must pass for each tool: the same one the
        review judged with."""
        nodes: dict[str, Node] = {}
        for node in self.workflow.nodes:
            if node.kind == "tool" and (node.name not in nodes or node.tier):
                nodes[node.name] = node
        return {name: tool_tier(node, self.rules) for name, node in nodes.items()}

    @cached_property
    def received(self) -> set[str]:
        """Agents that other agents pass work to."""
        graph = Graph(self.workflow)
        return {graph.nodes[e.target].name for e in self.workflow.edges
                if graph.nodes[e.source].kind == "agent" and graph.nodes[e.target].kind == "agent"}

    @cached_property
    def surfaces(self) -> set[str]:
        return {key for _, doc in documents(self.rules) for key in ("tool_policy", "model_policy") if key in doc}


class Exporter:
    target = ""

    def export(self, data: Export) -> dict[str, str]:
        raise NotImplementedError
