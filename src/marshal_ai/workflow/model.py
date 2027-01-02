"""The workflow map: what an agent system does. Rules live in policy files.

A map is data from strangers (a scanned project, a browser, another tool), so
it is checked strictly and its text is only ever treated as text.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from marshal_ai.config import _no_alias_loader
from marshal_ai.starter import TRAITS

VERSION = 1
NODE_KINDS = ("start", "end", "agent", "tool", "model", "data", "person", "decision")
EDGE_KINDS = ("next", "uses", "hands_over")
TRAIT_WORDS = (*TRAITS, "none", "unsure")
MAX_NODES = 2_000
MAX_EDGES = 10_000
MAX_GROUPS = 2_000
MAX_NOTES = 2_000
MAX_MAP_BYTES = 5_000_000
# No '>' so "from->to" names an edge without doubt.
_ID = re.compile(r"[A-Za-z0-9_.:/-]{1,128}")
_NODE_TEXT = ("agent", "tool", "model", "tier", "source")


class WorkflowError(ValueError):
    """A map, a change or an export request that can't be used."""


@dataclass(frozen=True)
class Node:
    id: str
    kind: str
    label: str = ""
    agent: Optional[str] = None  # the name the rules know this agent by
    tool: Optional[str] = None
    model: Optional[str] = None
    traits: tuple[str, ...] = ()
    tier: Optional[str] = None  # the risk tier the code passes, when it isn't the usual one
    max_turns: Optional[int] = None  # the code stops a loop through this step after so many turns
    source: Optional[str] = None  # "file:line"
    x: Optional[float] = None
    y: Optional[float] = None

    @property
    def name(self) -> str:
        """What the rules are asked about."""
        return {"agent": self.agent, "tool": self.tool, "model": self.model}.get(self.kind) or self.id

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "kind": self.kind, "label": self.label}
        for key in ("agent", "tool", "model", "tier", "max_turns", "source", "x", "y"):
            if getattr(self, key) is not None:
                out[key] = getattr(self, key)
        if self.traits:
            out["traits"] = list(self.traits)
        return out


@dataclass(frozen=True)
class Edge:
    source: str  # written "from"
    target: str  # written "to"
    kind: str = "next"
    label: str = ""

    @property
    def key(self) -> str:
        return f"{self.source}->{self.target}"

    def to_dict(self) -> dict[str, Any]:
        out = {"from": self.source, "to": self.target, "kind": self.kind}
        if self.label:
            out["label"] = self.label
        return out


@dataclass(frozen=True)
class Group:
    id: str
    label: str = ""
    nodes: tuple[str, ...] = ()
    parent: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "label": self.label, "nodes": list(self.nodes)}
        if self.parent is not None:
            out["parent"] = self.parent
        return out


@dataclass(frozen=True)
class Workflow:
    name: str = "agents"
    nodes: tuple[Node, ...] = ()
    edges: tuple[Edge, ...] = ()
    groups: tuple[Group, ...] = ()
    notes: tuple[str, ...] = field(default=())
    frameworks: tuple[str, ...] = ()  # what the code is built with, when it could be told

    def node(self, node_id: str) -> Node:
        found = next((n for n in self.nodes if n.id == node_id), None)
        if found is None:
            raise WorkflowError(f"there is no step {node_id!r}")
        return found

    def to_dict(self) -> dict[str, Any]:
        out = {
            "version": VERSION, "name": self.name,
            "nodes": [n.to_dict() for n in self.nodes], "edges": [e.to_dict() for e in self.edges],
            "groups": [g.to_dict() for g in self.groups], "notes": list(self.notes),
        }
        if self.frameworks:
            out["frameworks"] = list(self.frameworks)
        return out


def _keys(value: Any, where: str, needed: tuple[str, ...], optional: tuple[str, ...]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise WorkflowError(f"{where}: must be a set of named values")
    if missing := [k for k in needed if k not in value]:
        raise WorkflowError(f"{where}: missing {', '.join(missing)}")
    if unknown := sorted(str(k) for k in value if k not in needed and k not in optional):
        raise WorkflowError(f"{where}: unknown key(s) {', '.join(unknown)[:200]}")
    return value


def _list(value: Any, where: str, most: int) -> list[Any]:
    if not isinstance(value, (list, tuple)):
        raise WorkflowError(f"{where}: must be a list")
    if len(value) > most:
        raise WorkflowError(f"{where}: {len(value)} entries; at most {most}")
    return list(value)


def _text(value: Any, where: str, longest: int = 500, one_line: bool = False, empty: bool = True) -> str:
    if (not isinstance(value, str) or len(value) > longest or (not empty and not value.strip())
            or any("\ud800" <= c <= "\udfff" for c in value) or (one_line and not value.isprintable())):
        raise WorkflowError(f"{where}: must be {'one line of ' if one_line else ''}text, at most {longest} characters")
    return value


def _id(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise WorkflowError(f"{where}: an id is 1 to 128 letters, digits or _ . : / -")
    return value


def _node(raw: Any, where: str) -> Node:
    data = _keys(raw, where, ("id", "kind"), ("label", "traits", "x", "y", "max_turns", *_NODE_TEXT))
    kind = data["kind"]
    if kind not in NODE_KINDS:
        raise WorkflowError(f"{where}.kind: must be one of {', '.join(NODE_KINDS)}")
    fields: dict[str, Any] = {"id": _id(data["id"], f"{where}.id"), "kind": kind}
    fields["label"] = _text(data.get("label", ""), f"{where}.label")
    for key in _NODE_TEXT:
        if data.get(key) is not None:
            fields[key] = _text(data[key], f"{where}.{key}", 200 if key != "source" else 500, True, False)
    traits = _list(data.get("traits", []), f"{where}.traits", len(TRAIT_WORDS))
    if any(t not in TRAIT_WORDS for t in traits):
        raise WorkflowError(f"{where}.traits: use {', '.join(TRAIT_WORDS)}")
    if len(traits) > 1 and {"none", "unsure"} & set(traits):
        raise WorkflowError(f"{where}.traits: 'none' and 'unsure' stand alone")
    fields["traits"] = tuple(dict.fromkeys(traits))
    turns = data.get("max_turns")
    if turns is not None:
        if type(turns) is not int or not 0 < turns <= 1_000_000:
            raise WorkflowError(f"{where}.max_turns: must be a whole number from 1 to 1000000")
        fields["max_turns"] = turns
    for key in ("x", "y"):
        value = data.get(key)
        if value is not None:
            if type(value) not in (int, float) or not math.isfinite(value) or abs(value) > 1e9:
                raise WorkflowError(f"{where}.{key}: must be a number")
            fields[key] = value
    return Node(**fields)


def _unique(ids: list[str], what: str) -> set[str]:
    seen: set[str] = set()
    for value in ids:
        if value in seen:
            raise WorkflowError(f"{what}: the id {value!r} is used twice")
        seen.add(value)
    return seen


def _from_dict(raw: Any) -> Workflow:
    data = _keys(raw, "map", ("version", "nodes"), ("name", "edges", "groups", "notes", "frameworks"))
    if type(data["version"]) is not int or data["version"] != VERSION:
        raise WorkflowError(f"map.version: only version {VERSION} is supported")
    nodes = [_node(n, f"nodes[{i}]") for i, n in enumerate(_list(data["nodes"], "nodes", MAX_NODES))]
    ids = _unique([n.id for n in nodes], "nodes")
    edges = []
    for i, item in enumerate(_list(data.get("edges", []), "edges", MAX_EDGES)):
        where = f"edges[{i}]"
        edge = _keys(item, where, ("from", "to"), ("kind", "label"))
        kind = edge.get("kind", "next")
        if kind not in EDGE_KINDS:
            raise WorkflowError(f"{where}.kind: must be one of {', '.join(EDGE_KINDS)}")
        for end in ("from", "to"):
            if _id(edge[end], f"{where}.{end}") not in ids:
                raise WorkflowError(f"{where}.{end}: there is no step {edge[end]!r}")
        edges.append(Edge(edge["from"], edge["to"], kind, _text(edge.get("label", ""), f"{where}.label")))
    groups = []
    for i, item in enumerate(_list(data.get("groups", []), "groups", MAX_GROUPS)):
        where = f"groups[{i}]"
        group = _keys(item, where, ("id",), ("label", "nodes", "parent"))
        members = _list(group.get("nodes", []), f"{where}.nodes", MAX_NODES)
        if any(not isinstance(m, str) or m not in ids for m in members):
            raise WorkflowError(f"{where}.nodes: every entry must be the id of a step")
        parent = group.get("parent")
        groups.append(Group(_id(group["id"], f"{where}.id"), _text(group.get("label", ""), f"{where}.label"),
                            tuple(members), None if parent is None else _id(parent, f"{where}.parent")))
    group_ids = _unique([g.id for g in groups], "groups")
    parents = {g.id: g.parent for g in groups}
    settled: set[str] = set()
    for group in groups:
        seen: set[str] = set()
        current: Optional[str] = group.id
        while current is not None and current not in settled:
            if current in seen or current not in group_ids:
                raise WorkflowError(f"groups: the parents of {group.id!r} go in a circle or don't exist")
            seen.add(current)
            current = parents[current]
        settled |= seen
    notes = [_text(n, f"notes[{i}]", 1000) for i, n in enumerate(_list(data.get("notes", []), "notes", MAX_NOTES))]
    frameworks = [_text(f, f"frameworks[{i}]", 50, True, False)
                  for i, f in enumerate(_list(data.get("frameworks", []), "frameworks", 20))]
    return Workflow(_text(data.get("name", "agents"), "map.name", 200), tuple(nodes), tuple(edges), tuple(groups),
                    tuple(notes), tuple(frameworks))


def _read(path: Path) -> Any:
    try:
        if not path.is_file():
            raise WorkflowError(f"{path}: no such file")
        with path.open("rb") as handle:
            data = handle.read(MAX_MAP_BYTES + 1)
        if len(data) > MAX_MAP_BYTES:
            raise WorkflowError(f"{path}: over the {MAX_MAP_BYTES}-byte limit")
        text = data.decode("utf-8-sig")
        if path.suffix.lower() == ".json":
            return json.loads(text)
        if path.suffix.lower() in (".yaml", ".yml"):
            try:
                import yaml
            except ImportError as exc:
                raise WorkflowError('reading YAML needs: pip install "marshal-ai[config]"') from exc
            try:
                return yaml.load(text, Loader=_no_alias_loader(yaml))  # noqa: S506 - a SafeLoader subclass
            except yaml.YAMLError as exc:
                raise WorkflowError(f"{path}: invalid YAML: {exc}") from exc
    except (OSError, ValueError, RecursionError) as exc:
        if isinstance(exc, WorkflowError):
            raise
        raise WorkflowError(f"{path}: could not be read: {exc}") from exc
    raise WorkflowError(f"{path}: a map is a .json, .yaml or .yml file")


def load_workflow(source: "str | Path | dict[str, Any] | Workflow") -> Workflow:
    """A checked map from a file or a dict. Raises `WorkflowError`."""
    if isinstance(source, Workflow):
        source = source.to_dict()
    elif isinstance(source, (str, Path)):
        source = _read(Path(source))
    return _from_dict(source)
