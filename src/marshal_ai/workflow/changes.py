"""Small, typed edits to rules. Every one but `add_exception` can only make
them stricter, by how it is built: it adds a check on top of what is there."""

from __future__ import annotations

import copy
import itertools
import math
from typing import Any, Callable

from marshal_ai.workflow.model import WorkflowError
from marshal_ai.workflow.rules import documents, read_rules

Rules = "dict[str, Any]"
_LIMIT_NAME = "workflow_limit"


def _text(change: dict[str, Any], key: str) -> str:
    value = change.get(key)
    if not isinstance(value, str) or not value.strip() or not value.isprintable() or len(value) > 500:
        raise WorkflowError(f"change.{key}: must be a line of text")
    return value


def _number(change: dict[str, Any], key: str, whole: bool = False) -> float:
    value = change.get(key)
    kinds = (int,) if whole else (int, float)
    if type(value) not in kinds or not math.isfinite(value) or value <= 0:
        raise WorkflowError(f"change.{key}: must be a {'whole ' if whole else ''}number above 0")
    return value


def _targets(rules: dict[str, Any], change: dict[str, Any], surface: str) -> list[dict[str, Any]]:
    """The rule sets to add to: the named layer, else every one that already
    has rules of this kind, so no call changes from refused to allowed."""
    layer = change.get("layer")
    every = documents(rules)
    if layer is not None:
        every = [(name, doc) for name, doc in every if name == layer]
        if not every:
            raise WorkflowError(f"change.layer: there is no layer {layer!r}")
    found = [doc for _, doc in every if surface in doc]
    if not found and any(surface in doc for _, doc in documents(rules)):
        raise WorkflowError(f"change.layer: layer {layer!r} has no {surface.replace('_', ' ')}; name one that has")
    return found


def _tool_targets(rules: dict[str, Any], change: dict[str, Any]) -> list[dict[str, Any]]:
    found = _targets(rules, change, "tool_policy")
    if found:
        return found
    # No rules about tools anywhere: start as strict as "ask a person".
    docs = documents(rules)
    layer = change.get("layer")
    chosen = next((doc for name, doc in docs if name == layer), None)
    if chosen is None:
        unscoped = [x["policy"] for x in rules.get("layers", ()) if "applies_to" not in x]
        chosen = unscoped[0] if unscoped else docs[0][1]
    chosen["tool_policy"] = {"base": {"type": "risk_tier", "tiers": {}, "default": "require_approval"}}
    return [chosen]


def _per_tool(outcome: str) -> Callable[[dict[str, Any], dict[str, Any]], None]:
    def apply(rules: dict[str, Any], change: dict[str, Any]) -> None:
        tool = _text(change, "tool")
        for document in _tool_targets(rules, change):
            wrappers = document["tool_policy"].setdefault("wrappers", [])
            wrapper = next((w for w in wrappers if w.get("type") == "per_tool"), None)
            if wrapper is None:
                wrapper = {"type": "per_tool"}
                wrappers.append(wrapper)
            names = wrapper.setdefault(outcome, [])
            if tool not in names:
                names.append(tool)
    return apply


def _limit_calls(rules: dict[str, Any], change: dict[str, Any]) -> None:
    calls, window = int(_number(change, "max_calls", whole=True)), _number(change, "window_seconds")
    for document in _tool_targets(rules, change):
        wrappers = document["tool_policy"].setdefault("wrappers", [])
        old = next((w for w in wrappers if w.get("type") == "rate_limit" and w.get("name") == _LIMIT_NAME), None)
        if old is None:
            wrappers.append({"type": "rate_limit", "max_calls": calls, "window_seconds": window, "name": _LIMIT_NAME})
        else:
            old["max_calls"] = min(old["max_calls"], calls)
            old["window_seconds"] = max(old["window_seconds"], window)


def _add_model_allowlist(rules: dict[str, Any], change: dict[str, Any]) -> None:
    model = _text(change, "model")
    if any("model_policy" in doc for _, doc in documents(rules)):
        raise WorkflowError("the rules already list allowed models; edit that list instead")
    layer = change.get("layer")
    chosen = next((doc for name, doc in documents(rules) if layer is None or name == layer), None)
    if chosen is None:
        raise WorkflowError(f"change.layer: there is no layer {layer!r}")
    if layer is None and "layers" in rules:
        chosen = next((x["policy"] for x in rules["layers"] if "applies_to" not in x), chosen)
    chosen["model_policy"] = {"base": {"type": "allowlist", "routes": {model: [{"model": model}]}}}


def _add_budget(rules: dict[str, Any], change: dict[str, Any]) -> None:
    model = _text(change, "model")
    prices = [_number(change, "input_per_million") / 1000, _number(change, "output_per_million") / 1000]
    found = _targets(rules, change, "model_policy")
    if not found:
        raise WorkflowError("add a list of allowed models first")
    for document in found:
        wrappers = document["model_policy"].setdefault("wrappers", [])
        # Two limits with one name are refused when limits are kept in a shared store.
        taken = {w.get("name") for w in wrappers}
        name = next(n for n in (f"workflow_budget_{i}" for i in itertools.count(1)) if n not in taken)
        wrappers.append(
            {"type": "budget", "name": name, "pricing": {model: prices}, "limit_usd": _number(change, "limit_usd"),
             "period": "day", "enforce_estimates": True})


def _add_exception(rules: dict[str, Any], change: dict[str, Any]) -> None:
    if "layers" not in rules:
        raise WorkflowError("exceptions need rules split into layers; see docs/guides/layers.md")
    item = {key: _text(change, key)
            for key in ("id", "layer", "agent", "tool", "outcome", "approved_by", "reason", "expires")}
    rules.setdefault("exceptions", []).append(item)


def _remove_exception(rules: dict[str, Any], change: dict[str, Any]) -> None:
    wanted = _text(change, "id")
    kept = [x for x in rules.get("exceptions", []) if x.get("id") != wanted]
    if len(kept) == len(rules.get("exceptions", [])):
        raise WorkflowError(f"there is no exception {wanted!r}")
    rules["exceptions"] = kept


# kind -> (the keys it takes besides "kind", how to make it)
_CHANGES: "dict[str, tuple[frozenset[str], Callable[[dict[str, Any], dict[str, Any]], None]]]" = {
    "require_approval": (frozenset({"tool", "layer"}), _per_tool("require_approval")),
    "block_tool": (frozenset({"tool", "layer"}), _per_tool("deny")),
    "limit_calls": (frozenset({"max_calls", "window_seconds", "layer"}), _limit_calls),
    "add_model_allowlist": (frozenset({"model", "layer"}), _add_model_allowlist),
    "add_budget": (frozenset({"model", "input_per_million", "output_per_million", "limit_usd", "layer"}),
                   _add_budget),
    "add_exception": (frozenset({"id", "layer", "agent", "tool", "outcome", "approved_by", "reason", "expires"}),
                      _add_exception),
    "remove_exception": (frozenset({"id"}), _remove_exception),
}


def apply_change(rules: "dict[str, Any] | None", change: dict[str, Any]) -> dict[str, Any]:
    """A new rules dict with the change made; `rules` is not modified. The
    result loads with `load_policies`, or `WorkflowError` is raised."""
    if not isinstance(change, dict) or change.get("kind") not in _CHANGES:
        raise WorkflowError(f"change.kind: must be one of {', '.join(_CHANGES)}")
    keys, make = _CHANGES[change["kind"]]
    if unknown := sorted(str(k) for k in set(change) - keys - {"kind"}):
        raise WorkflowError(f"change: unknown key(s) {', '.join(unknown)}")
    new = {"version": 1} if rules is None else copy.deepcopy(read_rules(rules))
    make(new, change)
    return read_rules(new)
