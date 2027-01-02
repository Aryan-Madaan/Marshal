"""The guardrails the builder offers on top of `marshal_ai.workflow.apply_change`:
limit websites, hide secrets, and "only for one country, team, agent or tool".

All of them only make rules stricter. A `scope` puts the guardrail in its own
layer whose base allows everything, and layers combine to the strictest
answer, so the new layer can add a check and never remove one.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Callable

from marshal_ai.starter import _check_host
from marshal_ai.workflow import WorkflowError, apply_change, read_rules
from marshal_ai.workflow.rules import documents

_SCOPES = ("agents", "attributes", "jurisdictions", "tools")
_MODEL_KINDS = ("add_budget", "add_model_allowlist")


def _names(value: Any, what: str) -> list[str]:
    if not isinstance(value, list) or not all(
            isinstance(v, str) and v.strip() and v.isprintable() and len(v) <= 200 for v in value):
        raise WorkflowError(f"{what}: must be a list of names")
    return list(dict.fromkeys(v.strip() for v in value))


def _tool_documents(rules: dict[str, Any], layer: Any) -> list[dict[str, Any]]:
    found = [doc for name, doc in documents(rules) if "tool_policy" in doc and (layer is None or name == layer)]
    if not found:
        raise WorkflowError("there are no rules about tools to add this to; add \"ask a person\" to a tool first")
    return found


def _limit_websites(rules: dict[str, Any], change: dict[str, Any]) -> None:
    hosts = _names(change.get("hosts", []), "change.hosts")
    try:
        hosts = [_check_host(h) for h in hosts]
    except ValueError as exc:
        raise WorkflowError(str(exc)) from exc
    for doc in _tool_documents(rules, change.get("layer")):
        doc["tool_policy"].setdefault("wrappers", []).append(
            {"type": "egress", "allowed_hosts": hosts, "on_violation": "deny"})


def _hide_secrets(rules: dict[str, Any], change: dict[str, Any]) -> None:
    for doc in _tool_documents(rules, change.get("layer")):
        wrappers = doc["tool_policy"].setdefault("wrappers", [])
        found = next((w for w in wrappers if w.get("type") == "sensitive_data"), None)
        if found is None:
            wrappers.append({"type": "sensitive_data", "scan_results": "credentials"})
        elif not found.get("scan_results"):
            found["scan_results"] = "credentials"


_OWN: "dict[str, tuple[frozenset[str], Callable[[dict[str, Any], dict[str, Any]], None]]]" = {
    "limit_websites": (frozenset({"hosts", "layer"}), _limit_websites),
    "hide_secrets": (frozenset({"layer"}), _hide_secrets),
}


def _baseline() -> dict[str, Any]:
    """What the engine also starts from: a tool with no rule asks a person."""
    return {"version": 1, "tool_policy": {"base": {"type": "risk_tier", "tiers": {}, "default": "require_approval"}}}


def _scoped_layer(rules: dict[str, Any], scope: Any, surface: str) -> "tuple[dict[str, Any], str]":
    """The rules split into layers, with one for exactly this scope. Returns its name."""
    if not isinstance(scope, dict) or not scope or set(scope) - set(_SCOPES):
        raise WorkflowError(f"change.scope: name any of {', '.join(_SCOPES)}")
    wanted = {key: sorted(_names(value, f"change.scope.{key}")) for key, value in scope.items()}
    if not all(wanted.values()):
        raise WorkflowError("change.scope: say which one")
    if "layers" not in rules:
        flat = {k: v for k, v in rules.items()}
        if not set(flat) - {"version"}:
            flat = _baseline()
        rules = {"version": 1, "layers": [{"name": "everyone", "policy": flat}]}
    # Without rules of this kind for everyone, the calls outside the new layer would have no layer at all
    # and be refused. Give everyone the starting point first.
    everyone = [x for x in rules["layers"] if not x.get("applies_to")]
    if everyone and not any(surface in x["policy"] for x in everyone):
        everyone[0]["policy"][surface] = (_baseline()[surface] if surface == "tool_policy"
                                          else {"base": {"type": "allow_all"}})
    for layer in rules["layers"]:
        scoped = {k: sorted(v) for k, v in (layer.get("applies_to") or {}).items()}
        if scoped == wanted and surface in layer["policy"]:
            return rules, layer["name"]
    words = "-".join(v for key in _SCOPES for v in wanted.get(key, []))
    base = "only-" + (re.sub(r"[^A-Za-z0-9]+", "-", words).strip("-").lower()[:40] or "some")
    taken = {x["name"] for x in rules["layers"]}
    name, n = base, 2
    while name in taken:
        name, n = f"{base}-{n}", n + 1
    rules["layers"].append({"name": name, "applies_to": wanted,
                            "policy": {"version": 1, surface: {"base": {"type": "allow_all"}}}})
    return rules, name


def change_rules(rules: "dict[str, Any] | None", change: dict[str, Any]) -> dict[str, Any]:
    """`apply_change`, plus the kinds above and an optional `scope`."""
    if not isinstance(change, dict):
        raise WorkflowError("the change is not readable")
    change = dict(change)
    kind = change.get("kind")
    new = copy.deepcopy(rules) if rules else None
    if "scope" in change:
        scope = change.pop("scope")
        if kind in ("add_exception", "remove_exception") or change.get("layer") is not None:
            raise WorkflowError("change.scope: can't be used with that change")
        surface = "model_policy" if kind in _MODEL_KINDS else "tool_policy"
        new, change["layer"] = _scoped_layer(new or {"version": 1}, scope, surface)
    if kind not in _OWN:
        return apply_change(new, change)
    keys, make = _OWN[kind]
    if unknown := sorted(str(k) for k in set(change) - keys - {"kind"}):
        raise WorkflowError(f"change: unknown key(s) {', '.join(unknown)}")
    new = read_rules(new) if new else _baseline()
    make(new, change)
    return read_rules(new)
