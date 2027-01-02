"""JSON Schemas for policy files and `marshal.yaml`, so that editors and AI
coding tools can complete and check them:

    marshal-ai schema > policy.schema.json
    marshal-ai schema settings > marshal.schema.json

and as the first line of the YAML file:

    # yaml-language-server: $schema=./policy.schema.json

A schema is a help, not a check: `load_policies` stays the judge. It checks
things a schema can't, such as that an `ai_act` wrapper has its section.

`tests/test_schema.py` reads the real builders and fails when a type or a
parameter is missing here.
"""

from __future__ import annotations

from typing import Any

from marshal_ai import ai_act, data_protection
from marshal_ai.config import _REGISTRY
from marshal_ai.models.policies import _PERIOD_FORMATS
from marshal_ai.sensitive import DEFAULT_DETECTORS
from marshal_ai.setup_guide import _LEVELS
from marshal_ai.starter import TRAITS

__all__ = ["policy_schema", "settings_schema"]

Schema = dict[str, Any]

_STRING: Schema = {"type": "string"}
_BOOL: Schema = {"type": "boolean"}
_INT: Schema = {"type": "integer"}
_NUMBER: Schema = {"type": "number"}
_STRINGS: Schema = {"type": "array", "items": _STRING}


def _enum(*values: Any) -> Schema:
    return {"enum": list(values)}


def _map(values: Schema) -> Schema:
    return {"type": "object", "additionalProperties": values}


def _list(items: Schema) -> Schema:
    return {"type": "array", "items": items}


def _object(properties: "dict[str, Schema]", required: "tuple[str, ...]" = (), about: str = "") -> Schema:
    schema: Schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    if about:
        schema["description"] = about
    return schema


_OUTCOME = _enum("allow", "require_approval", "deny")
_ALLOW_DENY = _enum("allow", "deny")
_HELD_OR_DENIED = _enum("deny", "require_approval")
_NAME = {"type": "string", "description": "Needed when two limits of one type share a state store."}
_LABELS = _STRINGS

# One rule type: (what it does, {parameter: schema}, required parameters).
_Type = tuple[str, "dict[str, Schema]", "tuple[str, ...]"]


def _redaction(key: str) -> Schema:
    return _list(_object({key: _STRING, "requires_attribute": _STRING, "replacement": _STRING},
                         (key, "requires_attribute")))


_WINDOW: "dict[str, Schema]" = {"window_seconds": _NUMBER}
_SECTION: "dict[str, _Type]" = {
    "data_protection": ("GDPR or DPDP checks from the top-level data_protection section.", {}, ()),
    "ai_act": ("EU AI Act checks from the top-level ai_act section.", {}, ()),
}

_TYPES: "dict[str, dict[str, dict[str, _Type]]]" = {
    "retrieval": {
        "base": {
            "attribute": ("A document lists who may see it.", {"default": _ALLOW_DENY, "acl_field": _STRING}, ()),
            "group": ("A document belongs to one group.", {"default": _ALLOW_DENY, "group_field": _STRING}, ()),
            "allow_all": ("Every document.", {}, ()),
        },
        "wrapper": {
            "redacting": ("Hide fields from people without an attribute.",
                          {"rules": _redaction("field")}, ("rules",)),
            "sensitive_data": ("Blank out secrets and personal data.", {}, ()),
            "delegated": ("The person the agent works for must be allowed too. Put it last.", {}, ()),
            "flow_labels": ("Remember what a conversation has read.",
                            {"labels_field": _STRING, "default_labels": _LABELS}, ()),
            "data_protection": _SECTION["data_protection"],
        },
    },
    "tool": {
        "base": {
            "risk_tier": ("An outcome for each risk tier the code passes.",
                          {"tiers": _map(_OUTCOME), "default": _OUTCOME}, ("tiers",)),
            "allow_all": ("Every tool. Use only under other checks.", {}, ()),
        },
        "wrapper": {
            "redacting": ("Hide arguments from the record for people without an attribute.",
                          {"rules": _redaction("name")}, ("rules",)),
            "rate_limit": ("At most max_calls in window_seconds.",
                           {"max_calls": _INT, **_WINDOW, "name": _NAME}, ("max_calls", "window_seconds")),
            "runaway_agent": ("Stop a loop of identical or failing calls.",
                              {"identical_call_threshold": _INT, **_WINDOW, "failed_call_threshold": _INT,
                               "name": _NAME}, ("identical_call_threshold", "window_seconds")),
            "per_tool": ("Ask a person for, or refuse, tools by name.",
                         {"require_approval": _STRINGS, "deny": _STRINGS}, ()),
            "jurisdictional_risk_tier": ("Other outcomes in some countries.",
                                         {"overrides_by_jurisdiction": _map(_map(_OUTCOME))},
                                         ("overrides_by_jurisdiction",)),
            "sensitive_data": ("Refuse secrets in arguments, and blank them in results.",
                               {"block_detectors": _list(_enum(*sorted(d.name for d in DEFAULT_DETECTORS))),
                                "scan_results": _enum(True, False, "credentials")}, ()),
            "result_size": ("Withhold a huge result.", {"max_chars": _INT}, ("max_chars",)),
            "egress": ("Only these websites may appear in arguments.",
                       {"allowed_hosts": _STRINGS, "on_violation": _HELD_OR_DENIED}, ("allowed_hosts",)),
            "lethal_trifecta": ("Private data, outsiders' text and sending out don't mix without approval.",
                                {"tool_capabilities": _map(_LABELS), "default_capabilities": _LABELS,
                                 "on_violation": _HELD_OR_DENIED}, ()),
            "circuit_breaker": ("Pause a tool that keeps failing.",
                                {"failure_threshold": _INT, **_WINDOW, "name": _NAME},
                                ("failure_threshold", "window_seconds")),
            **_SECTION,
        },
    },
    "model": {
        "base": {
            "allowlist": ("The models each logical name may use.",
                          {"routes": _map(_list(_object({"model": _STRING, "requires_attribute": _STRING},
                                                        ("model",))))}, ("routes",)),
            "allow_all": ("Every model. Use only under other checks.", {}, ()),
        },
        "wrapper": {
            "budget": ("Stop at limit_usd. Prices are USD per 1,000 tokens, [input, output].",
                       {"pricing": _map({"type": "array", "items": _NUMBER, "minItems": 2, "maxItems": 2}),
                        "limit_usd": _NUMBER, "enforce_estimates": _BOOL,
                        "period": _enum(*_PERIOD_FORMATS, None), "name": _NAME}, ("pricing", "limit_usd")),
            "residency": ("Where data may go, by jurisdiction.",
                          {"allowed_by_jurisdiction": _map(_map(_STRING))}, ("allowed_by_jurisdiction",)),
            "retention": ("How long each deployment keeps data.",
                          {"deployment_retention_days": _map(_INT)}, ("deployment_retention_days",)),
            "circuit_breaker": ("Fall back from a model that keeps failing.",
                                {"failure_threshold": _INT, **_WINDOW, "name": _NAME},
                                ("failure_threshold", "window_seconds")),
            "rate_limit": ("At most max_calls in window_seconds.",
                           {"max_calls": _INT, **_WINDOW, "name": _NAME}, ("max_calls", "window_seconds")),
            "runaway": ("Stop the same prompt asked again and again.",
                        {"identical_call_threshold": _INT, **_WINDOW, "name": _NAME},
                        ("identical_call_threshold", "window_seconds")),
            **_SECTION,
        },
    },
}


def _step(type_name: str, spec: _Type) -> Schema:
    about, properties, required = spec
    return _object({"type": {"const": type_name}, **properties}, ("type", *required), about)


def _surface(surface: str) -> Schema:
    steps = {role: [_step(name, spec) for name, spec in _TYPES[surface][role].items()] for role in ("base", "wrapper")}
    # Types your own code registered: only their names are known.
    for (where, name), entry in _REGISTRY.items():
        if where == surface and name not in _TYPES[surface][entry.role]:
            steps[entry.role].append({"type": "object", "required": ["type"], "properties": {"type": {"const": name}}})
    return _object({"base": {"anyOf": steps["base"]}, "wrappers": _list({"anyOf": steps["wrapper"]})}, ("base",))


def _data_protection() -> Schema:
    purpose = _object({
        "basis": _enum(*sorted(set().union(*(law.bases for law in data_protection._LAWS.values())))),
        "categories": _STRINGS, "special_condition": _STRING, "assessment": _STRING,
        "criminal_data_law": _STRING, "child_exemption": _enum(*data_protection._CHILD_EXEMPTIONS),
    }, ("basis", "categories"))
    recipient = _object({"country": _STRING, "mechanism": _STRING}, ("country",))
    return _object({
        "law": _enum(*data_protection._LAWS), "purposes": _map(purpose), "recipients": _map(recipient),
        "adequate_countries": _STRINGS, "restricted_countries": _STRINGS, "home_countries": _STRINGS,
        "localised_categories": _STRINGS, "extra_categories": _STRINGS, "decision_tools": _STRINGS,
        "show_arguments": _BOOL,
    }, ("law", "purposes"), "Data-protection rules. See docs/laws/README.md.")


def _ai_act() -> Schema:
    use = _object({
        "name": _STRING, "agents": _STRINGS, "purpose": _STRING, "role": _enum(*ai_act._ROLES),
        "risk": _enum(*ai_act._RISKS), "classified_by": _STRING, "annex_iii": _enum(*sorted(ai_act.ANNEX_III)),
        "annex_i": _STRING, "article_6_3": _enum("a", "b", "c", "d"), "practice": _enum(*sorted(ai_act.PRACTICES)),
        "profiles_people": _BOOL,
        "overseers": _list(_object({"name": _STRING, "competence": _STRING}, ("name", "competence"))),
        "log_retention_days": _INT, "decision_tools": _STRINGS,
        "notices": _map(_list(_enum(*ai_act.NOTICES))),
        "records": _object({key: _STRING for key in sorted(ai_act._RECORDS)}),
    }, ("name", "agents", "purpose", "role", "risk", "classified_by"))
    return _object({"uses": _list(use)}, ("uses",), "Declared AI uses. See docs/laws/eu-ai-act.md.")


def _layer() -> Schema:
    names = {"type": "array", "items": _STRING, "minItems": 1}
    scope = _object({kind: names for kind in ("agents", "attributes", "tools", "jurisdictions")},
                    about="Leave applies_to out for a layer that applies to everyone.")
    scope["minProperties"] = 1
    layer = _object({
        "name": _STRING,
        "file": {"type": "string", "description": "A policy file in this folder or below it."},
        "policy": {"$ref": "#/definitions/rules"},
        "applies_to": scope,
        "exceptions_allowed": _BOOL,
    }, ("name",))
    layer["oneOf"] = [{"required": ["file"]}, {"required": ["policy"]}]
    return layer


_VERSION: Schema = {"const": 1}


def policy_schema() -> Schema:
    """The schema of a policy file: either rules of its own, or `layers`."""
    rules = {
        "version": _VERSION,
        "retrieval_policy": _surface("retrieval"),
        "tool_policy": _surface("tool"),
        "model_policy": _surface("model"),
        "data_protection": _data_protection(),
        "ai_act": _ai_act(),
    }
    exception = _object({
        "id": _STRING, "layer": _STRING, "agent": _STRING, "tool": _STRING,
        "outcome": _enum("allow", "require_approval"), "approved_by": _STRING, "reason": _STRING,
        "expires": {"type": "string", "description": "A day like 2027-01-31, or a time with its offset."},
    }, ("id", "layer", "agent", "tool", "outcome", "approved_by", "reason", "expires"),
        "Loosens a rule. A person decides and approves this, never an AI tool.")
    schema = _object({
        **rules,
        "layers": {"type": "array", "items": _layer(), "minItems": 1},
        "exceptions": _list(exception),
    })
    schema.update({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": "Marshal policy file",
        "definitions": {"rules": _object({k: {"$ref": f"#/properties/{k}"} for k in rules})},
        # A file holds layers, or rules of its own, never both.
        "if": {"required": ["layers"]},
        "then": {"not": {"anyOf": [{"required": [k]} for k in rules if k != "version"]}},
        "else": {"not": {"required": ["exceptions"]}},
    })
    return schema


def settings_schema() -> Schema:
    """The schema of `marshal.yaml`."""
    level = _enum(*_LEVELS, False)  # YAML 1.1 reads a bare `off` as false
    schema = _object({
        "version": _VERSION,
        "policy": {"type": "string", "description": "The rules file, in this folder."},
        "trails": {**_map(_STRING), "description": "Name, then file. load_project needs one called app."},
        "quarantine": {"type": "string", "description": "The database of stopped agents."},
        "alerts": _STRING,
        "contain": level,
        "never_contain": _list({"type": "string", "pattern": "^agent:"}),
        "window_seconds": {"type": "number", "exclusiveMinimum": 0},
        "scan_fail_on": level,
        "tools": {**_map(_list(_enum(*TRAITS, "none", "unsure"))),
                  "description": "What each tool does. A person decides this."},
    })
    schema.update({"$schema": "http://json-schema.org/draft-07/schema#", "title": "Marshal settings (marshal.yaml)"})
    return schema
