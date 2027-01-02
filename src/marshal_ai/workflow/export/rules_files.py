"""The rules as files: `policies.yaml`, one file per layer, and `marshal.yaml`.

Written with our own few lines of YAML, so no library is needed and every
string is quoted.
"""

from __future__ import annotations

import re
from typing import Any

from marshal_ai.starter import _quote, _scalar
from marshal_ai.workflow.export.base import Export, Exporter

_PLAIN_KEY = re.compile(r"[a-z_][a-z0-9_]*")
_WORDS = frozenset({"y", "n", "yes", "no", "on", "off", "true", "false", "null"})
_HEADER = "# Written by `marshal-ai export`. Comments from earlier files are not kept.\n"


def _value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, dict):
        return "{}"
    if isinstance(value, list):
        return "[]"
    return _scalar(value)


def _lines(value: Any, indent: int) -> list[str]:
    pad = " " * indent
    out: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            name = key if isinstance(key, str) and _PLAIN_KEY.fullmatch(key) and key not in _WORDS else _quote(str(key))
            if isinstance(item, (dict, list)) and item:
                out += [f"{pad}{name}:", *_lines(item, indent + 2)]
            else:
                out.append(f"{pad}{name}: {_value(item)}")
    else:
        for item in value:
            if isinstance(item, (dict, list)) and item:
                first, *rest = _lines(item, indent + 2)
                out += [f"{pad}- {first[indent + 2:]}", *rest]
            else:
                out.append(f"{pad}- {_value(item)}")
    return out


def to_yaml(value: dict[str, Any], header: str = _HEADER) -> str:
    return header + "\n".join(_lines(value, 0)) + "\n"


def _file_name(layer: str, wanted: "str | None", taken: set[str]) -> str:
    safe = wanted if wanted and re.fullmatch(r"(?:[\w-][\w.-]*/)*[\w-][\w.-]*\.(?:yaml|yml|json)", wanted) else None
    base = safe or (re.sub(r"[^A-Za-z0-9_-]+", "-", layer).strip("-").lower()[:60] or "layer") + ".yaml"
    name, number = base, 1
    while name.lower() in taken:
        number += 1
        stem, _, suffix = base.rpartition(".")
        name = f"{stem}-{number}.{suffix}"
    taken.add(name.lower())
    return name


def policy_files(data: Export) -> dict[str, str]:
    if data.given is None:
        return {"policies.yaml": data.starter_text}
    rules = data.rules
    if "layers" not in rules:
        return {"policies.yaml": to_yaml(rules)}
    files: dict[str, str] = {}
    taken = {"policies.yaml", "marshal.yaml", "service.yaml"}
    layers = []
    for layer in rules["layers"]:
        name = _file_name(layer["name"], data.files.get(layer["name"]), taken)
        files[name] = to_yaml(layer["policy"])
        rest = {k: v for k, v in layer.items() if k not in ("policy", "name", "file")}
        layers.append({"name": layer["name"], "file": name, **rest})
    return {"policies.yaml": to_yaml({**rules, "layers": layers}), **files}


class RulesExporter(Exporter):
    target = "rules"

    def export(self, data: Export) -> dict[str, str]:
        settings: dict[str, Any] = {"version": 1, "policy": "policies.yaml", "trails": {"app": "audit.db"}}
        if data.tools:
            settings["tools"] = data.tools
        return {**policy_files(data), "marshal.yaml": to_yaml(settings)}
