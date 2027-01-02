"""Rules and starter code from a map.

Every name in a map is untrusted. It is only ever written as a quoted string in
the language of the file, never in a comment, a file name or a command.
Register another target with `register_exporter`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from marshal_ai.workflow.export.base import Export, Exporter
from marshal_ai.workflow.export.ci import CIExporter
from marshal_ai.workflow.export.clients import GoExporter, TypeScriptExporter
from marshal_ai.workflow.export.python import PythonExporter
from marshal_ai.workflow.export.rules_files import RulesExporter
from marshal_ai.workflow.model import Workflow, WorkflowError, load_workflow
from marshal_ai.workflow.rules import layer_files, read_rules

_EXPORTERS: dict[str, type[Exporter]] = {
    e.target: e for e in (RulesExporter, PythonExporter, TypeScriptExporter, GoExporter, CIExporter)
}


def register_exporter(exporter: type[Exporter]) -> None:
    """Add a target: an `Exporter` subclass with its own `target` name."""
    if not (isinstance(exporter, type) and issubclass(exporter, Exporter) and exporter.target):
        raise TypeError("an exporter is a subclass of Exporter with a target name")
    if exporter.target in _EXPORTERS:
        raise ValueError(f"there is already an exporter for {exporter.target!r}")
    _EXPORTERS[exporter.target] = exporter


def targets() -> list[str]:
    return sorted(_EXPORTERS)


def export(workflow: "Workflow | dict[str, Any]", rules: "str | Path | dict[str, Any] | None", target: str,
           *, files: "dict[str, str] | None" = None) -> dict[str, str]:
    """`{file name: text}` for a target. With no rules, a careful starting set
    is written from what the map says each tool does. `files` keeps the names
    of layer files (`layer_files(path)`)."""
    if target not in _EXPORTERS:
        raise WorkflowError(f"unknown export {target!r}; use {', '.join(targets())}")
    if files is None and isinstance(rules, (str, Path)):
        files = layer_files(rules)
    loaded = None if rules is None else read_rules(rules)
    return _EXPORTERS[target]().export(Export(load_workflow(workflow), loaded, files or {}))


__all__ = ["Export", "Exporter", "export", "register_exporter", "targets"]
