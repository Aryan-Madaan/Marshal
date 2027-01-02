"""Read a project's agent structure without importing or running any of it.

Each framework is one small `Reader` in a registry: add yours with
`register_reader`. The folder is treated as hostile: it is walked by the
scanner's walker, and every file is only read and parsed.
"""

from __future__ import annotations

import ast
import warnings
from pathlib import Path

from marshal_ai import scan
from marshal_ai.config import PolicyConfigError
from marshal_ai.setup_guide import SETTINGS_NAMES, load_settings
from marshal_ai.workflow.discovery.adk import AdkReader
from marshal_ai.workflow.discovery.base import MapBuilder, Reader, SourceFile
from marshal_ai.workflow.discovery.crewai import CrewAIReader
from marshal_ai.workflow.discovery.langgraph import LangGraphReader
from marshal_ai.workflow.discovery.llamaindex import LlamaIndexReader
from marshal_ai.workflow.discovery.mcp_config import McpConfigReader
from marshal_ai.workflow.discovery.microsoft import AgentFrameworkReader, AutoGenReader
from marshal_ai.workflow.discovery.openai_agents import OpenAIAgentsReader
from marshal_ai.workflow.discovery.plain import PlainReader
from marshal_ai.workflow.discovery.pydantic_ai import PydanticAIReader
from marshal_ai.workflow.model import Workflow, WorkflowError

MAX_PARSED_BYTES = 40_000_000
_SCRIPTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")

# PlainReader goes last: it only claims what no framework did.
_READERS: list[type[Reader]] = [
    LangGraphReader, OpenAIAgentsReader, CrewAIReader, AdkReader, AgentFrameworkReader, AutoGenReader,
    PydanticAIReader, LlamaIndexReader, McpConfigReader, PlainReader,
]


def register_reader(reader: type[Reader]) -> None:
    """Add a reader: a `Reader` subclass, made anew for each `discover`."""
    if not (isinstance(reader, type) and issubclass(reader, Reader)):
        raise TypeError("a reader is a subclass of Reader")
    if reader not in _READERS:
        _READERS.insert(len(_READERS) - 1, reader)


def _parse(text: str) -> ast.Module:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text)


def _declared(root: Path, out: MapBuilder) -> None:
    """What the project's `marshal.yaml` says each tool does beats a guess from its name."""
    for name in SETTINGS_NAMES:
        path = root / name
        if not path.is_file() or path.is_symlink():
            continue
        try:
            tools = load_settings(str(path))["tools"]
        except (PolicyConfigError, OSError, RecursionError):
            out.note(name, 0, "could not be used, so what each tool does was guessed")
            return
        for node in out.nodes.values():
            if node["kind"] == "tool" and node["tool"] in tools:
                node["traits"] = tuple(tools[node["tool"]]) or ("unsure",)
        return


def discover(folder: "str | Path") -> Workflow:
    """The map of the project in `folder`. Nothing in it is imported or run."""
    root = Path(folder).resolve()
    if not root.is_dir():
        raise WorkflowError(f"{folder}: not a folder")
    walker = scan._Scan(root)
    out = MapBuilder(root.name or "agents")
    readers = [cls() for cls in _READERS]
    scripts = parsed = 0
    for rel, real in walker.walk():
        parts = rel.lower().split("/")
        if parts[-1].startswith(("test_", "conftest")) or {"tests", "test"} & set(parts[:-1]):
            continue
        if parts[-1].endswith(_SCRIPTS) and not parts[-1].endswith(".d.ts"):
            scripts += 1
        wanted = [r for r in readers if r.wants(rel)]
        if not wanted:
            continue
        text = walker.read(rel, real, scan.MAX_TEXT_BYTES)
        if text is None:
            out.note(rel, 0, "was not read (too large, not text, or not readable)")
            continue
        parsed += len(text)
        if parsed > MAX_PARSED_BYTES:
            out.note(rel, 0, "and the files after it were not read: the project is too large")
            break
        try:
            source = SourceFile(rel, text, _parse(text) if rel.endswith(".py") else None)
            for reader in wanted:
                before = len(out.nodes)
                reader.read(source, out)
                if reader.framework and len(out.nodes) > before:
                    out.frameworks[reader.framework] = None
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            out.note(rel, 0, "could not be parsed, so nothing in it is on the map")
    for reader in readers:
        reader.finish(out)
    _declared(root, out)
    for reason, files in sorted(walker.unread.items()):
        if code := [f for f in files if f.endswith(".py")]:
            out.note(code[0], 0, f"{len(code)} Python file(s) not read: {reason}")
    if walker.skipped_dirs:
        out.plain_note(f"Folders not read: {', '.join(sorted(walker.skipped_dirs))}")
    if scripts:
        out.plain_note(f"{scripts} TypeScript or JavaScript file(s) were not read. Agents written there are missing.")
    return out.build()


__all__ = ["MapBuilder", "Reader", "SourceFile", "discover", "register_reader"]
