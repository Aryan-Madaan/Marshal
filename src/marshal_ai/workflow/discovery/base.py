"""What every reader shares: a parsed file, and the map being built.

Readers add nodes as they find them and link them by name; names are resolved
once every file has been read, so the order of files doesn't matter.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any, Iterator, Optional

from marshal_ai import scan
from marshal_ai.setup_guide import guess_traits
from marshal_ai.workflow.model import MAX_EDGES, MAX_GROUPS, MAX_NODES, MAX_NOTES, Edge, Group, Node, Workflow

_MAX_NESTING = 8
# Tools the providers run themselves.
HOSTED = {
    "WebSearchTool": ("web_search", ("reads_outside", "sends_out")),
    "FileSearchTool": ("file_search", ("reads_private",)),
    "CodeInterpreterTool": ("code_interpreter", ("unsure",)),
    "ComputerTool": ("computer_use", ("unsure",)),
    "ShellTool": ("shell", ("unsure",)),
    "LocalShellTool": ("shell", ("unsure",)),
    "ApplyPatchTool": ("apply_patch", ("changes_things",)),
    "ImageGenerationTool": ("image_generation", ("none",)),
    "HostedMCPTool": ("hosted_mcp", ("unsure",)),
    "google_search": ("google_search", ("reads_outside", "sends_out")),
}
_TOOL_WRAPPERS = frozenset({"FunctionTool", "Tool", "StructuredTool", "from_function", "from_defaults",
                            "function_tool", "tool", "ai_function", "LongRunningFunctionTool"})
_AGENT_WRAPPERS = frozenset({"handoff", "AgentTool", "Handoff", "agent_tool"})
_RUNS = frozenset({"run", "run_sync", "run_streamed", "invoke", "ainvoke", "kickoff", "kickoff_async", "run_async"})


def dotted(node: Optional[ast.AST]) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([node.id, *parts[::-1]])


def last(node: Optional[ast.AST]) -> str:
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def kw(call: ast.Call, *names: str) -> Optional[ast.expr]:
    return next((k.value for k in call.keywords if k.arg in names), None)


def argument(call: ast.Call, index: int, *names: str) -> Optional[ast.expr]:
    found = kw(call, *names)
    if found is None and len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        return call.args[index]
    return found


def is_true(node: Optional[ast.expr]) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


@dataclass(frozen=True)
class Found:
    """A call, the name its result was given, and where it is."""

    call: ast.Call
    target: Optional[str]
    function: Optional[str]  # the function or method it is written in
    class_name: Optional[str]


class SourceFile:
    def __init__(self, rel: str, text: str, tree: Optional[ast.Module]) -> None:
        self.rel = rel
        self.text = text
        self.tree = tree
        self.imports: dict[str, str] = {}
        self.assigned: dict[str, ast.expr] = {}
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        self.calls: list[Found] = []
        if tree is not None:
            self._index(tree)

    def _index(self, tree: ast.Module) -> None:
        targets: dict[int, str] = {}
        stack: list[tuple[ast.AST, Optional[str], Optional[str]]] = [(tree, None, None)]
        while stack:
            node, function, class_name = stack.pop()
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.imports[alias.asname or alias.name.split(".")[0]] = (
                        alias.name if alias.asname else alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    self.imports[alias.asname or alias.name] = f"{node.module or ''}.{alias.name}"
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions.setdefault(node.name, node)
                function = node.name
            elif isinstance(node, ast.ClassDef):
                class_name = node.name
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    if name := last(target):
                        self.assigned[name] = node.value
                        targets[id(node.value)] = name
            elif isinstance(node, ast.Call):
                self.calls.append(Found(node, targets.get(id(node)), function, class_name))
            # Reversed, so that calls come out in the order they are written.
            stack.extend((child, function, class_name) for child in reversed(list(ast.iter_child_nodes(node))))

    def uses(self, *modules: str) -> bool:
        return any(v == m or v.startswith(m + ".") for v in self.imports.values() for m in modules)

    def origin(self, node: Optional[ast.AST]) -> str:
        """The full name of what `node` refers to, following the imports."""
        name = dotted(node)
        if not name:
            return ""
        head, _, rest = name.partition(".")
        head = self.imports.get(head, head)
        return f"{head}.{rest}" if rest else head

    def text_of(self, node: Optional[ast.AST], depth: int = 0) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.assigned and depth < _MAX_NESTING:
            return self.text_of(self.assigned[node.id], depth + 1)
        return None

    def number_of(self, node: Optional[ast.AST]) -> Optional[int]:
        if isinstance(node, ast.Name):
            node = self.assigned.get(node.id)
        return node.value if isinstance(node, ast.Constant) and type(node.value) is int and node.value > 0 else None

    def items(self, node: Optional[ast.AST], depth: int = 0) -> tuple[list[ast.expr], bool]:
        """The entries of a list written in the code, and whether that is all of them."""
        if node is None:
            return [], True
        if depth > _MAX_NESTING:
            return [], False
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            found: list[ast.expr] = []
            complete = True
            for element in node.elts:
                if isinstance(element, ast.Starred):
                    more, ok = self.items(element.value, depth + 1)
                    found += more
                    complete &= ok
                else:
                    found.append(element)
            return found, complete
        if isinstance(node, ast.Name) and node.id in self.assigned:
            return self.items(self.assigned[node.id], depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, a = self.items(node.left, depth + 1)
            right, b = self.items(node.right, depth + 1)
            return left + right, a and b
        return [], False

    def model_of(self, node: Optional[ast.AST], depth: int = 0) -> Optional[str]:
        if node is None or depth > _MAX_NESTING:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else None
        if isinstance(node, ast.Name):
            return self.model_of(self.assigned.get(node.id), depth + 1)
        if isinstance(node, ast.Call):
            named = kw(node, "model", "model_name", "model_id", "deployment_name", "model_deployment_name")
            return self.model_of(named if named is not None else node.args[0] if node.args else None, depth + 1)
        return None


@dataclass(frozen=True)
class Ref:
    """A name used in one file, to be looked up when all files are read."""

    rel: str
    name: str
    want: str = ""  # "tool" | "agent" | ""
    line: int = 0


class MapBuilder:
    def __init__(self, name: str) -> None:
        self.name = self.clean(name)
        self.nodes: dict[str, dict[str, Any]] = {}
        self.notes: dict[str, None] = {}
        self.groups: list[tuple[str, list[Any]]] = []
        self._keys: dict[tuple[str, str], str] = {}
        self._symbols: dict[tuple[str, str], str] = {}
        self._global: dict[str, dict[str, None]] = {}
        self._links: list[tuple[Any, Any, str, str]] = []
        self._functions: dict[str, dict[str, tuple[SourceFile, Any]]] = {}
        self._assigned: dict[tuple[str, str], tuple[SourceFile, ast.expr]] = {}
        self._runs: list[tuple[str, str, str]] = []  # (tool id, file, name the function runs)
        self.gated: set[str] = set()  # tools the framework asks a person about
        self.frameworks: dict[str, None] = {}

    # -- adding -------------------------------------------------------------

    @staticmethod
    def clean(text: str, longest: int = 200) -> str:
        text = scan._clean(text)
        return "".join(c if c.isprintable() else " " for c in text)[:longest].strip() or "unnamed"

    def plain_note(self, text: str) -> None:
        if len(self.notes) < MAX_NOTES - 1:
            self.notes.setdefault(self.clean(text, 900))
        else:
            self.notes.setdefault("There were more notes than are shown.")

    def note(self, rel: str, line: int, text: str) -> None:
        self.plain_note(f"{rel}{f':{line}' if line else ''}: {text}")

    def node(self, kind: str, key: str, *, label: str = "", name: str = "", source: str = "",
             traits: Optional[tuple[str, ...]] = None, max_turns: Optional[int] = None) -> str:
        """The id of the node of this kind known by `key`, made if new."""
        if found := self._keys.get((kind, key)):
            if max_turns and not self.nodes[found].get("max_turns"):
                self.nodes[found]["max_turns"] = max_turns
            return found
        if len(self.nodes) >= MAX_NODES:
            self.plain_note(f"More than {MAX_NODES} steps: the rest are not on the map.")
            return ""
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", name or key)[:80].strip("_") or "step"
        node_id, number = f"{kind}:{slug}", 1
        while node_id in self.nodes:
            number += 1
            node_id = f"{kind}:{slug}:{number}"
        data: dict[str, Any] = {"id": node_id, "kind": kind, "label": self.clean(label or name or key)}
        if kind in ("agent", "tool", "model"):
            data[kind] = self.clean(name or key)
        if kind == "tool":
            data["traits"] = tuple(traits if traits is not None else guess_traits(data["tool"]))
        elif traits:
            data["traits"] = tuple(traits)
        if source:
            data["source"] = self.clean(source, 500)
        if max_turns:
            data["max_turns"] = max_turns
        self.nodes[node_id] = data
        self._keys[(kind, key)] = node_id
        return node_id

    def bind(self, rel: str, symbol: Optional[str], node_id: str) -> None:
        if symbol and node_id:
            self._symbols[(rel, symbol)] = node_id
            self._global.setdefault(symbol, {})[node_id] = None

    def bound(self, rel: str, symbol: str) -> Optional[str]:
        if found := self._symbols.get((rel, symbol)):
            return found
        everywhere = self._global.get(symbol, {})
        return next(iter(everywhere)) if len(everywhere) == 1 else None

    def link(self, source: Any, target: Any, kind: str = "next", label: str = "") -> None:
        """An edge between two node ids or `Ref`s."""
        if source and target and len(self._links) < MAX_EDGES:
            self._links.append((source, target, kind, self.clean(label) if label else ""))

    def group(self, label: str, members: list[Any]) -> None:
        if len(self.groups) < MAX_GROUPS:
            self.groups.append((self.clean(label), members))

    def model(self, source: SourceFile, agent: str, expr: Optional[ast.AST], line: int) -> None:
        if expr is None:
            return
        if name := source.model_of(expr):
            self.link(agent, self.node("model", name, source=f"{source.rel}:{line}"), "uses")
        else:
            self.note(source.rel, line, f"the model of {self.nodes[agent]['label']!r} is chosen when the program runs")

    def agent(self, source: SourceFile, found: Found, name: str, *, symbol: Optional[str] = None,
              tools: Optional[ast.AST] = None, model: Optional[ast.AST] = None, max_turns: Optional[int] = None) -> str:
        """An agent, with its tools and model."""
        line = found.call.lineno
        node = self.node("agent", name, source=f"{source.rel}:{line}", max_turns=max_turns)
        if not node:
            return ""
        self.bind(source.rel, symbol or found.target, node)
        self.tools(source, node, tools, line)
        self.model(source, node, model, line)
        return node

    def tools(self, source: SourceFile, agent: str, expr: Optional[ast.AST], line: int) -> None:
        elements, complete = source.items(expr)
        for element in elements:
            if isinstance(element, ast.Call) and last(element.func) in ("handoff", "Handoff", "create_handoff_tool"):
                target = self.ref(source, element, "agent")
                if target:
                    self.link(agent, target, "hands_over")
            elif target := self.ref(source, element, "tool"):
                self.link(agent, target, "uses")
            else:
                self.note(source.rel, element.lineno, f"a tool of {self.nodes[agent]['label']!r} could not be read")
        if not complete:
            self.note(source.rel, line, f"the tool list of {self.nodes[agent]['label']!r} is built when the program "
                                        "runs, so some of its tools may be missing")

    def tool(self, source: SourceFile, name: str, line: int, traits: Optional[tuple[str, ...]] = None,
             symbol: Optional[str] = None) -> str:
        node = self.node("tool", name, source=f"{source.rel}:{line}", traits=traits)
        self.bind(source.rel, symbol, node)
        return node

    def ref(self, source: SourceFile, node: ast.AST, want: str, depth: int = 0) -> Any:
        """What one entry of a tool or handoff list stands for: a `Ref`, a node id, or None."""
        line = getattr(node, "lineno", 0)
        if depth > _MAX_NESTING:
            return None
        if isinstance(node, (ast.Name, ast.Attribute)):
            if last(node) in HOSTED:
                name, traits = HOSTED[last(node)]
                return self.tool(source, name, line, traits)
            return Ref(source.rel, last(node), want, line)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return Ref(source.rel, node.value, want, line)
        if isinstance(node, ast.Dict):
            entries = {source.text_of(k): v for k, v in zip(node.keys, node.values) if k is not None}
            if "function" in entries:
                return self.ref(source, entries["function"], want, depth + 1)
            if name := source.text_of(entries.get("name")):
                return self.tool(source, name, line)
            kind = source.text_of(entries.get("type")) or ""
            if kind.startswith(("web_search", "web_fetch")):
                return self.tool(source, kind.rstrip("_0123456789"), line, ("reads_outside", "sends_out"))
            return self.tool(source, kind, line) if kind else None
        if not isinstance(node, ast.Call):
            return None
        function = last(node.func)
        if function == "as_tool" and isinstance(node.func, ast.Attribute):
            return Ref(source.rel, last(node.func.value), "agent", line)
        if function in HOSTED:
            name, traits = HOSTED[function]
            return self.tool(source, name, line, traits)
        if function == "create_handoff_tool":
            if name := source.text_of(kw(node, "agent_name")):
                return Ref(source.rel, name, "agent", line)
            return None
        if function in _AGENT_WRAPPERS:
            inner = argument(node, 0, "agent", "target")
            return None if inner is None else self.ref(source, inner, "agent", depth + 1)
        if function in _TOOL_WRAPPERS:
            given = source.text_of(kw(node, "name", "name_override", "tool_name"))
            inner = argument(node, 0, "func", "fn", "async_fn", "coroutine", "function")
            if is_true(kw(node, "needs_approval", "requires_approval", "require_confirmation")) or \
                    source.text_of(kw(node, "approval_mode")) == "always_require":
                gate = self.ref(source, inner, want, depth + 1) if inner is not None else None
                self.gated.add(given or (gate.name if isinstance(gate, Ref) else ""))
            if given:
                return self.tool(source, given, line)
            return None if inner is None else self.ref(source, inner, want, depth + 1)
        if want == "tool" and function and function[:1].isupper():
            return self.tool(source, function, line)
        return None

    def functions(self, source: SourceFile) -> None:
        for name, function in source.functions.items():
            self._functions.setdefault(name, {})[source.rel] = (source, function)
        for name, value in source.assigned.items():
            if isinstance(value, (ast.Call, ast.Name)):
                self._assigned[(source.rel, name)] = (source, value)

    def function(self, rel: str, name: str) -> Optional[tuple[SourceFile, Any]]:
        found = self._functions.get(name, {})
        if rel in found:
            return found[rel]
        return next(iter(found.values())) if len(found) == 1 else None

    def runs_inside(self, node_id: str, source: SourceFile, function: ast.AST) -> None:
        """Remember the agents a tool's own code runs, so delegation shows."""
        for inner in ast.walk(function):
            if isinstance(inner, ast.Call) and last(inner.func) in _RUNS:
                receiver = inner.func.value if isinstance(inner.func, ast.Attribute) else None
                # `Runner.run(agent, ...)` names the agent first; `agent.run(...)` is the agent.
                if last(receiver) == "Runner" and inner.args:
                    receiver = inner.args[0]
                if (name := last(receiver)) and len(self._runs) < MAX_EDGES:
                    self._runs.append((node_id, source.rel, name))

    # -- finishing ------------------------------------------------------------

    def _resolve(self, ref: Any, depth: int = 0) -> str:
        if isinstance(ref, str):
            return ref
        found = self.bound(ref.rel, ref.name)
        # `send = mail` and `search = FunctionTool.from_defaults(fn=find)` name something else.
        source, value = self._assigned.get((ref.rel, ref.name), (None, None))
        if found is None and source is not None and depth < _MAX_NESTING:
            other: Any = None
            if isinstance(value, ast.Name) and value.id != ref.name:
                other = Ref(ref.rel, value.id, ref.want, ref.line)
            elif isinstance(value, ast.Call) and last(value.func) in _TOOL_WRAPPERS:
                other = self.ref(source, value, ref.want)
            if other and (found := self._resolve(other, depth + 1) or None):
                self.bind(ref.rel, ref.name, found)
        if found is None:
            found = next((self._keys[(k, ref.name)] for k in ("agent", "tool") if (k, ref.name) in self._keys
                          and ref.want in ("", k)), None)
        if found is None and ref.want == "tool":
            # Kept even when unreadable: leaving a tool off would hide what the agent can do.
            if function := self.function(ref.rel, ref.name):
                source, body = function
                found = self.tool(source, ref.name, body.lineno, symbol=ref.name)
                self.runs_inside(found, source, body)
            else:
                made_by = last(value.func) if isinstance(value, ast.Call) else ""
                found = self.node("tool", ref.name, label=f"{ref.name} ({made_by})" if made_by else ref.name,
                                  source=f"{ref.rel}:{ref.line}")
                self.note(ref.rel, ref.line, f"the tool {ref.name!r} is a ready-made {made_by}: check what it does"
                          if made_by else f"the tool {ref.name!r} is defined outside what was read")
        if found is None:
            self.note(ref.rel, ref.line, f"{ref.name!r} could not be followed")
        return found or ""

    def _resolved(self) -> Iterator[tuple[str, str, str, str]]:
        for source, target, kind, label in self._links:
            a, b = self._resolve(source), self._resolve(target)
            if not a or not b:
                continue
            yield a, b, kind, label

    def build(self) -> Workflow:
        edges: dict[tuple[str, str, str, str], None] = dict.fromkeys(self._resolved())
        users: dict[str, list[str]] = {}
        for source, target, kind, _ in edges:
            if kind == "uses":
                users.setdefault(target, []).append(source)
        for tool_id, rel, name in self._runs:
            agent = self.bound(rel, name)
            if agent and self.nodes[agent]["kind"] == "agent":
                for source in users.get(tool_id, ()):
                    if len(edges) < MAX_EDGES:
                        edges[(source, agent, "uses", "")] = None
        for source, target, kind, label in list(edges):
            node = self.nodes[target]
            if kind == "uses" and node["kind"] == "tool" and node["tool"] in self.gated:
                person = self.node("person", f"approve:{target}", label=f"A person approves {node['label']}")
                if person:
                    del edges[(source, target, kind, label)]
                    edges[(source, person, "uses", "")] = None
                    edges[(person, target, "uses", "")] = None
        if any(n["kind"] == "tool" for n in self.nodes.values()):
            self.plain_note("What each tool does was guessed from its name. Check the traits of every tool.")
        nodes = tuple(Node(**data) for data in self.nodes.values())
        groups = []
        for label, members in self.groups:
            ids = tuple(dict.fromkeys(x for x in (self._resolve(m) for m in members) if x))
            if ids:
                groups.append(Group(f"group:{len(groups) + 1}", label, ids))
        return Workflow(self.name, nodes, tuple(Edge(*e) for e in edges)[:MAX_EDGES], tuple(groups),
                        tuple(self.notes), tuple(self.frameworks))


class Reader:
    """One framework. `read` is called for each file it wants, then `finish` once."""

    framework = ""  # recorded on the map when this reader finds something

    def wants(self, rel: str) -> bool:
        return rel.endswith(".py")

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        raise NotImplementedError

    def finish(self, out: MapBuilder) -> None:
        pass
