"""LangGraph and LangChain agents."""

from __future__ import annotations

import ast
from typing import Any, Optional

from marshal_ai.setup_guide import guess_traits
from marshal_ai.workflow.discovery.base import Found, MapBuilder, Reader, Ref, SourceFile, argument, dotted, kw, last

_AGENTS = ("create_react_agent", "create_agent", "create_deep_agent", "create_tool_calling_agent")
_EDGES = ("add_node", "add_edge", "add_conditional_edges", "add_sequence", "set_entry_point", "set_finish_point",
          "set_conditional_entry_point", "compile")
_MAX_GRAPHS = 50
_MODEL_CALLS = ("invoke", "ainvoke", "stream", "astream", "batch", "with_structured_output", "bind_tools")


def _root(node: ast.AST) -> str:
    """The variable a chain like `builder.add_node(..).add_edge(..)` starts from."""
    while True:
        if isinstance(node, ast.Attribute):
            node = node.value
        elif isinstance(node, ast.Call):
            if last(node.func) == "StateGraph":
                return "graph"
            node = node.func
        else:
            return getattr(node, "id", "")


class _Graph:
    def __init__(self) -> None:
        self.steps: dict[str, Any] = {}  # step name -> node id or Ref
        self.edges: list[tuple[str, str, str]] = []
        self.tool_nodes: dict[str, list[Any]] = {}
        self.before: set[str] = set()
        self.after: set[str] = set()
        self.limit: Optional[int] = None


class LangGraphReader(Reader):
    framework = "langgraph"

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        if not source.uses("langgraph", "langchain", "langgraph_supervisor", "langgraph_swarm", "deepagents"):
            return
        out.functions(source)
        graphs: dict[str, _Graph] = {}
        for found in source.calls:
            name = last(found.call.func)
            if name in _AGENTS:
                self._agent(source, out, found)
            elif name == "create_supervisor":
                self._supervisor(source, out, found)
            elif name in _EDGES and isinstance(found.call.func, ast.Attribute) and source.uses("langgraph"):
                root = _root(found.call.func.value)
                made = source.assigned.get(root)
                if root == "graph" or (made is not None and "StateGraph" in _names(made)):
                    if root not in graphs and len(graphs) >= _MAX_GRAPHS:
                        out.note(source.rel, 0, f"has more than {_MAX_GRAPHS} graphs; the rest are not on the map")
                        continue
                    graph = graphs.setdefault(root, _Graph())
                    self._step(source, out, graph, found, name)
        limit = self._recursion_limit(source)
        for root, graph in graphs.items():
            graph.limit = limit
            self._close(source, out, root, graph)
            for found in source.calls:
                # `app = builder.compile()` makes `app` mean this graph, for use inside another.
                if found.target and last(found.call.func) == "compile" and _root(found.call.func) == root:
                    entry = next((b for a, b, _ in graph.edges if a == "__start__" and b in graph.steps), None)
                    if entry:
                        out.bind(source.rel, found.target, out._resolve(graph.steps[entry]))

    def _agent(self, source: SourceFile, out: MapBuilder, found: Found) -> None:
        call = found.call
        name = source.text_of(kw(call, "name")) or found.target or found.function or "agent"
        agent = out.agent(source, found, name, tools=argument(call, 1, "tools"), model=argument(call, 0, "model"))
        if not agent:
            return
        for middleware in source.items(kw(call, "middleware"))[0]:
            if isinstance(middleware, ast.Call) and last(middleware.func) == "HumanInTheLoopMiddleware":
                asked = kw(middleware, "interrupt_on")
                if isinstance(asked, ast.Dict):
                    out.gated |= {k.value for k, v in zip(asked.keys, asked.values)
                                  if isinstance(k, ast.Constant) and isinstance(k.value, str)
                                  and not (isinstance(v, ast.Constant) and v.value is False)}

    def _supervisor(self, source: SourceFile, out: MapBuilder, found: Found) -> None:
        call = found.call
        name = source.text_of(kw(call, "supervisor_name")) or "supervisor"
        boss = out.agent(source, found, name, tools=kw(call, "tools"), model=kw(call, "model"))
        if not boss:
            return
        members, complete = source.items(argument(call, 0, "agents"))
        for member in members:
            if target := out.ref(source, member, "agent"):
                out.link(boss, target, "uses")
        if not complete:
            out.note(source.rel, call.lineno, "the supervisor's list of agents is built when the program runs")

    def _recursion_limit(self, source: SourceFile) -> Optional[int]:
        for node in ast.walk(source.tree) if source.tree else ():
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == "recursion_limit":
                        return source.number_of(value)
        return None

    def _name(self, source: SourceFile, node: Optional[ast.AST]) -> Optional[str]:
        if node is None:
            return None
        if last(node) in ("START", "END"):
            return f"__{last(node).lower()}__"
        return source.text_of(node)

    def _step(self, source: SourceFile, out: MapBuilder, graph: _Graph, found: Found, method: str) -> None:
        call = found.call
        line = call.lineno
        if method == "add_node":
            first = argument(call, 0, "node")
            action = argument(call, 1, "action")
            name = source.text_of(first)
            if name is None and isinstance(first, (ast.Name, ast.Attribute)):
                name, action = last(first), action or first
            if name is None:
                out.note(source.rel, line, "a step of the graph has a name made when the program runs")
                return
            self._node(source, out, graph, name, action, line)
        elif method == "add_sequence":
            previous = None
            for element in source.items(argument(call, 0, "nodes"))[0]:
                pair = element.elts if isinstance(element, ast.Tuple) and len(element.elts) == 2 else None
                name = source.text_of(pair[0]) if pair else last(element)
                if name:
                    self._node(source, out, graph, name, pair[1] if pair else element, line)
                    if previous:
                        graph.edges.append((previous, name, ""))
                    previous = name
        elif method == "add_edge":
            start = argument(call, 0, "start_key")
            end = self._name(source, argument(call, 1, "end_key"))
            starts = source.items(start)[0] if isinstance(start, (ast.List, ast.Tuple)) else [start]
            for item in starts:
                name = self._name(source, item)
                if name and end:
                    graph.edges.append((name, end, ""))
                else:
                    out.note(source.rel, line, "an arrow of the graph is made when the program runs")
        elif method in ("set_entry_point", "set_finish_point"):
            if name := self._name(source, argument(call, 0, "key")):
                graph.edges.append(("__start__", name, "") if method == "set_entry_point" else (name, "__end__", ""))
        elif method in ("add_conditional_edges", "set_conditional_entry_point"):
            entry = method == "set_conditional_entry_point"
            start = "__start__" if entry else self._name(source, argument(call, 0, "source"))
            path = argument(call, 0 if entry else 1, "path")
            routes = self._routes(source, out, argument(call, 1 if entry else 2, "path_map"), path)
            if not start or not routes:
                out.note(source.rel, line, "where a branch of the graph can go could not be read")
                return
            for target, label in routes:
                graph.edges.append((start, target, label or "maybe"))
        elif method == "compile":
            for keyword, chosen in (("interrupt_before", graph.before), ("interrupt_after", graph.after)):
                chosen.update(filter(None, (source.text_of(x) for x in source.items(kw(call, keyword))[0])))

    def _routes(self, source: SourceFile, out: MapBuilder, mapping: Optional[ast.expr],
                path: Optional[ast.expr]) -> list[tuple[str, str]]:
        if isinstance(mapping, ast.Dict):
            routes = []
            for key, value in zip(mapping.keys, mapping.values):
                if target := self._name(source, value):
                    routes.append((target, source.text_of(key) or ""))
            return routes
        if mapping is not None:
            return [(n, "") for n in (self._name(source, x) for x in source.items(mapping)[0]) if n]
        if last(path) == "tools_condition":
            return [("tools", "uses a tool"), ("__end__", "done")]
        function = source.functions.get(last(path))
        if function is None:
            return []
        values: list[ast.expr] = []
        returns = function.returns
        if isinstance(returns, ast.Subscript) and last(returns.value) == "Literal":
            values = returns.slice.elts if isinstance(returns.slice, ast.Tuple) else [returns.slice]
        else:
            for node in ast.walk(function):
                if isinstance(node, ast.Return) and node.value is not None:
                    inner = [node.value]
                    if isinstance(node.value, ast.IfExp):
                        inner = [node.value.body, node.value.orelse]
                    values += inner
        names = [self._name(source, v) for v in values]
        if not all(names):
            out.note(source.rel, function.lineno, "some places this branch can go are decided when the program runs")
        return [(n, "") for n in dict.fromkeys(names) if n]

    def _node(self, source: SourceFile, out: MapBuilder, graph: _Graph, name: str, action: Optional[ast.expr],
              line: int) -> None:
        key = f"{source.rel}:{line}:{name}"
        where = f"{source.rel}:{line}"
        if isinstance(action, ast.Name) and isinstance(source.assigned.get(action.id), ast.Call):
            made = source.assigned[action.id]
            if last(made.func) == "ToolNode":
                action = made
        if isinstance(action, ast.Call) and last(action.func) == "ToolNode":
            tools = graph.tool_nodes.setdefault(name, [])
            elements, complete = source.items(argument(action, 0, "tools"))
            tools += [t for t in (out.ref(source, e, "tool") for e in elements) if t]
            if not complete:
                out.note(source.rel, line, f"the tools of the step {name!r} are chosen when the program runs")
            return
        symbol = last(action)
        function = source.functions.get(symbol) or (out.function(source.rel, symbol) or (None, None))[1]
        if function is None and symbol and (isinstance(action, ast.Name) or isinstance(action, ast.Attribute)):
            graph.steps[name] = Ref(source.rel, symbol, "agent", line)
            return
        if isinstance(action, ast.Call):
            called = out.bound(source.rel, _root(action))
            if called:
                graph.steps[name] = called
                return
        if function is None:
            graph.steps[name] = out.node("agent", key, name=name, source=where)
            return
        graph.steps[name] = self._function_step(source, out, graph, name, key, function, where)

    def _function_step(self, source: SourceFile, out: MapBuilder, graph: _Graph, name: str, key: str,
                       function: ast.AST, where: str) -> str:
        calls = [c for c in ast.walk(function) if isinstance(c, ast.Call)]
        for call in calls:
            if last(call.func) == "Command":
                target = kw(call, "goto")
                if isinstance(target, ast.IfExp):
                    targets = [target.body, target.orelse]
                else:
                    targets = source.items(target)[0] if isinstance(target, (ast.List, ast.Tuple)) else [target]
                for item in targets:
                    if goto := self._name(source, item):
                        graph.edges.append((name, goto, "goes to"))
        if any(last(c.func) == "interrupt" for c in calls):
            return out.node("person", key, label=name, source=where)
        llm = [c for c in calls if last(c.func) in _MODEL_CALLS and isinstance(c.func, ast.Attribute)]
        if llm:
            agent = out.node("agent", key, name=name, source=where)
            for call in llm:
                receiver = dotted(call.func.value)
                bound = out.bound(source.rel, receiver) if receiver else None
                if bound and bound != agent:
                    out.link(agent, bound, "uses")
                    continue
                made = source.assigned.get(receiver)
                if isinstance(made, ast.Call) and last(made.func) == "bind_tools":
                    out.tools(source, agent, argument(made, 0, "tools"), made.lineno)
                    made = made.func.value
                if last(call.func) == "bind_tools":
                    out.tools(source, agent, argument(call, 0, "tools"), call.lineno)
                if model := source.model_of(made):
                    out.link(agent, out.node("model", model, source=where), "uses")
            return agent
        used = [c for c in calls if out.bound(source.rel, last(c.func))]
        if used:
            step = out.node("agent", key, name=name, source=where)
            for call in used:
                out.link(step, out.bound(source.rel, last(call.func)), "uses")
            return step
        traits = guess_traits(name)
        if traits != ["unsure"]:
            return out.node("tool", key, name=name, source=where, traits=tuple(traits))
        out.note(source.rel, function.lineno, f"what the step {name!r} does could not be told; it is drawn as a branch")
        return out.node("decision", key, label=name, source=where)

    def _close(self, source: SourceFile, out: MapBuilder, root: str, graph: _Graph) -> None:
        def end(name: str) -> Any:
            if name in ("__start__", "__end__"):
                kind = name.strip("_")
                return out.node(kind, f"{source.rel}:{root}", label="Start" if kind == "start" else "End",
                                name=kind)
            if name not in graph.steps:
                graph.steps[name] = out.node("decision", f"{source.rel}:{root}:{name}", label=name)
                out.note(source.rel, 0, f"the graph points to a step {name!r} that was not read")
            return graph.steps[name]

        edges = list(graph.edges)
        # A ToolNode is how an agent runs tools, not a step of its own.
        for name, tools in graph.tool_nodes.items():
            for a, b, _ in graph.edges:
                if b == name and a in graph.steps:
                    for tool in tools:
                        out.link(graph.steps[a], tool, "uses")
            edges = [e for e in edges if name not in e[:2]]
        gates: dict[tuple[str, str], str] = {}
        for name in sorted(graph.before | graph.after):
            for when, chosen in (("before", graph.before), ("after", graph.after)):
                if name in chosen:
                    gates[(when, name)] = out.node("person", f"{source.rel}:{root}:{when}:{name}",
                                                   label=f"A person checks {when} {name}")
        for a, b, label in edges:
            first, second = end(a), end(b)
            middle = gates.get(("after", a))
            if middle:
                out.link(first, middle)
                first = middle
            if gate := gates.get(("before", b)):
                out.link(first, gate, "next", label)
                out.link(gate, second)
            else:
                kind = "hands_over" if label == "goes to" else "next"
                out.link(first, second, kind, "" if label == "goes to" else label)
        out.group(f"Graph {root} in {source.rel}", list(graph.steps.values()))
        if graph.limit:
            for ref in graph.steps.values():
                if isinstance(ref, str) and ref in out.nodes:
                    out.nodes[ref]["max_turns"] = graph.limit


def _names(node: ast.AST) -> set[str]:
    return {last(x.func) for x in ast.walk(node) if isinstance(x, ast.Call)}
