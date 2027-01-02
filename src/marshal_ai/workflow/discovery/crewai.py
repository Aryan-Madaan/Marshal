"""CrewAI crews and flows."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any, Optional

from marshal_ai.workflow.discovery.base import Found, MapBuilder, Reader, SourceFile, is_true, kw, last


@dataclass
class _Task:
    agent: Any
    tools: list[Any]
    human: bool


@dataclass
class _Crew:
    source: SourceFile
    found: Found
    agents: list[str] = field(default_factory=list)
    tasks: list[str] = field(default_factory=list)


class CrewAIReader(Reader):
    framework = "crewai"

    def __init__(self) -> None:
        self._tasks: dict[tuple[str, str], _Task] = {}
        self._delegates: list[str] = []
        self._crews: list[_Crew] = []

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        if not source.uses("crewai", "crewai_tools"):
            return
        out.functions(source)
        for found in source.calls:
            call = found.call
            name = last(call.func)
            origin = source.origin(call.func)
            # Inside a `@agent def researcher(self)` method the method's name is how it is referred to.
            symbol = found.target or (found.function if found.class_name else None)
            if name == "Agent" and origin.startswith("crewai"):
                role = source.text_of(kw(call, "role")) or symbol or "agent"
                agent = out.agent(source, found, role, symbol=symbol, tools=kw(call, "tools"), model=kw(call, "llm"),
                                  max_turns=source.number_of(kw(call, "max_iter")))
                if agent and is_true(kw(call, "allow_delegation")):
                    self._delegates.append(agent)
            elif name in ("Task", "ConditionalTask") and origin.startswith("crewai"):
                given = kw(call, "agent")
                if isinstance(given, ast.Call):
                    given = given.func
                key = (source.rel, symbol or f"task:{call.lineno}")
                self._tasks[key] = _Task(
                    None if given is None else out.ref(source, given, "agent"),
                    [t for t in (out.ref(source, x, "tool") for x in source.items(kw(call, "tools"))[0]) if t],
                    is_true(kw(call, "human_input")))
            elif name == "Crew" and origin.startswith("crewai"):
                crew = _Crew(source, found)
                crew.agents = self._members(source, found, kw(call, "agents"), "agent")
                crew.tasks = self._members(source, found, kw(call, "tasks"), "task")
                self._crews.append(crew)
        self._flows(source, out)

    def _members(self, source: SourceFile, found: Found, expr: Optional[ast.expr], decorator: str) -> list[str]:
        if isinstance(expr, ast.Attribute) and last(expr.value) == "self":
            return [name for name, f in source.functions.items()
                    if any(last(d) == decorator for d in f.decorator_list)]
        elements = source.items(expr)[0]
        return [last(x.func if isinstance(x, ast.Call) else x) for x in elements]

    def _flows(self, source: SourceFile, out: MapBuilder) -> None:
        steps: dict[str, str] = {}
        listeners: list[tuple[str, str]] = []
        for name, function in source.functions.items():
            for decorator in function.decorator_list:
                kind = last(decorator.func if isinstance(decorator, ast.Call) else decorator)
                if kind not in ("start", "listen", "router") or not source.uses("crewai.flow"):
                    continue
                steps[name] = out.node("decision" if kind == "router" else "agent", f"{source.rel}:flow:{name}",
                                       name=name, label=name, source=f"{source.rel}:{function.lineno}")
                if kind == "start":
                    out.link(out.node("start", f"{source.rel}:flow", label="Start", name="start"), steps[name])
                elif isinstance(decorator, ast.Call):
                    for value in ast.walk(decorator):
                        if isinstance(value, ast.Constant) and isinstance(value.value, str):
                            listeners.append((value.value, name))
                        elif isinstance(value, ast.Name) and value.id not in ("and_", "or_", kind):
                            listeners.append((value.id, name))
        routes = {
            node.value: name for name, function in source.functions.items() if name in steps
            for inner in ast.walk(function) if isinstance(inner, ast.Return)
            for node in [inner.value] if isinstance(node, ast.Constant) and isinstance(node.value, str)
        }
        for trigger, name in listeners:
            before = trigger if trigger in steps else routes.get(trigger)
            if before:
                out.link(steps[before], steps[name], "next", "" if trigger in steps else trigger)
            else:
                out.note(source.rel, 0, f"what starts the flow step {name!r} could not be read")

    def finish(self, out: MapBuilder) -> None:
        in_a_crew: set[str] = set()
        for crew in self._crews:
            source, call = crew.source, crew.found.call
            agents = [a for a in (out.bound(source.rel, x) for x in crew.agents) if a]
            tasks = [t for t in (self._task(source.rel, x) for x in crew.tasks) if t]
            resolved = [(out._resolve(t.agent) if t.agent else "", t) for t in tasks]
            agents = list(dict.fromkeys([*agents, *(a for a, _ in resolved if a)]))
            for agent, task in resolved:
                for tool in task.tools:
                    out.link(agent, tool, "uses")
            hierarchical = last(kw(call, "process")) == "hierarchical"
            start = out.node("start", f"{source.rel}:{call.lineno}", label="Crew starts", name="start")
            if hierarchical:
                boss = out.bound(source.rel, last(kw(call, "manager_agent"))) or out.node(
                    "agent", f"{source.rel}:{call.lineno}:manager", name="manager", label="Crew manager",
                    source=f"{source.rel}:{call.lineno}")
                out.link(start, boss)
                for agent in agents:
                    if agent != boss:
                        out.link(boss, agent, "uses")
            else:
                previous = start
                for number, (agent, task) in enumerate(resolved):
                    if not agent:
                        out.note(source.rel, call.lineno, "a task has no agent that could be read")
                        continue
                    if agent != previous:
                        out.link(previous, agent)
                    previous = agent
                    if task.human:
                        previous = out.node("person", f"{source.rel}:{call.lineno}:{number}",
                                            label="A person reviews the result")
                        out.link(agent, previous)
                if not resolved:
                    out.note(source.rel, call.lineno, "the order of the crew's tasks could not be read")
            for agent in agents:
                if agent in self._delegates:
                    for other in agents:
                        if other != agent:
                            out.link(agent, other, "hands_over")
            out.group(f"Crew in {source.rel}", agents)
            in_a_crew |= set(agents)
        for task in self._tasks.values():
            if task.agent and (agent := out._resolve(task.agent)):
                for tool in task.tools:
                    out.link(agent, tool, "uses")

    def _task(self, rel: str, name: str) -> Optional[_Task]:
        if (rel, name) in self._tasks:
            return self._tasks[(rel, name)]
        return next((t for (_, n), t in self._tasks.items() if n == name), None)
