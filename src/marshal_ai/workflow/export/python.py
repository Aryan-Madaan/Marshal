"""Python that puts the rules in front of the tools, with the framework's own
hook when Marshal has one."""

from __future__ import annotations

from marshal_ai.workflow.export.base import Export, Exporter
from marshal_ai.workflow.export.rules_files import policy_files

# framework -> (what to import, the code that hooks it in)
_HOOKS = {
    "langgraph": (
        "from marshal_ai.integrations.langchain import MarshalToolMiddleware",
        "# LangChain agents: create_agent(model, tools, middleware=[LANGCHAIN_MIDDLEWARE]).\n"
        "# This does not cover your own StateGraph steps: call run_tool() in those.\n"
        "LANGCHAIN_MIDDLEWARE = MarshalToolMiddleware(GOVERNOR)\n"),
    "openai_agents": (
        "from marshal_ai.integrations.openai_agents import govern_tools, marshal_tool_guardrail",
        'def govern_openai_agents(starting_agent):\n'
        '    """Call once, after all your agents are built."""\n'
        "    return govern_tools(starting_agent, marshal_tool_guardrail(GOVERNOR))\n"),
    "adk": (
        "from marshal_ai.integrations.adk import MarshalPlugin",
        "# Runner(agent=root_agent, ..., plugins=[ADK_PLUGIN])\nADK_PLUGIN = MarshalPlugin(GOVERNOR)\n"),
    "crewai": (
        "from marshal_ai.integrations.crewai import enable_crewai",
        'def govern_crewai():\n    """Call once, before the crew starts."""\n    return enable_crewai(GOVERNOR)\n'),
    "agent_framework": (
        "from marshal_ai.integrations.agent_framework import MarshalFunctionMiddleware",
        "# Agent(..., middleware=[AGENT_FRAMEWORK_MIDDLEWARE])\n"
        "AGENT_FRAMEWORK_MIDDLEWARE = MarshalFunctionMiddleware(GOVERNOR)\n"),
    "pydantic_ai": (
        "from marshal_ai.integrations.pydantic_ai import MarshalToolset",
        "def govern_toolset(toolset):\n    return MarshalToolset(toolset, GOVERNOR)\n"),
}

_CALLS = '''

def caller(agent, conversation_id, came_from=()):
    """Who is calling. `came_from` names the agents that passed the work on,
    nearest first, so what they already read still counts."""
    before = None
    for name in reversed(came_from):
        before = Principal(f"{name}/{conversation_id}", on_behalf_of=before)
    return Principal(f"{agent}/{conversation_id}", on_behalf_of=before)


def run_tool(agent, conversation_id, function, name, arguments, came_from=(), jurisdiction=None):
    """Run one tool through the rules. Take `jurisdiction` from your own
    records, never from the model."""
    guard = ToolGuard(function, policy=RULES.tool_policy, tool_name=name, audit_sink=AUDIT,
                      policy_version=RULES.version)
    context = {"jurisdiction": jurisdiction} if jurisdiction else None
    return guard.call(caller(agent, conversation_id, came_from), arguments,
                      risk_tier=TIERS.get(name, "unlisted"), context=context)
'''

_GOVERNOR = '''
# Set this before each agent's turn, so rules for one agent reach that agent.
CURRENT_AGENT = ContextVar("marshal_agent", default={default})
GOVERNOR = ToolGovernor(
    policy=RULES.tool_policy, principal=lambda: Principal(CURRENT_AGENT.get()), risk_tiers=TIERS,
    default_risk_tier="unlisted", audit_sink=AUDIT, policy_version=RULES.version,
)
'''

_MODELS = '''

def govern_models(agent):
    """Check every OpenAI, Anthropic and Google SDK model call. Your own web
    calls to a model are not covered."""
    import marshal_ai.integrations

    marshal_ai.integrations.enable(ModelGuard(policy=RULES.model_policy, audit_sink=AUDIT), Principal(agent))
'''


class PythonExporter(Exporter):
    target = "python"

    def export(self, data: Export) -> dict[str, str]:
        hooks = [_HOOKS[f] for f in data.workflow.frameworks if f in _HOOKS]
        tools = "tool_policy" in data.surfaces
        names = ["JSONLAuditSink", "load_policies"]
        if tools or "model_policy" in data.surfaces:
            names.append("Principal")
        if tools:
            names.append("ToolGuard")
        if "model_policy" in data.surfaces:
            names.append("ModelGuard")
        head = ['"""Marshal rules for the agents in this project. Written by `marshal-ai export`.',
                "", "Put this file next to policies.yaml and read it before you use it.", '"""', ""]
        if hooks and tools:
            head += ["from contextvars import ContextVar"]
        head += ["from pathlib import Path", "", f"from marshal_ai import {', '.join(sorted(names))}"]
        if hooks and tools:
            head += sorted([*(h[0] for h in hooks), "from marshal_ai.integrations import ToolGovernor"])
        body = ["", "HERE = Path(__file__).parent", f"AGENTS = {data.agents!r}", "TIERS = {",
                *(f"    {name!r}: {tier!r}," for name, tier in data.tiers.items()), "}",
                'AUDIT = JSONLAuditSink(HERE / "audit.jsonl")',
                'RULES = load_policies(HERE / "policies.yaml", audit_sink=AUDIT)']
        text = "\n".join(head + body) + "\n"
        if tools:
            text += _CALLS
            if hooks:
                text += "\n" + _GOVERNOR.format(default=repr(data.agents[0] if data.agents else "agent"))
                text += "".join("\n\n" + h[1] for h in hooks)
        if "model_policy" in data.surfaces:
            text += _MODELS
        return {"marshal_rules.py": text, **policy_files(data)}
