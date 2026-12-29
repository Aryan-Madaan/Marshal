"""The CrewAI hook inside real CrewAI. CrewAI pins mcp<2 and openai<3, so
it can't be installed alongside Marshal's other extras; CI runs this file
in its own job (crewai + pytest only). Skipped everywhere else."""

import pytest

crewai = pytest.importorskip("crewai")

from marshal_ai import AutoApprove, InMemoryAuditSink, Principal, RiskTierPolicy, SensitiveDataToolPolicy  # noqa: E402
from marshal_ai.integrations import ToolGovernor  # noqa: E402
from marshal_ai.integrations.crewai import enable_crewai  # noqa: E402


@pytest.fixture(autouse=True)
def _no_hooks_left_behind():
    """`enable_crewai` registers a before and an after hook, globally."""
    from crewai.hooks import clear_all_tool_call_hooks

    clear_all_tool_call_hooks()
    yield
    clear_all_tool_call_hooks()


def test_registered_hook_blocks_a_real_crewai_tool_call():
    from crewai.hooks import ToolCallHookContext, get_before_tool_call_hooks
    from crewai.tools import tool

    @tool("delete_account")
    def delete_account(user_id: str) -> str:
        """Delete an account."""
        return "deleted"

    sink = InMemoryAuditSink()
    governor = ToolGovernor(
        policy=RiskTierPolicy({"high": "deny"}), principal=Principal("crew"),
        risk_tiers={"delete_account": "high"}, audit_sink=sink, approval_handler=AutoApprove(False),
    )
    hook = enable_crewai(governor)
    assert hook in get_before_tool_call_hooks()
    structured = delete_account.to_structured_tool()
    context = ToolCallHookContext(tool_name="delete_account", tool_input={"user_id": "a"}, tool=structured)
    assert [h(context) for h in get_before_tool_call_hooks()] == [False]
    assert sink.tail(1)[0].outcome == "deny"


# CrewAI raises its own deprecation warnings while building an Agent.
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_after_hook_rewrites_what_the_model_reads_in_a_real_crew():
    from crewai import Agent, Crew, Task
    from crewai.llms.base_llm import BaseLLM
    from crewai.tools import tool

    key = "AKIA" + "Q7RBTXMZ4K2PLW9N"
    prompts = []

    class Scripted(BaseLLM):
        def call(self, messages, *args, **kwargs):
            prompts.append(str(messages))
            if len(prompts) == 1:
                return "Thought: look it up\nAction: fetch_ticket\nAction Input: {}"
            return "Thought: done\nFinal Answer: done"

    @tool("fetch_ticket")
    def fetch_ticket() -> str:
        """Fetch the ticket."""
        return f"the deploy key is {key}"

    sink = InMemoryAuditSink()
    policy = SensitiveDataToolPolicy(RiskTierPolicy({"low": "allow"}), audit_sink=sink, scan_results=True)
    enable_crewai(ToolGovernor(policy=policy, principal=Principal("crew"), audit_sink=sink))

    agent = Agent(role="support", goal="help", backstory="helps", llm=Scripted(model="scripted"), tools=[fetch_ticket])
    task = Task(description="Read the ticket.", expected_output="done", agent=agent)
    Crew(agents=[agent], tasks=[task]).kickoff()

    assert len(prompts) == 2
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in prompts[1] and key not in prompts[1]
    assert [e.surface for e in sink.all_entries() if e.to_dict()["kind"] == "sensitive_data"] == ["tool_result"]
