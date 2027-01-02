"""Small sample projects, one per framework. They are only ever read, so
their imports don't need to be installed."""

LANGGRAPH = '''
from typing import Literal
from langchain.chat_models import init_chat_model
from langchain_core.tools import tool
from langgraph.graph import END, START, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import Command, interrupt

llm = init_chat_model("openai:gpt-x")


@tool
def read_email(ticket: str) -> str:
    """Read the customer's email."""
    return ""


@tool
def lookup_customer(email: str) -> str:
    return ""


@tool("send_email")
def mail(to: str, body: str) -> str:
    return ""


@tool
def issue_refund(order: str) -> str:
    return ""


def triage(state):
    return {"messages": llm.bind_tools([read_email]).invoke(state["messages"])}


def researcher(state):
    return llm.bind_tools([lookup_customer, send_email_alias]).invoke(state)


def refunds(state):
    return llm.bind_tools([issue_refund]).invoke(state)


def shift_lead(state):
    answer = interrupt("approve?")
    return Command(goto="refunds" if answer else END)


def route(state) -> Literal["researcher", "shift_lead", "__end__"]:
    return "researcher"


send_email_alias = mail
builder = StateGraph(dict)
builder.add_node("triage", triage)
builder.add_node("researcher", researcher)
builder.add_node("shift_lead", shift_lead)
builder.add_node("refunds", refunds)
builder.add_node("tools", ToolNode([mail]))
builder.add_edge(START, "triage")
builder.add_conditional_edges("triage", route)
builder.add_edge("researcher", "tools")
builder.add_edge("tools", "researcher")
builder.add_conditional_edges("researcher", lambda s: s, {"again": "triage", "done": END})
builder.add_edge("refunds", END)
app = builder.compile()
'''

LANGGRAPH_PREBUILT = '''
from langchain.agents import create_agent
from langchain.agents.middleware import HumanInTheLoopMiddleware
from tools_lib import delete_account, get_weather

agent = create_agent(
    "anthropic:claude-x", tools=[delete_account, get_weather], name="helper",
    middleware=[HumanInTheLoopMiddleware(interrupt_on={"delete_account": True, "get_weather": False})],
)
'''

OPENAI_AGENTS = '''
from agents import Agent, Runner, WebSearchTool, function_tool, handoff


@function_tool
def query_crm(email: str) -> str:
    return ""


@function_tool(needs_approval=True)
def issue_refund(order: str) -> str:
    return ""


@function_tool(name_override="send_email")
def _send(to: str) -> str:
    return ""


refunds = Agent(name="Refund agent", tools=[query_crm, issue_refund, _send], model="gpt-x")
writer = Agent(name="Writer", tools=[])
researcher = Agent(name="Researcher", tools=[WebSearchTool(), writer.as_tool(tool_name="write", tool_description="")])
triage = Agent(name="Triage", handoffs=[handoff(refunds), researcher])
refunds.handoffs.append(triage)


async def main():
    await Runner.run(triage, "hello", max_turns=25)
'''

CREWAI = '''
from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from crewai.tools import tool
from crewai_tools import ScrapeWebsiteTool

scrape = ScrapeWebsiteTool()


@tool("Send message")
def send_message(text: str) -> str:
    return ""


@CrewBase
class Support:
    @agent
    def researcher(self) -> Agent:
        return Agent(config=self.agents_config["researcher"], tools=[scrape], allow_delegation=True, max_iter=5)

    @agent
    def sender(self) -> Agent:
        return Agent(role="Sender", tools=[send_message], llm="gpt-x")

    @task
    def research(self) -> Task:
        return Task(config=self.tasks_config["research"], agent=self.researcher(), human_input=True)

    @task
    def reply(self) -> Task:
        return Task(description="reply", agent=self.sender())

    @crew
    def crew(self) -> Crew:
        return Crew(agents=self.agents, tasks=self.tasks, process=Process.sequential)
'''

CREWAI_FLOW = '''
from crewai.flow.flow import Flow, listen, router, start


class Refunds(Flow):
    @start()
    def read_request(self):
        return "x"

    @router(read_request)
    def check(self):
        return "big"

    @listen("big")
    def escalate(self):
        return None
'''

ADK = '''
from google.adk.agents import LlmAgent, LoopAgent, ParallelAgent, SequentialAgent
from google.adk.tools import FunctionTool, google_search
from google.adk.tools.agent_tool import AgentTool


def delete_record(record: str) -> str:
    return ""


search = LlmAgent(name="search", model="gemini-x", tools=[google_search])
files = LlmAgent(name="files", tools=[FunctionTool(delete_record, require_confirmation=True)])
draft = LlmAgent(name="draft")
review = LlmAgent(name="review", tools=[AgentTool(agent=search)])
both = ParallelAgent(name="both", sub_agents=[search, files])
loop = LoopAgent(name="loop", sub_agents=[draft, review], max_iterations=4)
pipeline = SequentialAgent(name="pipeline", sub_agents=[both, loop])
root_agent = LlmAgent(name="root", model="gemini-x", sub_agents=[pipeline])
'''

AGENT_FRAMEWORK = '''
from agent_framework import Agent, Case, Default, WorkflowBuilder, tool
from agent_framework.openai import OpenAIChatClient


@tool(approval_mode="always_require")
def cancel_order(order: str) -> str:
    return ""


client = OpenAIChatClient(model="gpt-x")
intake = Agent(client=client, name="intake", tools=[cancel_order])
worker = Agent(client=client, name="worker", tools=[])
closer = client.as_agent(name="closer")
workflow = (
    WorkflowBuilder(start_executor=intake, max_iterations=7)
    .add_switch_case_edge_group(intake, [Case(condition=lambda m: True, target=worker), Default(target=closer)])
    .add_edge(worker, intake)
    .build()
)
'''

AUTOGEN = '''
from autogen_agentchat.agents import AssistantAgent, UserProxyAgent
from autogen_agentchat.conditions import MaxMessageTermination
from autogen_agentchat.teams import RoundRobinGroupChat, Swarm
from autogen_ext.models.openai import OpenAIChatCompletionClient

model = OpenAIChatCompletionClient(model="gpt-x")


async def fetch_url(url: str) -> str:
    return ""


async def transfer_money(amount: int) -> str:
    return ""


reader = AssistantAgent("reader", model_client=model, tools=[fetch_url], handoffs=["payer"])
payer = AssistantAgent("payer", model_client=model, tools=[transfer_money], handoffs=["reader"])
boss = UserProxyAgent("boss")
team = Swarm([reader, payer])
ring = RoundRobinGroupChat([reader, boss], termination_condition=MaxMessageTermination(8))
'''

PYDANTIC_AI = '''
from pydantic_ai import Agent, RunContext, Tool


def get_order(order: str) -> str:
    return ""


billing = Agent("openai:gpt-x", name="billing", tools=[Tool(get_order)])
front = Agent("openai:gpt-x", name="front")


@front.tool
async def ask_billing(ctx: RunContext, question: str) -> str:
    return (await billing.run(question)).output


@front.tool_plain(requires_approval=True)
def delete_user(user: str) -> str:
    return ""
'''

LLAMAINDEX = '''
from llama_index.core.agent.workflow import AgentWorkflow, FunctionAgent, ReActAgent
from llama_index.core.tools import FunctionTool


def search_web(q: str) -> str:
    return ""


search_tool = FunctionTool.from_defaults(fn=search_web, name="web_search")
finder = FunctionAgent(name="finder", tools=[search_tool], can_handoff_to=["writer"])
writer = ReActAgent(name="writer", tools=[])
flow = AgentWorkflow(agents=[finder, writer], root_agent="finder")
'''

PLAIN = '''
from anthropic import Anthropic

client = Anthropic()
TOOLS = [
    {"name": "read_ticket", "input_schema": {"type": "object"}},
    {"name": "send_reply", "input_schema": {"type": "object"}},
]


def answer(question):
    while True:
        reply = client.messages.create(model="claude-x", tools=TOOLS, messages=[question])
'''

DYNAMIC = '''
from agents import Agent
from registry import load_tools

agent = Agent(name="mystery", tools=load_tools(), handoffs=[x for x in load_tools()])
'''

MCP = '{"mcpServers": {"github": {"command": "npx", "args": ["server"]}, "files": {"url": "https://x"}}}'

SAMPLES = {
    "langgraph": {"app.py": LANGGRAPH},
    "prebuilt": {"app.py": LANGGRAPH_PREBUILT},
    "openai": {"app.py": OPENAI_AGENTS},
    "crewai": {"crew.py": CREWAI},
    "flow": {"flow.py": CREWAI_FLOW},
    "adk": {"agent.py": ADK},
    "agent_framework": {"app.py": AGENT_FRAMEWORK},
    "autogen": {"app.py": AUTOGEN},
    "pydantic_ai": {"app.py": PYDANTIC_AI},
    "llamaindex": {"app.py": LLAMAINDEX},
    "plain": {"app.py": PLAIN},
    "dynamic": {"app.py": DYNAMIC},
    "mcp": {".mcp.json": MCP},
}
