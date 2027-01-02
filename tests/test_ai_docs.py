"""What we tell AI coding tools (and their users) to type must work.

Every fenced block in AGENTS.md, the add-marshal skill and
docs/getting-started/ai-assistants.md is run, in order, in an empty folder. Framework blocks
are completed with a scripted model, and the run must refuse the refund.
"""

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

import marshal_ai
from marshal_ai.schema import policy_schema, settings_schema
from marshal_ai.setup_guide import load_settings

pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent
DOCS = ["AGENTS.md", "skills/add-marshal/SKILL.md", "docs/getting-started/ai-assistants.md"]
RAW = "https://raw.githubusercontent.com/Aryan-Madaan/marshal/master/"
BLOCK = re.compile(r"^```(\w*)\n(.*?)^```$", re.M | re.S)

# What a framework block leaves to the reader's own project: an agent with a
# refund tool, and (so nothing is called over the network) a scripted model.
_OPENAI = ("""
import json
from agents import Agent, Model, ModelResponse, Runner, Usage, function_tool, set_tracing_disabled
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText
from marshal_setup import governor, start_conversation

ran = []

@function_tool
def refund(order_id: str) -> str:
    "Refund an order."
    ran.append(order_id)
    return "done"

agent = Agent(name="support", tools=[refund])
""", """
class Scripted(Model):
    calls = 0

    async def get_response(self, *args, **kwargs):
        self.calls += 1
        if self.calls == 1:
            item = ResponseFunctionToolCall(type="function_call", call_id="c1", name="refund",
                                            arguments=json.dumps({"order_id": "A-1"}))
        else:
            text = ResponseOutputText(type="output_text", text="ok", annotations=[])
            item = ResponseOutputMessage(id="m", type="message", role="assistant", status="completed", content=[text])
        return ModelResponse(output=[item], usage=Usage(), response_id=None)

    def stream_response(self, *args, **kwargs):
        raise NotImplementedError

set_tracing_disabled(True)
agent.model = Scripted()
start_conversation("openai-1")
result = Runner.run_sync(agent, "refund A-1")
outputs = [i.output for i in result.new_items if i.type == "tool_call_output_item"]
assert not ran and "blocked by policy" in outputs[0], (ran, outputs)
""")

_LANGCHAIN = ("""
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from marshal_setup import governor, start_conversation

ran = []

@tool
def refund(order_id: str) -> str:
    "Refund an order."
    ran.append(order_id)
    return "done"

class Scripted(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self

call = {"name": "refund", "args": {"order_id": "A-1"}, "id": "c1"}
model = Scripted(messages=iter([AIMessage(content="", tool_calls=[call]), AIMessage(content="ok")]))
tools = [refund]
""", """
start_conversation("langchain-1")
result = agent.invoke({"messages": [("user", "refund A-1")]})
outputs = [m.content for m in result["messages"] if m.type == "tool"]
assert not ran and "blocked by policy" in outputs[0], (ran, outputs)
""")


def _shim(folder: Path, name: str, body: str) -> None:
    path = folder / name
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)


@pytest.fixture
def sandbox(tmp_path):
    tools = tmp_path / "bin"
    project = tmp_path / "project"
    tools.mkdir()
    project.mkdir()
    _shim(tools, "marshal-ai", f'exec "{sys.executable}" -m marshal_ai.cli "$@"')
    # Installing needs the network; the name is checked here.
    _shim(tools, "pip", '[ "$1" = install ] && echo "$2" | grep -q "^marshal-ai"')
    # Downloads come from this checkout: the file must exist at that path.
    _shim(tools, "curl", f'case "$2" in {RAW}*) cp "{ROOT}/${{2#{RAW}}}" "$4";; *) exit 1;; esac')
    env = {**os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
           "PYTHONPATH": os.pathsep.join([str(Path(marshal_ai.__file__).parent.parent), str(project)])}
    return project, env


def _run(command, project, env):
    done = subprocess.run(command, cwd=project, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=120)
    assert done.returncode == 0, f"{command}\n{done.stdout}\n{done.stderr}"


def _check_yaml(text, project):
    import yaml

    jsonschema = pytest.importorskip("jsonschema")
    name = re.match(r"# (\S+\.yaml)\n", text).group(1)  # a YAML block starts by naming its file
    (project / name).write_text(text)
    settings = name == "marshal.yaml"
    jsonschema.Draft7Validator(settings_schema() if settings else policy_schema()).validate(yaml.safe_load(text))
    (load_settings if settings else marshal_ai.load_policies)(str(project / name))


def _python(text, project, env):
    for marker, module, around in (("govern_tools(", "agents", _OPENAI), ("create_agent(", "langchain", _LANGCHAIN)):
        if marker in text:
            if importlib.util.find_spec(module) is None:
                return
            text = around[0] + text + around[1]
    named = re.match(r"# (\w+\.py)\n", text)
    script = project / (named.group(1) if named else "block.py")
    script.write_text(text)
    _run([sys.executable, str(script)], project, env)


@pytest.mark.skipif(os.name == "nt", reason="the shell blocks are for a POSIX shell")
@pytest.mark.parametrize("document", DOCS)
def test_every_block_runs(document, sandbox):
    project, env = sandbox
    if document == "docs/getting-started/ai-assistants.md":  # its commands are for a project that already has rules
        _run(["marshal-ai", "init", "policies.yaml", "--tool", "refund=irreversible"], project, env)
        (project / "marshal.yaml").write_text(
            "policy: policies.yaml\ntrails: {app: audit.db}\ntools: {refund: [irreversible]}\n")
    blocks = BLOCK.findall((ROOT / document).read_text(encoding="utf-8"))
    assert blocks
    for language, text in blocks:
        if language == "python":
            _python(text, project, env)
        elif language == "yaml":
            _check_yaml(text, project)
        elif language == "bash" and re.search(r"^(uv|uvx|\.venv/|python3 scripts/)", text, re.M):
            # Contributor commands: running them here would reinstall or recurse.
            for path in re.findall(r"(?:^| )((?:tests|scripts|src)(?:/[\w.]+)*)", text):
                assert (ROOT / path).exists(), path
        elif language == "bash":
            _run(["sh", "-eu", "-c", text], project, env)
        else:
            assert language == "text" and text.startswith("# yaml-language-server: $schema="), (language, text)


def test_the_schema_line_works_for_a_saved_schema(sandbox):
    project, env = sandbox
    _run(["sh", "-eu", "-c", "marshal-ai schema > policy.schema.json"], project, env)
    assert json.loads((project / "policy.schema.json").read_text()) == policy_schema()


def test_links_to_our_own_files_exist():
    for document in DOCS:
        here = (ROOT / document).parent
        for link in re.findall(r"\]\(([^)#]+)", (ROOT / document).read_text(encoding="utf-8")):
            if link.startswith("https://github.com/Aryan-Madaan/marshal/blob/master/"):
                assert (ROOT / link.split("/blob/master/")[1]).is_file(), link
            elif not link.startswith("http"):
                assert (here / link).is_file(), f"{document}: {link}"


def test_the_skill_and_agent_files_are_well_formed():
    import yaml

    skill = (ROOT / "skills/add-marshal/SKILL.md").read_text(encoding="utf-8")
    front = yaml.safe_load(skill.split("---\n")[1])
    assert skill.startswith("---\n") and front["name"] == "add-marshal" and len(front["description"]) <= 1024
    assert len(skill.splitlines()) < 500
    assert len((ROOT / "AGENTS.md").read_text(encoding="utf-8").splitlines()) <= 150
    assert json.loads((ROOT / ".gemini/settings.json").read_text())["context"]["fileName"] == ["AGENTS.md"]


def _llms():
    spec = importlib.util.spec_from_file_location("build_llms", ROOT / "scripts" / "build_llms.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_llms_files_are_up_to_date():
    for name, text in _llms().build().items():
        assert (ROOT / "landing" / name).read_text(encoding="utf-8") == text, "run: python3 scripts/build_llms.py"


def test_llms_index_lists_every_guide():
    listed = {path for files in _llms().SECTIONS.values() for path in files}
    guides = {p.relative_to(ROOT).as_posix() for p in (ROOT / "docs").rglob("*.md")}
    assert {p for p in guides if not p.startswith(("docs/design/", "docs/project/"))} <= listed
    index = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
    assert [p for p in guides if not p.startswith("docs/design/") and p != "docs/README.md"
            and f"({p.removeprefix('docs/')})" not in index] == []
    assert all((ROOT / path).is_file() for path in listed)


def test_every_example_is_listed_and_every_command_has_a_guide():
    """So a release can't add a feature and leave its example or guide behind."""
    import argparse

    from marshal_ai.cli import build_parser

    index = (ROOT / "examples" / "README.md").read_text(encoding="utf-8")
    listed = set(re.findall(r"\]\(([\w]+\.(?:py|yaml))\)", index))
    there = {p.name for p in (ROOT / "examples").iterdir() if p.suffix in (".py", ".yaml")}
    assert listed == there

    guides = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "docs").rglob("*.md"))
    subparsers = next(a for a in build_parser()._actions if isinstance(a, argparse._SubParsersAction))
    assert [c for c in subparsers.choices if not re.search(rf"marshal-ai {re.escape(c)}\b", guides)] == []
