"""The guided setup, the settings file, and the commands that now need no flags."""

import json
import os
import sys
import time
from pathlib import Path

import pytest

from marshal_ai import load_project, setup_guide
from marshal_ai.cli import main
from marshal_ai.quarantine import Quarantine
from marshal_ai.setup_guide import find_tools, guess_traits, load_settings

pytest.importorskip("yaml")

APP = '''
from agents import function_tool

@function_tool
def get_customer(customer_id): ...

@function_tool
def send_email(to, body): ...

@function_tool
def refund_order(order_id): ...

raise SystemExit("project code must never be run")
'''


@pytest.fixture
def project(tmp_path, monkeypatch):
    folder = tmp_path / "shop"
    folder.mkdir()
    (folder / "app.py").write_text(APP)
    monkeypatch.chdir(folder)
    return folder


def answer(monkeypatch, *answers):
    """Run the guide answering each prompt in turn; returns the prompts seen."""
    prompts = []
    left = list(answers)

    def fake_input(prompt=""):
        prompts.append(prompt)
        print(prompt)
        assert left, f"an unexpected question: {prompt!r}"
        reply = left.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    return prompts


def run(argv=()):
    try:
        main(list(argv))
    except SystemExit as exc:
        return exc.code
    return 0


def listing(folder):
    return sorted(p.name for p in folder.iterdir())


def test_defaults_only_takes_three_presses_and_everything_then_works_without_flags(project, monkeypatch, capsys):
    prompts = answer(monkeypatch, "", "", "")
    assert run() == 0
    assert len(prompts) == 3
    out = capsys.readouterr().out
    assert "get_customer" in out and "guess" in out and "ONE THING LEFT" in out
    assert "\\x{" not in out  # no escaped newline or other leftover in what the guide itself writes
    assert listing(project) == ["app.py", "marshal.yaml", "policies.yaml", "quarantine.db"]
    settings = load_settings("marshal.yaml")
    assert settings["contain"] == "off"
    assert settings["tools"] == {
        "get_customer": ["reads_private"], "send_email": ["sends_out"], "refund_order": ["irreversible"]}
    assert run(["redteam"]) == 0
    assert "Testing with the tools" in capsys.readouterr().err
    assert run(["scan"]) == 0

    # The printed code works as it is, and what it records is what `defend` reads.
    assert "marshal = load_project()" in out
    marshal = load_project()
    capsys.readouterr()
    assert run(["defend"]) == 2  # started, but no action recorded yet
    assert "NO TRAIL YET" in capsys.readouterr().out
    assert marshal.run_tool("chat-1", lambda **kw: "ok", "get_customer", {"customer_id": "1"}) == "ok"
    capsys.readouterr()
    assert run(["defend"]) == 0
    assert "Nothing suspicious found" in capsys.readouterr().out


def test_customised_walk(project, monkeypatch, capsys):
    # change tool 1, remove tool 3, add one, a bad host then a good one, stop agents
    answer(monkeypatch, "1", "1,2", "-3", "+delete_file", "", "", "https://x", "api.shop.example", "2")
    assert run() == 0
    assert "not a website name" in capsys.readouterr().out
    settings = load_settings("marshal.yaml")
    assert settings["contain"] == "high"
    assert settings["tools"] == {
        "get_customer": ["reads_outside", "reads_private"], "send_email": ["sends_out"],
        "delete_file": ["irreversible"]}
    assert "api.shop.example" in (project / "policies.yaml").read_text()


def test_no_tools_in_code_and_none_typed_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    answer(monkeypatch, "")
    assert run() == 0
    assert listing(tmp_path) == []


@pytest.mark.parametrize("answers", [[], [""], ["", ""]])
@pytest.mark.parametrize("stop", [KeyboardInterrupt, EOFError])
def test_interrupt_leaves_nothing(project, monkeypatch, capsys, answers, stop):
    answer(monkeypatch, *answers, stop())
    assert run() == 1
    assert "Stopped" in capsys.readouterr().out
    assert listing(project) == ["app.py"]


def test_interrupt_while_writing_leaves_nothing(project, monkeypatch):
    real, calls = os.replace, []

    def replace(src, dst):
        calls.append(dst)
        if len(calls) == 2:
            raise KeyboardInterrupt
        real(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    answer(monkeypatch, "", "", "")
    assert run() == 1
    assert listing(project) == ["app.py"]


def test_an_existing_policy_file_is_kept_unless_asked(project, monkeypatch):
    main(["init", "policies.yaml", "--tool", "send_email=sends_out"])
    before = (project / "policies.yaml").read_text()
    answer(monkeypatch, "", "")
    assert run() == 0
    assert (project / "policies.yaml").read_text() == before
    (project / "marshal.yaml").unlink()
    answer(monkeypatch, "2", "", "", "")
    assert run() == 0
    assert (project / "policies.yaml.bak").read_text() == before
    assert (project / "policies.yaml").read_text() != before


def test_rerun_menu(project, monkeypatch, capsys):
    answer(monkeypatch, "", "", "")
    run()
    files = {p.name: p.read_bytes() for p in project.iterdir()}
    capsys.readouterr()

    answer(monkeypatch, "")  # check again
    assert run() == 0
    assert "Checking this project" in capsys.readouterr().out
    answer(monkeypatch, "2", "")  # change rules, but do not replace
    assert run() == 0
    answer(monkeypatch, "3")  # what is happening
    assert run() == 2
    out = capsys.readouterr().out
    assert "NO TRAIL YET" in out and "\\x{" not in out
    answer(monkeypatch, "4", "")  # settings, leave it
    assert run() == 0
    answer(monkeypatch, "q")
    assert run() == 0
    assert {p.name: p.read_bytes() for p in project.iterdir()} == files

    answer(monkeypatch, "4", "1", "y")
    assert run() == 0
    assert load_settings("marshal.yaml")["contain"] == "high"

    old = (project / "policies.yaml").read_text()
    answer(monkeypatch, "2", "y", "+fetch_url", "", "", "")
    assert run() == 0
    assert (project / "policies.yaml.bak").read_text() == old
    assert "fetch_url" in load_settings("marshal.yaml")["tools"]
    assert load_settings("marshal.yaml")["contain"] == "high"


def test_change_rules_keeps_allowed_websites(project, monkeypatch):
    answer(monkeypatch, "", "api.shop.example", "")
    run()
    answer(monkeypatch, "2", "y", "", "")
    assert run() == 0
    assert "api.shop.example" in (project / "policies.yaml").read_text()


def test_without_a_terminal_it_prints_usage_and_exits_2(project, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("asked a question"))
    assert run() == 2
    assert "usage: marshal-ai" in capsys.readouterr().err
    assert listing(project) == ["app.py"]


def test_hostile_names(tmp_path, monkeypatch, capsys):
    (tmp_path / "evil\x1b[2J\nname.py").write_text(
        'Tool(name="ok_tool")\nTool(name="bad\\x1b[31m")\nTool(name="a\\nDONE.")\nTool(name="x" * 3)\n')
    (tmp_path / "broken.py").write_text("def tool(:")
    monkeypatch.chdir(tmp_path)
    assert find_tools() == ({"ok_tool": "evil\x1b[2J\nname.py"}, 2)
    answer(monkeypatch, "+\x1b[2J", "", "")
    assert run() == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "evil\\x{1b}[2J\\x{a}name.py" in out
    assert list(load_settings("marshal.yaml")["tools"]) == ["ok_tool"]


def test_find_tools_covers_the_common_ways_of_declaring_them(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text(
        '@mcp.tool(name="renamed")\ndef one(): ...\n'
        '@tool("also_renamed")\ndef two(): ...\n'
        'def plain(): ...\nAgent(tools=[plain, imported_elsewhere])\n'
        'SCHEMAS = [{"name": "from_schema", "input_schema": {}}, {"name": "a person"}]\n'
        'ToolGuard(x, policy=p, tool_name="guarded")\n')
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "b.py").write_text("@tool\ndef only_in_tests(): ...\n")
    monkeypatch.chdir(tmp_path)
    assert set(find_tools()[0]) == {"renamed", "also_renamed", "plain", "from_schema", "guarded"}


@pytest.mark.parametrize("name, traits", [
    ("send_email", ["sends_out"]), ("get_customer", ["reads_private"]), ("deleteAccount", ["irreversible"]),
    ("read_inbox", ["reads_private", "reads_outside"]), ("fetchURL", ["reads_outside", "sends_out"]),
    ("update_profile", ["changes_things"]), ("calculator", ["none"]),
    ("run_command", ["unsure"]), ("get_thing", ["unsure"]), ("frobnicate", ["unsure"]), ("_", ["unsure"]),
])
def test_guesses(name, traits):
    assert guess_traits(name) == traits


@pytest.mark.parametrize("text, message", [
    ("colour: red", "unknown setting"), ("version: 2", "version"), ("contain: on", "contain"),
    ("contain: sometimes", "contain"), ("window_seconds: '900'", "window_seconds"), ("window_seconds: 0", "window"),
    ("window_seconds: .inf", "window"), ("never_contain: [billing]", "never_contain"), ("trails: {}", "trails"),
    ("trails: [a.db]", "trails"), ("trails: {'a b': x.db}", "trails"), ("trails: {a: 1}", "trails.a"),
    ("policy: app.py", "policy"), ("policy: ../p.yaml", "outside"), ("quarantine: /tmp/q.db", "outside"),
    ("alerts: ../../a.db", "outside"), ("quarantine: q.txt", "quarantine"), ("tools: {x: [magic]}", "tools"),
    ("tools: {x: sends_out}", "tools"), ('alerts: "a\\n.db"', "alerts"), ("- a", "expected"),
    ("contain: &a off\nscan_fail_on: *a", "alias"),
])
def test_settings_are_strict(tmp_path, monkeypatch, capsys, text, message):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "marshal.yaml").write_text(text)
    for command in (["scan"], ["defend"], ["redteam"]):
        assert run(command) == 2
        err = capsys.readouterr().err
        assert "marshal.yaml" in err and message in err


def test_a_link_out_of_the_folder_is_refused(project, tmp_path):
    (project / "marshal.yaml").write_text("quarantine: q.db")
    (project / "q.db.audit.jsonl").symlink_to(tmp_path / "victim")
    assert run(["defend", "x.db"]) == 2
    assert not (tmp_path / "victim").exists()


def test_json_settings_need_no_yaml_and_parents_are_not_searched(project, monkeypatch, capsys):
    (project / "marshal.json").write_text(json.dumps({"scan_fail_on": "low", "contain": "off"}))
    monkeypatch.setitem(sys.modules, "yaml", None)
    assert load_settings("marshal.json")["scan_fail_on"] == "low"
    (project / "sub").mkdir()
    monkeypatch.chdir(project / "sub")
    assert run(["scan"]) == 0
    assert "Using settings" not in capsys.readouterr().err


def test_both_settings_files_is_an_error(project, capsys):
    (project / "marshal.json").write_text("{}")
    (project / "marshal.yaml").write_text("")
    assert run(["scan"]) == 2
    assert "keep one" in capsys.readouterr().err


def test_scan_fail_on_from_the_file_and_the_flag_wins(project, capsys):
    (project / "mcp.json").write_text('{"mcpServers": {"x": {"command": "npx", "args": ["some-package"]}}}')
    (project / "marshal.yaml").write_text("scan_fail_on: low")
    assert run(["scan"]) == 1
    assert "Fails on low" in capsys.readouterr().err
    assert run(["scan", "--fail-on", "critical"]) == 0
    capsys.readouterr()
    assert run(["scan", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"]  # the notice goes to stderr


def _attacked_trail(path):
    """Three refused leaks by one agent: a high-severity finding."""
    from marshal_ai.sinks import SQLiteAuditSink
    from marshal_ai.tools import ToolCallEntry

    sink = SQLiteAuditSink(path)
    now = time.time()
    for i in range(3):
        sink.write(ToolCallEntry(
            principal_id="bot", tool_name="send_email", risk_tier="low", outcome="deny",
            reason=f"egress to non-allowlisted host(s): {i}.evil.test", arguments={"n": i}, timestamp=now - 10 + i))
    sink.close()


def test_defend_uses_the_settings_and_flags_win(project, capsys):
    _attacked_trail("audit.db")
    Quarantine("quarantine.db").close()
    (project / "marshal.yaml").write_text(
        "trails: {app: audit.db}\nquarantine: quarantine.db\ncontain: high\nnever_contain: ['agent:other']")

    assert run(["defend", "--contain", "off"]) == 1
    assert "Would quarantine agent bot" in capsys.readouterr().out
    assert run(["defend", "--never", "agent:bot"]) == 1
    assert "never-contain" in capsys.readouterr().out
    assert run(["defend", "--window", "1"]) == 0
    assert "Nothing suspicious" in capsys.readouterr().out

    assert run(["defend"]) == 1
    captured = capsys.readouterr()
    assert "QUARANTINED agent bot" in captured.out
    assert "will be stopped" in captured.err and "agent:other" in captured.err


def test_a_trail_given_by_hand_replaces_the_settings_ones(project, capsys):
    _attacked_trail("other.db")
    (project / "marshal.yaml").write_text("trails: {app: audit.db}")
    assert run(["defend", "other.db"]) == 1
    assert "audit.db" not in capsys.readouterr().out


@pytest.mark.parametrize("make", [
    lambda: None,
    lambda: Path("audit.jsonl").write_text(""),
    lambda: __import__("marshal_ai.sinks").sinks.SQLiteAuditSink("audit.jsonl.db").close(),
])
def test_no_trail_is_never_reported_as_all_quiet(project, capsys, make):
    make()
    name = "audit.jsonl.db" if Path("audit.jsonl.db").exists() else "audit.jsonl"
    (project / "marshal.yaml").write_text(f"trails: {{app: {name}}}\nalerts: alerts.db")
    assert run(["defend"]) == 2
    out = capsys.readouterr().out
    assert "NO TRAIL YET" in out and "Nothing suspicious" not in out
    assert not Path("alerts.db").exists()
    # Once watched, the alerts are kept up to date, and it still does not claim all is well.
    setup_guide.sqlite3.connect("alerts.db").close()
    assert run(["defend"]) in (0, 2)
    assert "Nothing suspicious" not in capsys.readouterr().out


def test_no_settings_and_no_trail(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert run(["defend"]) == 2
    assert "Run `marshal-ai`" in capsys.readouterr().out
    assert run(["redteam"]) == 2
    assert "no rules file" in capsys.readouterr().err


def test_a_folder_of_logs_in_the_settings_is_passed_on_to_defend(project, capsys):
    (project / "logs").mkdir()
    (project / "logs" / "auth.log").write_text(
        "2027-01-01T00:00:00Z host sshd[1]: Accepted password for ann from 10.0.0.1 port 22 ssh2\n")
    (project / "marshal.yaml").write_text("trails: {onprem: logs}")
    assert run(["defend"]) in (0, 1)
    assert "Read onprem: 1 log record(s)" in capsys.readouterr().out
    (project / "empty.log").write_text("")
    (project / "marshal.yaml").write_text("trails: {onprem: empty.log}")
    assert run(["defend"]) == 2
    assert "NO TRAIL" not in capsys.readouterr().out
