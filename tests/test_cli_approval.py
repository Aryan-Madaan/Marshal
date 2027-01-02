"""Parallel tool calls ask at one terminal: each answer has to belong to the prompt above it."""

import threading
import time
from types import SimpleNamespace

from marshal_ai import Principal
from marshal_ai.tools import CLIApprovalHandler


def test_cli_prompts_are_asked_one_at_a_time(monkeypatch):
    shown = []

    def fake_print(text):
        shown.append(text.split("wants to call ")[1].split("(")[0])

    def fake_input(prompt):
        time.sleep(0.05)  # room for another thread to print over this prompt
        return "y" if shown[-1] == "safe" else "n"

    monkeypatch.setattr("builtins.print", fake_print)
    monkeypatch.setattr("builtins.input", fake_input)
    answers = {}

    def ask(name):
        request = SimpleNamespace(principal=Principal(id="a"), tool_name=name, risk_tier="high", approval_reason="")
        answers[name] = CLIApprovalHandler().request_approval(request, {})

    threads = [threading.Thread(target=ask, args=(name,)) for name in ("safe", "drop_table", "wipe")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert answers == {"safe": True, "drop_table": False, "wipe": False}
