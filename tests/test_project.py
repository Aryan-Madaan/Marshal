"""Connecting with `load_project`, stopping everything, and the record of which copy ran."""

import pytest

from marshal_ai import (
    AllowlistModelPolicy, ApprovalHandler, InMemoryAuditSink, ModelCallDenied, ModelCandidate, ModelGuard,
    PolicyConfigError, Principal, Quarantine, QuarantineModelPolicy, QuarantineToolPolicy, RiskTierPolicy,
    SQLiteAuditSink, StartEntry, ToolCallDenied, ToolGuard, __version__, load_project, starter,
)
from marshal_ai.cli import main
from marshal_ai.project import code_fingerprint

pytest.importorskip("yaml")


def run(*argv):
    try:
        main(list(argv))
    except SystemExit as exc:
        return exc.code
    return 0


@pytest.fixture
def project(tmp_path, monkeypatch):
    tools = {"get_order": ["reads_private"], "refund": ["irreversible"]}
    (tmp_path / "policies.yaml").write_text(starter.starter_policy(tools, []))
    (tmp_path / "marshal.yaml").write_text(
        "policy: policies.yaml\ntrails: {app: audit.db}\nquarantine: quarantine.db\n"
        "tools: {get_order: [reads_private], refund: [irreversible]}\n")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_stop_and_resume_everything(project, capsys):
    marshal = load_project()
    call = lambda: marshal.run_tool("chat-1", lambda: "ok", "get_order", {})  # noqa: E731
    assert call() == "ok"
    assert run("stop", "--reason", "INC-7", "--as", "ann") == 0
    assert "STOPPED" in capsys.readouterr().out
    with pytest.raises(ToolCallDenied, match="everything is stopped: INC-7"):
        call()
    assert run("resume", "--as", "bob") == 0
    assert call() == "ok"
    assert run("resume") == 2
    capsys.readouterr()
    assert run("quarantine", "history", "quarantine.db") == 0
    out = capsys.readouterr().out
    assert "by ann" in out and "INC-7" in out and "by bob" in out
    # and in the same tamper-evident trail as the agent's actions
    log = SQLiteAuditSink("audit.db")
    stops = [(e.action, e.principal_id) for e in log.all_entries() if e.to_dict()["kind"] == "quarantine"]
    assert stops == [("quarantine", "ann"), ("release", "bob")]
    assert log.verify().ok


def test_stop_never_claims_success_for_a_file_nobody_checks(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert run("stop") == 2
    assert run("stop", "typo.db") == 2
    assert "NOTHING WAS CHANGED" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_stop_covers_models_and_fallbacks(tmp_path):
    q = Quarantine(tmp_path / "q.db")
    policy = QuarantineModelPolicy(AllowlistModelPolicy({"chat": [ModelCandidate("m1"), ModelCandidate("m2")]}), q)
    q.quarantine("all", "everything", reason="x", by="ann")
    guard = ModelGuard(policy=policy)
    with pytest.raises(ModelCallDenied, match="everything is stopped"):
        guard.resolve(Principal("a"), "chat")
    with pytest.raises(ValueError):
        q.quarantine("all", "some", reason="x", by="ann")


@pytest.mark.parametrize("subject", [("all", "everything"), ("agent", "bot"), ("tool", "refund")])
def test_a_stop_made_while_an_approval_was_pending_wins(tmp_path, subject):
    q = Quarantine(tmp_path / "q.db")

    class StoppedMeanwhile(ApprovalHandler):
        identity = "ann"

        def request_approval(self, request, redacted_arguments):
            q.quarantine(*subject, reason="INC-8", by="bob")
            return True

    class Outer(QuarantineToolPolicy.__mro__[1]):  # any other wrapper around it passes the question on
        pass

    sink, ran = InMemoryAuditSink(), []
    policy = Outer(QuarantineToolPolicy(RiskTierPolicy({"high": "require_approval"}), q))
    guard = ToolGuard(lambda: ran.append(1), policy=policy, tool_name="refund", audit_sink=sink,
                      approval_handler=StoppedMeanwhile())
    with pytest.raises(ToolCallDenied, match="INC-8"):
        guard.call(Principal("bot"), {}, risk_tier="high")
    assert ran == [] and [e.outcome for e in sink.all_entries()] == ["deny"]


def test_each_start_records_which_copy_and_rules_were_running(project, capsys):
    marshal = load_project()
    (start,) = marshal.audit_sink.all_entries()
    assert isinstance(start, StartEntry)
    assert (start.marshal_version, start.code_fingerprint, start.policy_version) == (
        __version__, code_fingerprint(), marshal.policies.version)
    assert run("about") == 0
    out = capsys.readouterr().out
    assert code_fingerprint() in out and "malicious copy" in out


def test_unlisted_tool_is_refused_and_paths_follow_the_settings_file(project, tmp_path, monkeypatch):
    monkeypatch.chdir("/")
    marshal = load_project(tmp_path / "marshal.yaml")
    with pytest.raises(ToolCallDenied):
        marshal.run_tool("chat-1", lambda: "ok", "drop_tables", {})
    assert (tmp_path / "audit.db").is_file()


@pytest.mark.parametrize("old, new", [
    ("tools: {", "never_contain: []\n#"), ("policy: policies.yaml", ""), ("app: audit.db", "app: ../audit.db"),
    ("app: audit.db", "other: audit.db"), ("policies.yaml", "missing.yaml"),
])
def test_an_agent_never_starts_without_its_rules(project, old, new):
    settings = project / "marshal.yaml"
    settings.write_text(settings.read_text().replace(old, new))
    with pytest.raises(PolicyConfigError):
        load_project()
