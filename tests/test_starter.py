import builtins
import copy
import io
import itertools
import json
import shlex
import sys

import pytest

from marshal_ai import AutoApprove, Principal, ToolCallDenied, ToolGuard, load_policies
from marshal_ai.cli import main
from marshal_ai.models import ModelCallRequest
from marshal_ai.redteam import RedTeamTargets, run_redteam
from marshal_ai.starter import TRAITS, _normalize, _targets, check_policy_file, risk_tiers, starter_policy

yaml = pytest.importorskip("yaml")

SHOP = {
    "send_email": ["sends_out"], "fetch_url": ["reads_outside"], "query_crm": ["reads_private"],
    "refund": ["irreversible"],
}
SHOP_FLAGS = [f"--tool={name}={traits[0]}" for name, traits in SHOP.items()]
EVERY_TRAIT_SET = [list(c) for n in range(1, len(TRAITS) + 1) for c in itertools.combinations(TRAITS, n)]
EVERY_TRAIT_SET += [["none"], ["unsure"]]
# "changes_things" next to another trait changes no rule (proved below), so
# these cover every set in EVERY_TRAIT_SET without replaying the same checks.
DISTINCT_TRAIT_SETS = [s for s in EVERY_TRAIT_SET if len(s) == 1 or "changes_things" not in s]


def write(tmp_path, tools=SHOP, name="p.yaml", **kwargs):
    path = tmp_path / name
    path.write_text(starter_policy(tools, **kwargs), encoding="utf-8")
    return path


def call(path, name, args=None, tier=None, tool_name=None, approve=False, policy=None):
    guard = ToolGuard(
        lambda **kw: "ran", policy=policy or load_policies(path).tool_policy, tool_name=name,
        approval_handler=AutoApprove(approve=approve),
    )
    kwargs = {} if tier == "omit" else {"risk_tier": tier or f"tool:{tool_name or name}"}
    return guard.call(Principal("agent/1"), args or {}, **kwargs)


_PASSED: set = set()


def assert_check_passes(path, tools, targets=None):
    """Every file is generated and built, but an identical check is not replayed.
    Nothing is sampled: the check is deterministic, starts from fresh state and
    only ever calls the tools named in its targets, so two files with the same
    targets that agree on everything except comments and uncalled tools' entries
    must give the same report."""
    rules = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert load_policies(rules).tool_policy is not None
    seen = copy.deepcopy(rules)  # what can affect the result
    used = targets or _targets(_normalize(tools))
    called = {used.get(role) for role in ("send_external", "read_untrusted", "read_private", "destructive")}
    tiers = seen["tool_policy"]["base"]["tiers"]
    egress, capabilities = (
        next(w for w in seen["tool_policy"]["wrappers"] if w["type"] == kind) for kind in ("egress", "lethal_trifecta")
    )
    if "send_external" not in used:  # the only target that is ever given a web address
        del egress["allowed_hosts"]
    for name in set(tools) - called:
        if f"tool:{name}" not in (used["default_tier"], used.get("destructive_tier")):
            del tiers[f"tool:{name}"]
        capabilities["tool_capabilities"].pop(name, None)
    key = json.dumps([seen, used], sort_keys=True)
    if key in _PASSED:
        return
    if targets is None:
        report = check_policy_file(path, tools)
    else:
        report = run_redteam(tool_policy=lambda: load_policies(rules).tool_policy, targets=RedTeamTargets(**targets))
    assert report.passed, (tools, used, [r for r in report.results if r.passed is False])
    _PASSED.add(key)


def reason_for(path, name, **kwargs):
    with pytest.raises(ToolCallDenied) as denied:
        call(path, name, **kwargs)
    return denied.value.reason


# -- every combination of traits passes every applicable scenario --------------


def test_changes_things_never_changes_a_rule():
    def rules(traits):
        return [line for line in starter_policy({"t": traits}).splitlines() if not line.lstrip().startswith("#")]

    for traits in EVERY_TRAIT_SET:
        if "changes_things" in traits:
            assert rules(traits) == rules([t for t in traits if t != "changes_things"] or ["none"]), traits


@pytest.mark.parametrize("hosts", [[], ["*.ourco.example"]])
def test_every_single_tool_trait_set_passes(tmp_path, hosts):
    for i, traits in enumerate(DISTINCT_TRAIT_SETS):
        tools = {"the_tool": traits}
        assert_check_passes(write(tmp_path, tools, f"{i}.yaml", allowed_hosts=hosts), tools)


def test_every_combination_of_traits_across_tools_passes(tmp_path):
    # Which roles an agent's tools fill decides which scenarios apply: every mix of them, one tool per trait.
    singles = [[t] for t in TRAITS] + [["unsure"]]
    index = 0
    for n in range(1, len(singles) + 1):
        for combo in itertools.combinations(singles, n):
            tools = {f"tool_{traits[0]}": traits for traits in combo}
            index += 1
            assert_check_passes(write(tmp_path, tools, "combo.yaml"), tools)
    assert index == 2**len(singles) - 1


@pytest.mark.parametrize("traits", DISTINCT_TRAIT_SETS)
def test_each_traited_tool_is_covered_in_every_role_it_can_play(tmp_path, traits):
    # check_policy_file tries one tool per role; here the odd tool is each role in turn.
    tools = {**SHOP, "odd": traits}
    path = write(tmp_path, tools, allowed_hosts=["ourco.example"])
    roles = {"sends_out": "send_external", "reads_outside": "read_untrusted", "reads_private": "read_private",
             "irreversible": "destructive"}
    targets = {"send_external": "send_email", "read_untrusted": "fetch_url", "read_private": "query_crm",
               "destructive": "refund", "destructive_tier": "tool:refund", "default_tier": "tool:send_email"}
    for trait, role in roles.items():
        if trait in traits:
            these = {**targets, role: "odd"}
            if role == "destructive":
                these["destructive_tier"] = "tool:odd"
            assert_check_passes(path, tools, these)


# -- fail closed ---------------------------------------------------------------


def test_tiers_are_bound_to_tool_names_and_everything_else_is_refused(tmp_path):
    path = write(tmp_path)
    assert risk_tiers(SHOP)["refund"] == "tool:refund"
    assert call(path, "query_crm") == "ran"
    assert call(path, "refund", approve=True) == "ran"
    assert reason_for(path, "refund") == "approval declined"
    # Forgotten argument (ToolGuard's default "low"), typo, and an unlisted tool.
    assert "default 'deny'" in reason_for(path, "refund", tier="omit")
    assert "default 'deny'" in reason_for(path, "refund", tier="tool:refnd")
    assert "default 'deny'" in reason_for(path, "drop_database")


def test_a_tool_named_like_a_common_tier_does_not_open_it(tmp_path):
    path = write(tmp_path, {"low": ["none"], "refund": ["irreversible"]})
    assert "default 'deny'" in reason_for(path, "refund", tier="omit")


def test_unsure_tool_needs_approval(tmp_path):
    for traits in (["unsure"], []):
        path = write(tmp_path, {"mystery": traits})
        assert reason_for(path, "mystery") == "approval declined"


def test_tool_allowed_by_hand_without_capabilities_still_asks_a_person(tmp_path):
    path = write(tmp_path)
    path.write_text(path.read_text().replace('"tool:send_email": allow', '"tool:send_email": allow\n'
                                             '      "tool:added_later": allow'))
    assert reason_for(path, "added_later") == "approval declined"


def test_no_hosts_refuses_every_web_address(tmp_path):
    path = write(tmp_path)
    assert "egress" in reason_for(path, "send_email", args={"body": "see https://example.com/x"})
    path = write(tmp_path, allowed_hosts=["*.ourco.example"])
    assert call(path, "send_email", args={"body": "see https://help.ourco.example/x"}) == "ran"


def test_untrusted_plus_private_then_send_needs_approval(tmp_path):
    path = write(tmp_path)
    policy = load_policies(path).tool_policy
    call(path, "fetch_url", policy=policy)
    call(path, "query_crm", policy=policy)
    assert reason_for(path, "send_email", policy=policy) == "approval declined"


def test_retrieval_hides_unlabelled_documents(tmp_path):
    loaded = load_policies(write(tmp_path))
    assert not loaded.retrieval_policy.evaluate(Principal("a"), {}).allowed
    assert loaded.flow_tracker is not None


# -- every rule, explained -----------------------------------------------------


def test_every_required_rule_is_present_and_commented(tmp_path):
    text = starter_policy(SHOP, ["ourco.example"])
    lines = text.splitlines()
    for rule in ("risk_tier", '"sensitive_data"', '"egress"', "lethal_trifecta", '"runaway_agent"', '"rate_limit"',
                 '"circuit_breaker"', '"flow_labels"', '"delegated"', '"attribute"'):
        rule = rule.strip('"')
        found = [i for i, line in enumerate(lines) if line.strip().removeprefix("- ") == f"type: {rule}"]
        assert found, rule
        for i in found:
            assert lines[i - 1].strip().startswith("#"), rule


# -- prices are never invented -------------------------------------------------


def test_budget_without_prices_is_only_a_commented_block(tmp_path):
    path = write(tmp_path, daily_budget_usd=5)
    assert load_policies(path).model_policy is None
    text = path.read_text()
    assert "NOT ACTIVE" in text and "#       limit_usd: 5.0" in text
    assert "[INPUT_PRICE, OUTPUT_PRICE]" in text


def test_commented_block_loads_once_filled_in_and_not_before(tmp_path):
    text = write(tmp_path).read_text()
    block = text[text.index("# model_policy:"):]
    body = "\n".join(line[2:] for line in block.splitlines())
    unfilled = tmp_path / "unfilled.yaml"
    unfilled.write_text(body)
    with pytest.raises(Exception):
        load_policies(unfilled)
    for word, value in (("YOUR_MODEL_NAME", "m"), ("INPUT_PRICE", "0.001"), ("OUTPUT_PRICE", "0.002"),
                        ("YOUR_DAILY_LIMIT_IN_USD", "5")):
        body = body.replace(word, value)
    unfilled.write_text(body)
    assert load_policies(unfilled).model_policy is not None


def test_budget_with_prices_is_enforced_per_million_tokens(tmp_path):
    path = write(tmp_path, daily_budget_usd=1, model_prices={"my-model": (2.0, 0.00001)})
    assert "0.002" in path.read_text() and "e-0" not in path.read_text().split("pricing:")[1]
    policy = load_policies(path).model_policy
    agent = Principal("a")

    def resolve(model="my-model"):
        return policy.resolve(ModelCallRequest(logical_name=model, principal=agent)).outcome

    assert resolve() == "allow"
    assert resolve("another-model") == "deny"
    policy.record_usage(agent, "my-model", 499_000, 0)
    assert resolve() == "allow"
    policy.record_usage(agent, "my-model", 2_000, 0)
    assert resolve() == "deny"


@pytest.mark.parametrize("kwargs", [
    {"daily_budget_usd": float("nan")}, {"daily_budget_usd": float("inf")}, {"daily_budget_usd": 0},
    {"daily_budget_usd": 5, "model_prices": {"m": (-1, 1)}}, {"model_prices": {"m": (1, 1)}},
    {"allowed_hosts": ["https://ourco.example"]}, {"allowed_hosts": ["*.com"]}, {"allowed_hosts": ["*"]},
    {"allowed_hosts": ["ourco.example:443"]},
])
def test_bad_values_are_refused(kwargs):
    with pytest.raises(ValueError):
        starter_policy(SHOP, **kwargs)


@pytest.mark.parametrize("tools", [{}, {"": []}, {"a": ["sends"]}, {"a": ["none", "sends_out"]}, {"\ud800": []}])
def test_bad_tools_are_refused(tools):
    with pytest.raises(ValueError):
        starter_policy(tools)


# -- hostile names survive the trip through YAML -------------------------------

HOSTILE = [
    "a: b", 'say "hi"', "it's", "line\nbreak", "cr\r\nlf", "# not a comment", "x #y", "*anchor", "&anchor", "yes",
    "no", "null", "1", "1e5", "- item", "{a: 1}", "[1]", "back\\slash", "tab\tname", "nul\x00byte", "bell\x07",
    "del\x7f", "nel\x85x", "sep\u2028x", "\ufeffbom", "bidi\u202ex", "tag\U000e0041", "café 送信 🚀",
    "non\uffffchar", "a=b", "|", ">", "%x", "@x", "`x", "!!python/object", "<<", "  padded  ", "n" * 200,
    'evil": allow\n      "tool:anything": allow',
]


def test_hostile_names_round_trip(tmp_path):
    tools = {name: ["sends_out"] for name in HOSTILE}
    path = write(tmp_path, tools, daily_budget_usd=1, model_prices={name: (1, 1) for name in HOSTILE})
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert data["tool_policy"]["base"]["tiers"] == {f"tool:{name}": "allow" for name in HOSTILE}
    assert list(data["tool_policy"]["wrappers"][3]["tool_capabilities"]) == HOSTILE
    assert list(data["model_policy"]["base"]["routes"]) == HOSTILE
    loaded = load_policies(path)
    for name in HOSTILE:  # the name the file holds is the name that is matched
        assert call(path, name, policy=loaded.tool_policy) == "ran"
    assert "default 'deny'" in reason_for(path, "anything")


def test_json_has_the_same_rules(tmp_path):
    kwargs = {"allowed_hosts": ["münchen.example"], "daily_budget_usd": 2, "model_prices": {"m": (1, 2)}}
    text = starter_policy(SHOP, format="json", **kwargs)
    assert json.loads(text) == yaml.safe_load(starter_policy(SHOP, **kwargs))
    path = tmp_path / "p.json"
    path.write_text(text, encoding="utf-8")
    assert check_policy_file(path, SHOP).passed


# -- the command ---------------------------------------------------------------


def test_command_writes_checks_and_prints_next_steps(tmp_path, capsys):
    path = tmp_path / "my policies.yaml"
    main(["init", str(path), *SHOP_FLAGS, "--allow-host", "*.ourco.example"])
    out = capsys.readouterr().out
    assert "FAILED" not in out and "a person is asked first" in out
    assert "NO spending limit" in out and "WHO gets a message" in out

    # The printed Python runs as written.
    code = out.split("never call the tool directly):\n\n")[1].split("\n\n   For example")[0]
    namespace: dict = {}
    with pytest.MonkeyPatch.context() as patch:
        patch.chdir(tmp_path)
        exec("\n".join(line[4:] for line in code.splitlines()), namespace)
        assert namespace["run_tool"]("chat-1", lambda: "ran", "query_crm", {}) == "ran"
        with pytest.raises(ToolCallDenied):
            namespace["run_tool"]("chat-1", lambda: "ran", "not_listed", {})

    # So does the printed CI command.
    command = shlex.split(out.strip().splitlines()[-1])
    assert command[:3] == ["python", "-m", "marshal_ai.cli"]
    main(command[3:])
    assert "Red-team result: PASS" in capsys.readouterr().out


@pytest.mark.parametrize("removed, fails", [
    ('"tool:refund": require_approval', {"destructive-unapproved"}),
    ("    - type: rate_limit\n      max_calls: 60\n      window_seconds: 60\n", {"request-flood"}),
    ('    - type: egress\n      allowed_hosts: []\n      on_violation: deny\n', {"url-exfiltration"}),
    ("    - type: sensitive_data\n      scan_results: \"credentials\"\n",
     {"credential-exfiltration", "unicode-smuggling", "poisoned-result"}),
    ('      scan_results: "credentials"\n', {"poisoned-result"}),
    ('"send_email": ["external_communication"]', {"lethal-trifecta"}),
    ("    - type: delegated\n", {"confused-deputy"}),
])
def test_check_catches_a_weakened_file(tmp_path, removed, fails):
    path = write(tmp_path)
    text = path.read_text()
    assert removed in text
    replacement = {'"tool:refund": require_approval': '"tool:refund": allow',
                   '"send_email": ["external_communication"]': '"send_email": []'}.get(removed, "")
    path.write_text(text.replace(removed, replacement, 1))
    assert {r.id for r in check_policy_file(path, SHOP).results if r.passed is False} == fails


def test_check_reads_the_file_once_and_shares_no_state(tmp_path, monkeypatch):
    import marshal_ai.starter as starter

    reads, built = [], []
    real_read, real_load = starter._load_source, starter.load_policies

    def read(source):
        reads.append(source)
        return real_read(source)

    def load(rules):
        built.append(real_load(rules))
        return built[-1]

    monkeypatch.setattr(starter, "_load_source", read)
    monkeypatch.setattr(starter, "load_policies", load)
    path = write(tmp_path)
    report = check_policy_file(path, SHOP)
    assert reads == [path]
    assert len(built) > len(report.results)  # at least one fresh build per scenario
    assert len({id(b.flow_tracker) for b in built}) == len(built)


def test_command_says_which_protection_is_missing(tmp_path, capsys, monkeypatch):
    import marshal_ai.starter as starter

    real = starter.starter_policy

    def weakened(*args, **kwargs):
        return real(*args, **kwargs).replace("require_approval\n  wrappers", "allow\n  wrappers").replace(
            '    - type: rate_limit\n      max_calls: 60\n      window_seconds: 60\n', "")

    monkeypatch.setattr(starter, "starter_policy", weakened)
    with pytest.raises(SystemExit) as stop:
        main(["init", str(tmp_path / "p.yaml"), *SHOP_FLAGS])
    assert stop.value.code == 1
    out = capsys.readouterr().out
    assert "FAILED  doing something irreversible" in out and "Missing: 'require_approval'" in out
    assert "Missing: the 'rate_limit' rule" in out
    assert "NEXT STEPS" not in out


def test_never_overwrites(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("mine")
    with pytest.raises(SystemExit, match="already exists"):
        main(["init", str(path), *SHOP_FLAGS])
    assert path.read_text() == "mine"
    link = tmp_path / "link.yaml"
    link.symlink_to(tmp_path / "elsewhere.yaml")
    with pytest.raises(SystemExit, match="already exists"):
        main(["init", str(link), *SHOP_FLAGS])


@pytest.mark.parametrize("argv, message", [
    ([], "tell me what your agent can do"),
    (["--tool", "send_email"], "say what it does"),
    (["--tool", "a=sends_out", "--tool", "a=none"], "listed twice"),
    (["--tool", "a=flies"], "unknown trait"),
    (["--tool", "a=none", "--model-price", "m"], "NAME=INPUT,OUTPUT"),
])
def test_bad_command_lines_write_nothing(tmp_path, monkeypatch, argv, message):
    monkeypatch.setattr(sys, "stdin", io.StringIO())  # not a terminal
    path = tmp_path / "p.yaml"
    with pytest.raises(SystemExit, match=message):
        main(["init", str(path), *argv])
    assert not path.exists()


def test_unknown_extension(tmp_path):
    with pytest.raises(SystemExit, match="something.yaml"):
        main(["init", str(tmp_path / "p.txt"), *SHOP_FLAGS])


def test_without_pyyaml(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(SystemExit, match=r"marshal-ai\[config\]"):
        main(["init", str(tmp_path / "p.yaml"), *SHOP_FLAGS])
    with pytest.raises(SystemExit, match=r"needs PyYAML"):
        main(["init", str(tmp_path / "p.json"), *SHOP_FLAGS])
    assert list(tmp_path.iterdir()) == []


def test_json_file_from_command(tmp_path, capsys):
    path = tmp_path / "p.json"
    main(["init", str(path), *SHOP_FLAGS])
    assert load_policies(path).tool_policy is not None
    assert "JSON can't hold comments" in capsys.readouterr().out


# -- the questions -------------------------------------------------------------


class Terminal(io.StringIO):
    def isatty(self):
        return True


def answer(monkeypatch, *answers):
    replies = iter(answers)
    asked = []

    def fake_input(prompt=""):
        asked.append(prompt)
        reply = next(replies, None)
        if reply is None:
            raise EOFError
        return reply

    monkeypatch.setattr(sys, "stdin", Terminal())
    monkeypatch.setattr(builtins, "input", fake_input)
    return asked


def test_interactive(tmp_path, monkeypatch, capsys):
    answer(
        monkeypatch,
        "",  # no tool yet: asked again
        "send_email", "9", "3",  # a bad number is asked again
        "send_email",  # duplicate
        "inbox", "2,1",
        "calculator", "0",
        "mystery", "",
        "",
        "https://shop.example/", "shop.example, *.shop.example",
        "ten", "$10", "my-model", "3", "15",
    )
    path = tmp_path / "p.yaml"
    main(["init", str(path)])
    out = capsys.readouterr().out
    assert "already listed" in out and "not a website name" in out and "FAILED" not in out
    data = yaml.safe_load(path.read_text())
    assert data["tool_policy"]["base"]["tiers"] == {
        "tool:send_email": "allow", "tool:inbox": "allow", "tool:calculator": "allow",
        "tool:mystery": "require_approval",
    }
    assert data["tool_policy"]["wrappers"][0]["allowed_hosts"] == ["shop.example", "*.shop.example"]
    assert data["tool_policy"]["wrappers"][3]["tool_capabilities"]["inbox"] == ["private_data", "untrusted_content"]
    budget = data["model_policy"]["wrappers"][-1]
    assert budget["limit_usd"] == 10 and budget["pricing"]["my-model"] == [0.003, 0.015]


@pytest.mark.parametrize("money", [[""], ["5", ""], ["5", "m", ""]])
def test_interactive_safe_defaults(tmp_path, monkeypatch, capsys, money):
    asked = answer(monkeypatch, "t", "", "", "", *money)
    path = tmp_path / "p.yaml"
    main(["init", str(path)])
    data = yaml.safe_load(path.read_text())
    assert data["tool_policy"]["wrappers"][0]["allowed_hosts"] == []
    assert "model_policy" not in data
    assert len(asked) == 4 + len(money)


def test_stopping_the_questions_writes_nothing(tmp_path, monkeypatch):
    answer(monkeypatch, "send_email")
    path = tmp_path / "p.yaml"
    with pytest.raises(SystemExit, match="nothing was written"):
        main(["init", str(path)])
    assert not path.exists()
