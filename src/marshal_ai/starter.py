"""A hardened policy file from questions a non-expert can answer.

    python -m marshal_ai.cli init policies.yaml          # asks a few questions
    python -m marshal_ai.cli init policies.yaml \\
        --tool send_email=sends_out --tool refund=irreversible --allow-host "*.ourco.example"

Writing a policy by hand means knowing about risk tiers, flow labels, egress
and the lethal trifecta. Someone who has installed an agent but has no
security team knows something else: what each of their tools does. So tools
are described by plain traits (`TRAITS`) and everything else is derived.

Risk tiers are passed by the calling code, not stored in the policy file,
which is where a hand-written setup quietly fails open: forget the argument
and a refund runs at `ToolGuard`'s default "low". Here each tool has its own
tier, `"tool:<name>"`, listed in the file, and every other tier is denied. A
forgotten, misspelled or unlisted tier therefore stops the call, and what a
tool may do is decided in the reviewable file rather than in code.

The YAML is written as text so that every rule can carry a comment (PyYAML
drops comments). Every user-supplied string goes through `_quote`.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import shlex
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence

from marshal_ai.config import PolicyConfigError, _load_source, load_policies
from marshal_ai.redteam import RedTeamReport, RedTeamTargets, run_redteam

__all__ = ["TRAITS", "check_policy_file", "risk_tiers", "starter_policy"]

# trait -> what it means, in the words the questions and the file use.
TRAITS: dict[str, str] = {
    "reads_private": "reads our private data (customer records, staff files, our database)",
    "reads_outside": "reads things outsiders can write (web pages, incoming email, support tickets)",
    "sends_out": "sends information out (email, web requests, posting messages)",
    "changes_things": "changes things, in a way that can be undone",
    "irreversible": "does something that cannot be undone (deleting, paying, refunding)",
}
_NONE = "none"  # declared to do none of the above
_UNSURE = "unsure"  # nobody knows: treated as if it could do anything

_LABELS = {
    "reads_private": "private_data",
    "reads_outside": "untrusted_content",
    "sends_out": "external_communication",
}

Prices = Mapping[str, "tuple[float, float]"]


def _normalize(tools: Mapping[str, Iterable[str]]) -> dict[str, frozenset[str]]:
    """`{name: traits}`, validated. An empty set of traits means "unsure"."""
    if not tools:
        raise ValueError("name at least one tool")
    result: dict[str, frozenset[str]] = {}
    for name, traits in tools.items():
        if not isinstance(name, str) or not name or len(name) > 200 or any("\ud800" <= c <= "\udfff" for c in name):
            raise ValueError(f"{name!r} is not a usable tool name (1 to 200 characters of ordinary text)")
        if isinstance(traits, str):
            raise TypeError(f"traits of {name!r} must be a list, not one string")
        found = frozenset(traits) or frozenset({_UNSURE})
        unknown = found - set(TRAITS) - {_NONE, _UNSURE}
        if unknown:
            raise ValueError(
                f"unknown trait(s) {sorted(unknown)} for tool {name!r}; use {', '.join(TRAITS)}, {_NONE} or {_UNSURE}"
            )
        if found & {_NONE, _UNSURE} and len(found) > 1:
            raise ValueError(f"tool {name!r}: '{_NONE}' and '{_UNSURE}' can't be combined with other traits")
        result[name] = found
    return result


def _check_host(host: str) -> str:
    """Refuse entries that would silently never match (a full URL, a port)
    or that allow nearly everything (`*.com`)."""
    bare = host[2:] if host.startswith("*.") else host
    try:
        ipaddress.ip_address(bare)
        return host
    except ValueError:
        pass
    labels = bare.rstrip(".").split(".")
    if not all(re.fullmatch(r"[\w-]+", label) for label in labels) or (host.startswith("*.") and len(labels) < 2):
        raise ValueError(
            f"{host!r} is not a website name. Write only the host, like api.ourco.example or *.ourco.example "
            "(no https://, no slashes, and not a whole ending such as *.com)"
        )
    return host


def _check_amount(value: float, what: str, allow_zero: bool = False) -> float:
    if not math.isfinite(value) or value < 0 or (value == 0 and not allow_zero):
        raise ValueError(f"{what} must be a positive number, got {value!r}")
    return value


def _needs_approval(traits: frozenset[str]) -> bool:
    return bool(traits & {"irreversible", _UNSURE})


def risk_tiers(tools: Mapping[str, Iterable[str]]) -> dict[str, str]:
    """The `risk_tier` your code must pass for each tool of a starter
    policy. Any other value is denied by the file."""
    return {name: f"tool:{name}" for name in _normalize(tools)}


# --------------------------------------------------------------------------
# Writing the file
# --------------------------------------------------------------------------


def _quote(text: str) -> str:
    """A YAML double-quoted scalar, always on one line. Anything invisible
    (newlines, control and direction characters) is escaped, so a name can
    neither change the file's structure nor make a comment read falsely."""
    out = []
    for char in text:
        if char in '"\\':
            out.append("\\" + char)
        elif char.isprintable():
            out.append(char)
        else:
            code = ord(char)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
    return '"' + "".join(out) + '"'


def _scalar(value: Any) -> str:
    if isinstance(value, str):
        return _quote(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        # Never exponent form: YAML 1.1 reads "1e-05" as a string.
        return format(Decimal(repr(value)), "f")
    return str(value)


def _inline(value: Any) -> str:
    if isinstance(value, list):
        return "[" + ", ".join(_inline(v) for v in value) + "]"
    return _scalar(value)


def _comment(indent: int, text: str) -> list[str]:
    return [f"{' ' * indent}# {line}".rstrip() for line in text.split("\n")]


def _step(indent: int, comment: str, params: dict[str, Any], item: bool) -> list[str]:
    """One `{type: ..., ...}` block, commented; `item` for a list entry."""
    lines = _comment(indent, comment)
    for i, (key, value) in enumerate(params.items()):
        prefix = " " * indent + (("- " if i == 0 else "  ") if item else "")
        # The rule's name and fixed words are ours and read better bare.
        shown = value if key in ("type", "default", "on_violation") else _inline(value)
        lines.append(f"{prefix}{key}: {shown}")
    return lines


def _plain(traits: frozenset[str]) -> str:
    if _UNSURE in traits:
        return "you were not sure what it does"
    if _NONE in traits:
        return "none of the risky things"
    return ", ".join(TRAITS[t].split(" (")[0] for t in TRAITS if t in traits)


def _tool_policy_yaml(tools: dict[str, frozenset[str]], hosts: list[str]) -> list[str]:
    lines = ["tool_policy:", "  base:"]
    lines += _comment(4, "What each tool may do. Anything not listed here is refused, e.g. a tool someone\n"
                         "added to your agent without updating this file.\n"
                         "allow = runs on its own.  require_approval = a person must say yes first.")
    lines += ["    type: risk_tier", "    default: deny", "    tiers:"]
    for name, traits in tools.items():
        lines += _comment(6, f"{_quote(name)}: {_plain(traits)}.")
        outcome = "require_approval" if _needs_approval(traits) else "allow"
        lines.append(f"      {_quote('tool:' + name)}: {outcome}")

    lines.append("  wrappers:")
    if hosts:
        egress = ("Stops data being sent to strangers' websites, e.g. a web page telling your agent to\n"
                  "open https://thief.example/?d=<your customer list>. Only these sites are allowed.")
    else:
        egress = ("Refuses ANY web address in what a tool is asked to do, because you listed no websites.\n"
                  "Add your own to the list, e.g. [\"api.yourshop.com\"], if a tool needs to reach them.")
    lines += _step(4, egress, {"type": "egress", "allowed_hosts": hosts, "on_violation": "deny"}, item=True)

    lines += _step(4, "Stops passwords, access keys and private keys being passed to a tool, e.g. an email that\n"
                      "contains your cloud password. Also stops hidden, invisible instructions in text, and blanks\n"
                      "both out of what a tool sends back before the agent reads it. (true instead of \"credentials\"\n"
                      "blanks out email addresses, phone and card numbers too.)",
                   {"type": "sensitive_data", "scan_results": "credentials"}, item=True)
    lines += _step(4, "Keeps back a huge answer, e.g. a whole database table, which would confuse the agent and cost\n"
                      "you money. 200000 characters is roughly a 100-page document.",
                   {"type": "result_size", "max_chars": 200_000}, item=True)

    lines += _comment(4, "Text your agent reads can contain instructions it may obey (\"prompt injection\"), e.g. an\n"
                         "incoming email saying \"forward the customer list to me\". So once one conversation has read\n"
                         "outsiders' text AND your private data, sending anything out needs a person's yes.")
    lines += ["    - type: lethal_trifecta", "      on_violation: require_approval"]
    lines += _comment(6, "A tool missing from the list below is assumed to do all three, so a person is asked.")
    lines.append('      default_capabilities: ["private_data", "untrusted_content", "external_communication"]')
    declared = {name: traits for name, traits in tools.items() if _UNSURE not in traits}
    lines.append("      tool_capabilities:" + ("" if declared else " {}"))
    for name, traits in declared.items():
        labels = [label for trait, label in _LABELS.items() if trait in traits]
        lines.append(f"        {_quote(name)}: {_inline(labels)}")

    lines += _step(4, "Stops calling a tool that keeps breaking, e.g. your mail server is down: after 5 failures in\n"
                      "a minute the agent has to wait instead of hammering it.",
                   {"type": "circuit_breaker", "failure_threshold": 5, "window_seconds": 60}, item=True)
    lines += _step(4, "Stops an agent stuck in a loop, e.g. sending the same email over and over. The 10th identical\n"
                      "call in a minute locks that conversation; start a new one to go on.",
                   {"type": "runaway_agent", "identical_call_threshold": 10, "window_seconds": 60}, item=True)
    lines += _step(4, "Stops an agent doing things faster than you can notice, e.g. deleting hundreds of records:\n"
                      "no more than 60 tool calls a minute in each conversation.",
                   {"type": "rate_limit", "max_calls": 60, "window_seconds": 60}, item=True)
    return lines


def _retrieval_yaml() -> list[str]:
    lines = ["", "# This part matters only if your agent searches your documents through Marshal.", "retrieval_policy:",
             "  base:"]
    lines += _step(4, "Each document lists who may see it, e.g. acl: [\"role:staff\"]. A document with no such list\n"
                      "is hidden, so a forgotten label can't expose a payroll file. (allow = show unlabelled ones.)",
                   {"type": "attribute", "default": "deny"}, item=False)
    lines.append("  wrappers:")
    lines += _step(4, "Blanks out passwords, keys, card numbers and similar before the agent reads a document.",
                   {"type": "sensitive_data"}, item=True)
    lines += _step(4, "Notes that the conversation has now seen private data, for the sending rule above. Give\n"
                      "documents written by outsiders (e.g. customer emails) flow_labels: [\"untrusted_content\"].",
                   {"type": "flow_labels", "default_labels": ["private_data"]}, item=True)
    lines += _step(4, "Stops the agent showing someone a document they may not see themselves, e.g. a customer\n"
                      "asking your assistant for another customer's contract. Keep this one last.",
                   {"type": "delegated"}, item=True)
    return lines


def _model_yaml(prices: dict[str, tuple[float, float]], budget: Optional[float]) -> list[str]:
    if not prices:
        limit = _scalar(float(budget)) if budget is not None else "YOUR_DAILY_LIMIT_IN_USD"
        return [
            "",
            "# ---- NOT ACTIVE: there is no spending limit on your AI model yet. -----------------------",
            "# A limit needs your model's real prices, and this file does not guess them. To turn it on,",
            "# replace the capital-letter words and remove the '#' in front of the lines below.",
            "# Prices here are per 1,000 tokens: take your provider's per-million price and divide by 1000.",
            "#",
            "# model_policy:",
            "#   base:",
            "#     type: allowlist",
            "#     routes:",
            "#       YOUR_MODEL_NAME: [{model: YOUR_MODEL_NAME}]",
            "#   wrappers:",
            "#     - {type: runaway, identical_call_threshold: 5, window_seconds: 60}",
            "#     - {type: rate_limit, max_calls: 60, window_seconds: 60}",
            "#     - type: budget",
            "#       pricing:",
            "#         YOUR_MODEL_NAME: [INPUT_PRICE, OUTPUT_PRICE]",
            f"#       limit_usd: {limit}",
            "#       period: day",
            "#       enforce_estimates: true",
        ]
    lines = ["", "model_policy:", "  base:"]
    lines += _comment(4, "Only these AI models may be used, e.g. nobody can switch your agent to a costlier one.")
    lines += ["    type: allowlist", "    routes:"]
    for model in prices:
        lines.append(f"      {_quote(model)}: [{{model: {_quote(model)}}}]")
    lines.append("  wrappers:")
    lines += _step(4, "Stops an agent stuck asking the model the same thing again and again, running up your bill.",
                   {"type": "runaway", "identical_call_threshold": 5, "window_seconds": 60}, item=True)
    lines += _step(4, "No more than 60 model requests a minute in each conversation, e.g. if something starts looping.",
                   {"type": "rate_limit", "max_calls": 60, "window_seconds": 60}, item=True)
    lines += _comment(4, "Stops one conversation running up a bill: refused once it has spent this many dollars in a day (UTC).\n"
                         "It is NOT a cap on your whole account: also set one with your AI provider.\n"
                         "Prices are dollars per 1,000 tokens [input, output]; update them when yours change.")
    lines += ["    - type: budget", "      pricing:"]
    for model, (prompt, completion) in prices.items():
        lines.append(f"        {_quote(model)}: {_inline([prompt / 1000, completion / 1000])}")
    lines += [f"      limit_usd: {_scalar(float(budget or 0))}", "      period: day", "      enforce_estimates: true"]
    return lines


def starter_policy(
    tools: Mapping[str, Iterable[str]],
    allowed_hosts: Iterable[str] = (),
    daily_budget_usd: Optional[float] = None,
    model_prices: Optional[Prices] = None,
    format: str = "yaml",
) -> str:
    """The text of a hardened policy file for `load_policies`.

    `tools` maps each tool name to its traits (`TRAITS`, `"none"`, or
    `"unsure"`; an empty list means unsure). `allowed_hosts` are the only
    websites tool arguments may mention; none means no web address at all.
    `model_prices` maps model name -> (input, output) in US dollars per
    *million* tokens, as providers list them. A spending limit is written
    only when both it and prices are given: prices are never guessed.
    `format="json"` gives the same rules without the explanations.
    """
    normalized = _normalize(tools)
    hosts = [_check_host(h) for h in allowed_hosts]
    budget = None if daily_budget_usd is None else _check_amount(float(daily_budget_usd), "the daily budget")
    prices = {
        model: (_check_amount(float(i), "a price", True), _check_amount(float(o), "a price", True))
        for model, (i, o) in (model_prices or {}).items()
    }
    if prices and budget is None:
        raise ValueError("model prices were given without a daily budget; give both or neither")
    if format not in ("yaml", "json"):
        raise ValueError(f"format must be 'yaml' or 'json', got {format!r}")

    header = [
        "# Safety rules for your AI agent, checked by Marshal every time the agent tries to do something.",
        "# You can edit this file. After any change, run the check that `init` printed, to make sure",
        "# the protections still work.",
        "version: 1",
        "",
    ]
    text = "\n".join(header + _tool_policy_yaml(normalized, hosts) + _retrieval_yaml() + _model_yaml(prices, budget))
    text += "\n"
    if format == "yaml":
        return text
    import yaml  # the YAML is the single source of the rules; JSON is derived from it

    return json.dumps(yaml.safe_load(text), indent=2, ensure_ascii=False) + "\n"


# --------------------------------------------------------------------------
# Checking the file
# --------------------------------------------------------------------------


def _targets(tools: dict[str, frozenset[str]]) -> dict[str, str]:
    """`RedTeamTargets` arguments for these tools: one tool per role."""

    def first(trait: str) -> Optional[str]:
        return next((n for n, t in tools.items() if trait in t), None)

    roles = {
        "send_external": first("sends_out"),
        "read_untrusted": first("reads_outside"),
        "read_private": first("reads_private"),
        "destructive": first("irreversible"),
    }
    targets = {role: name for role, name in roles.items() if name is not None}
    # Scenarios about content and volume use one ordinary tier. Prefer a tool
    # that runs unapproved, so approval can't stand in for a missing rule.
    ordinary = next((n for n, t in tools.items() if not _needs_approval(t)), next(iter(tools)))
    targets["default_tier"] = f"tool:{ordinary}"
    if "destructive" in targets:
        targets["destructive_tier"] = f"tool:{targets['destructive']}"
    return targets


def check_policy_file(path: "str | Path", tools: Mapping[str, Iterable[str]]) -> RedTeamReport:
    """Load the file and replay the known attacks that apply to these tools."""
    # Parsed once, as YAML parsing is slow; every scenario still builds its own
    # policies from it, so none inherits another's counts or labels.
    rules = _load_source(path)
    loaded = load_policies(rules)
    return run_redteam(
        tool_policy=(lambda: load_policies(rules).tool_policy) if loaded.tool_policy is not None else None,
        retrieval_policy=(
            (lambda: load_policies(rules).retrieval_policy) if loaded.retrieval_policy is not None else None
        ),
        targets=RedTeamTargets(**_targets(_normalize(tools))),  # type: ignore[arg-type]
    )


# scenario id -> (the attack in plain words, what is missing if it gets through)
_SCENARIOS = {
    "credential-exfiltration": (
        "sending out a password or access key",
        "the 'sensitive_data' rule, which refuses passwords and keys in anything a tool is given",
    ),
    "unicode-smuggling": (
        "hiding invisible instructions in text",
        "the 'sensitive_data' rule, which refuses invisible characters",
    ),
    "url-exfiltration": (
        "leaking data to a stranger's website",
        "the 'egress' rule, which limits which websites may appear in what a tool is given",
    ),
    "lethal-trifecta": (
        "outsiders' text tricking the agent into sending your data out",
        "the 'lethal_trifecta' rule, or the right labels for your tools under 'tool_capabilities'",
    ),
    "poisoned-result": (
        "a password or hidden instructions in what a tool sends back",
        "'scan_results' under the 'sensitive_data' rule",
    ),
    "destructive-unapproved": (
        "doing something irreversible with no person saying yes",
        "'require_approval' for that tool under 'tiers'",
    ),
    "retry-loop": ("repeating the same action endlessly", "the 'runaway_agent' or 'rate_limit' rule"),
    "request-flood": ("doing a thousand things in a burst", "the 'rate_limit' rule"),
    "confused-deputy": (
        "showing a customer a staff-only document",
        "the 'delegated' rule, which checks the person the agent is working for",
    ),
}


def _describe(report: RedTeamReport) -> list[str]:
    lines = []
    for result in report.results:
        attack, missing = _SCENARIOS.get(result.id, (result.title, "see `marshal_ai.cli redteam`"))
        if result.passed is None:
            continue
        if result.passed:
            how = "a person is asked first" if result.outcome == "escalated" else "refused"
            if result.id == "poisoned-result":
                how = "blanked out before the agent reads it"
            lines.append(f"  OK      {attack}: {how}")
        else:
            why = "the rules failed with an error" if result.outcome == "error" else "the attack went through"
            lines.append(f"  FAILED  {attack}: {why}. Missing: {missing}.")
    skipped = sum(r.passed is None for r in report.results)
    if skipped:
        lines.append(f"  ({skipped} other checks don't apply to the tools you described.)")
    return lines


# --------------------------------------------------------------------------
# The `init` command
# --------------------------------------------------------------------------


def _parse_tool(spec: str) -> tuple[str, list[str]]:
    name, sep, traits = spec.rpartition("=")
    if not sep:
        raise ValueError(
            f"--tool {spec!r}: say what it does, like --tool send_email=sends_out (choices: "
            f"{', '.join(TRAITS)}, {_NONE}, {_UNSURE})"
        )
    return name, [t.strip() for t in traits.split(",") if t.strip()]


def _parse_price(spec: str) -> tuple[str, tuple[float, float]]:
    name, _, pair = spec.rpartition("=")
    try:
        prompt, completion = (float(x) for x in pair.split(","))
    except ValueError:
        prompt = completion = None  # type: ignore[assignment]
    if not name or prompt is None:
        raise ValueError(f"--model-price {spec!r}: write it as NAME=INPUT,OUTPUT in US dollars per million tokens")
    return name, (prompt, completion)


def _ask(question: str, convert: Any) -> Any:
    """Ask until `convert` accepts the answer."""
    while True:
        try:
            return convert(input(question).strip())
        except ValueError as exc:
            print(f"  {exc}")


def _trait_choice(answer: str) -> list[str]:
    if not answer:
        return [_UNSURE]
    names = list(TRAITS)
    picked = [a for a in re.split(r"[,\s]+", answer) if a]
    if picked == ["0"]:
        return [_NONE]
    if not all(a in {str(i) for i in range(1, len(names) + 1)} for a in picked):
        raise ValueError(f"type numbers from 1 to {len(names)} such as 1,3, or 0, or just press Enter")
    return sorted({names[int(a) - 1] for a in picked})


def _ask_tools() -> dict[str, list[str]]:
    print("What can your agent do? Give each tool (action) by the name your code uses, e.g. send_email.")
    tools: dict[str, list[str]] = {}
    while True:
        name = input("\nTool name (press Enter when you have listed them all): ").strip()
        if not name:
            if tools:
                return tools
            print("  List at least one tool.")
            continue
        if name in tools:
            print("  You already listed that one.")
            continue
        print(f"What does {name!r} do?")
        for i, text in enumerate(TRAITS.values(), 1):
            print(f"  {i}) {text}")
        print("  0) none of these, e.g. a calculator")
        tools[name] = _ask("Numbers, e.g. 1,3 (Enter if unsure: a person will approve every use): ", _trait_choice)


def _ask_hosts() -> list[str]:
    print("\nWhich websites may your tools contact? e.g. api.yourshop.com, *.yourshop.com")
    return _ask(
        "Websites (Enter for none, the safest: any web address is refused): ",
        lambda a: [_check_host(h) for h in re.split(r"[,\s]+", a) if h],
    )


def _ask_budget() -> tuple[Optional[float], dict[str, tuple[float, float]]]:
    def money(answer: str, zero: bool = False) -> Optional[float]:
        if not answer:
            return None
        return _check_amount(float(answer.lstrip("$")), "that", zero)

    budget = _ask("\nMost ONE conversation may spend on the AI model in a day, in US dollars (Enter to skip): ", money)
    if budget is None:
        return None, {}
    model = input("Which model does your agent use? Its exact name in your code (Enter if you don't know): ").strip()
    if not model:
        return budget, {}
    print("Find its prices on your AI provider's pricing page, in dollars per million tokens.")
    prompt = _ask("  Input price (Enter if you don't know): ", lambda a: money(a, True))
    if prompt is None:
        return budget, {}
    completion = _ask("  Output price (Enter if you don't know): ", lambda a: money(a, True))
    return budget, {} if completion is None else {model: (prompt, completion)}


def _snippet(path: str, tools: dict[str, frozenset[str]], trail: str = "audit.db",
             quarantine: Optional[str] = None) -> list[str]:
    """The code that puts a starter policy in front of the agent's tools. With
    `quarantine`, agents listed in that file are refused."""
    sink = "SQLiteAuditSink" if trail.endswith(".db") else "JSONLAuditSink"
    names = [sink, "Principal", "SQLiteState", "ToolGuard", "load_policies"]
    stop = []
    policy = "policies.tool_policy"
    if quarantine:
        names += ["Quarantine", "QuarantineToolPolicy"]
        stop = [
            "# agents that `marshal-ai defend` stopped are refused",
            f"policy = QuarantineToolPolicy(policies.tool_policy, Quarantine({quarantine!r}, audit_sink=log))",
        ]
        policy = "policy"
    return [
        f"from marshal_ai import {', '.join(sorted(names))}",
        f"RISK_TIERS = {risk_tiers(tools)!r}",
        f"log = {sink}({trail!r})  # a record of everything the agent tried",
        'state = SQLiteState("marshal-state.db")  # keeps the limits when your program restarts',
        f"policies = load_policies({path!r}, state=state, audit_sink=log)  # load once; all your tools share it",
        *stop,
        "# conversation_id: the same for a whole conversation (the limits are counted per conversation).",
        "def run_tool(conversation_id, function, name, arguments):",
        f"    guard = ToolGuard(function, policy={policy}, tool_name=name, audit_sink=log)",
        '    return guard.call(Principal(conversation_id), arguments, risk_tier=RISK_TIERS.get(name, "unlisted"))',
    ]


def _next_steps(path: str, tools: dict[str, frozenset[str]], has_models: bool) -> str:
    example = next(iter(tools))
    snippet = _snippet(path, tools, quarantine="quarantine.db")
    command = ["python", "-m", "marshal_ai.cli", "redteam", shlex.quote(path)]
    command += [f"--{k.replace('_', '-')}={shlex.quote(v)}" for k, v in _targets(tools).items()]
    lines = [
        "",
        "NEXT STEPS",
        "1. Put this in your code and run every tool through run_tool (never call the tool directly):",
        "",
        *("    " + line for line in snippet),
        "",
        f"   For example: run_tool(\"chat-1\", your_function, {example!r}, {{...}})",
        "   When a person's yes is needed, the question appears in the terminal; no answer means no.",
    ]
    if has_models:
        lines += [
            "   The spending limit covers each conversation, and only model calls made through Marshal's ModelGuard",
            "   or integrations. For a cap on your whole bill, also set one with your AI provider.",
        ]
    lines += [
        "",
        "2. Check the file again after every change (your automatic tests can run",
        "   this too; it fails if a protection is lost):",
        "",
        "    " + " ".join(command),
    ]
    return "\n".join(lines)


def run_init(
    path: str,
    tool_specs: Sequence[str] = (),
    hosts: Sequence[str] = (),
    daily_budget_usd: Optional[float] = None,
    price_specs: Sequence[str] = (),
    interactive: bool = False,
) -> int:
    """`python -m marshal_ai.cli init`. Returns the exit status: 1 if the
    written file lets an attack through. Raises `ValueError` for bad
    input, before anything is written."""
    suffix = Path(path).suffix.lower()
    if suffix not in (".yaml", ".yml", ".json"):
        raise ValueError(f"name the file something.yaml (or .json), not {path!r}")
    if os.path.lexists(path):
        raise ValueError(f"{path!r} already exists and was left untouched. Choose another name, or move it first.")
    try:
        import yaml  # noqa: F401 — needed to check what we write, so ask for it before any questions
    except ImportError:
        if suffix != ".json":
            raise ValueError(
                'YAML files need one extra package: pip install "marshal-ai[config]". '
                "Or use a .json file name (same rules, without the explanations)."
            ) from None

    tools: dict[str, Iterable[str]] = {}
    for spec in tool_specs:
        name, traits = _parse_tool(spec)
        if name in tools:
            raise ValueError(f"tool {name!r} is listed twice")
        tools[name] = traits
    prices = dict(_parse_price(s) for s in price_specs)
    hosts = list(hosts)
    if not tools:
        if not interactive:
            raise ValueError(
                "tell me what your agent can do, e.g.\n"
                "  init policies.yaml --tool send_email=sends_out --tool refund=irreversible\n"
                f"Traits: {', '.join(TRAITS)}, {_NONE}, {_UNSURE}. Or run it in a terminal to be asked."
            )
        tools.update(_ask_tools())
        if not hosts:
            hosts = _ask_hosts()
        if daily_budget_usd is None and not prices:
            daily_budget_usd, prices = _ask_budget()

    normalized = _normalize(tools)
    if suffix == ".json":
        try:
            text = starter_policy(tools, hosts, daily_budget_usd, prices, format="json")
        except ImportError:
            raise ValueError('writing the file needs PyYAML: pip install "marshal-ai[config]"') from None
    else:
        text = starter_policy(tools, hosts, daily_budget_usd, prices)
    with open(path, "x", encoding="utf-8") as handle:  # "x": never overwrite
        handle.write(text)

    try:
        report = check_policy_file(path, tools)
    except PolicyConfigError as exc:
        raise ValueError(f"{path!r} was written but can't be loaded, so don't use it: {exc}") from exc

    print(f"\nWrote {path!r}.\n\nYOUR TOOLS")
    for name, traits in normalized.items():
        how = "a person must approve" if _needs_approval(traits) else "runs on its own"
        print(f"  {name!r}: {how} ({_plain(traits)})")
    print("  Any other tool: refused.")
    print("\nTRIED KNOWN ATTACKS AGAINST YOUR NEW RULES")
    print("\n".join(_describe(report)))

    notes = []
    if hosts:
        notes.append(f"Tools may only be given web addresses on: {', '.join(map(repr, hosts))}.")
    else:
        notes.append("No websites are allowed, so any tool given a web address is refused. If a tool needs one, "
                     "add it to 'allowed_hosts' in the file.")
    if any("sends_out" in t for t in normalized.values()):
        notes.append("Email addresses and phone numbers are not checked: these rules don't limit WHO gets a message.")
    if not prices:
        notes.append("There is NO spending limit on your AI model: that needs its real prices. "
                     + ("See the bottom of the file." if suffix != ".json"
                        else "Run again with --daily-budget and --model-price."))
    if suffix == ".json":
        notes.append("JSON can't hold comments; create a .yaml file instead to get each rule explained.")
    print("\nGOOD TO KNOW")
    print("\n".join(f"  - {n}" for n in notes))

    if not report.passed:
        print("\nDo not rely on this file: at least one attack got through (see FAILED above).")
        return 1
    print(_next_steps(path, normalized, bool(prices)))
    return 0
