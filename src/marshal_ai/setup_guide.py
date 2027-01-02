"""`marshal-ai` with no arguments: a guided setup, and the settings file it writes.

The settings file (`marshal.yaml`, or `marshal.json`) lets `scan`, `defend` and
`redteam` run without flags. It is read from the current folder only, never a
parent, and whoever wrote the folder may have written it. So everything
Marshal *writes* because of it must stay inside that folder, the file used is
named on every run, and settings that make checks weaker are shown.

The guide only reads project files: tools are found with `ast`, and nothing is
imported or run. Nothing is written until the last question is answered.
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import os
import re
import secrets
import sqlite3
import sys
import warnings
from contextlib import closing
from pathlib import Path
from typing import Any, Optional

from marshal_ai import scan, starter
from marshal_ai._terminal import _terminal_safe
from marshal_ai.config import PolicyConfigError, _load_source, load_policies

SETTINGS_NAMES = ("marshal.yaml", "marshal.json")
_LEVELS = ("off", "low", "medium", "high", "critical")
_DATABASES = (".db", ".sqlite", ".sqlite3")
_DEFAULTS: dict[str, Any] = {
    "policy": None, "trails": {}, "quarantine": None, "alerts": None, "contain": "off",
    "never_contain": [], "window_seconds": 900, "scan_fail_on": "off", "tools": {},
}


def _say(text: str = "", file: Any = None) -> None:
    """One line, which may carry names from the project: only the newlines
    it starts with are real, any other is shown escaped."""
    body = text.lstrip("\n")
    print("\n" * (len(text) - len(body)) + _terminal_safe(body), file=file)


def _say_lines(text: str, file: Any = None) -> None:
    for line in text.split("\n"):
        _say(line, file=file)


# --------------------------------------------------------------------------
# The settings file
# --------------------------------------------------------------------------


def find_settings() -> Optional[str]:
    """The settings file in the current folder, if any. Parents are not searched."""
    found = [name for name in SETTINGS_NAMES if os.path.lexists(name)]
    if len(found) > 1:
        raise PolicyConfigError(f"both {' and '.join(found)} are here; keep one")
    return found[0] if found else None


def _inside(value: str, folder: Path = Path(".")) -> bool:
    folder = folder.resolve()
    target = (folder / value).resolve()
    return target != folder and target.is_relative_to(folder)


def load_settings(path: str) -> dict[str, Any]:
    """The settings in `path`, strictly checked, with defaults filled in.
    File names in it are relative to its folder."""
    folder = Path(path).parent
    raw = _load_source(path)

    def bad(key: str, message: str) -> PolicyConfigError:
        return PolicyConfigError(f"{path}: {key}: {message}")

    if not isinstance(raw, dict):
        raise PolicyConfigError(f"{path}: expected a list of settings like 'contain: off'")
    unknown = sorted(str(k) for k in raw if k != "version" and k not in _DEFAULTS)
    if unknown:
        raise PolicyConfigError(f"{path}: unknown setting(s) {', '.join(unknown)}; known: {', '.join(_DEFAULTS)}")
    if raw.get("version", 1) != 1 or isinstance(raw.get("version"), bool):
        raise bad("version", "must be 1")
    settings = {**_DEFAULTS, **{k: v for k, v in raw.items() if k != "version"}}

    def written(key: str, value: Any, suffixes: tuple[str, ...]) -> None:
        if not isinstance(value, str) or not value.lower().endswith(suffixes) or not value.isprintable():
            raise bad(key, f"must be a file name ending in {' or '.join(suffixes)}")
        if not _inside(value, folder):
            raise bad(key, f"{value!r} points outside this folder. A settings file may only name files in its own "
                           "folder; to use another one, give it on the command line")

    for key, suffixes in (("policy", (".yaml", ".yml", ".json")), ("quarantine", _DATABASES), ("alerts", _DATABASES)):
        if settings[key] is not None:
            written(key, settings[key], suffixes)
    if settings["quarantine"] is not None:
        # `defend` appends what it did here, so a link planted there must not leave the folder either.
        if not _inside(settings["quarantine"] + ".audit.jsonl", folder):
            raise bad("quarantine", "its .audit.jsonl file links outside this folder")

    trails = settings["trails"]
    if not isinstance(trails, dict) or ("trails" in raw and not trails):
        raise bad("trails", "must be a list of 'name: file' lines")
    for name, value in trails.items():
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise bad("trails", f"{name!r} is not a usable name (letters, digits, . _ -)")
        if not isinstance(value, str) or not value or not value.isprintable():
            raise bad(f"trails.{name}", "must be a file name")

    # YAML reads a bare `off` as false.
    for key in ("contain", "scan_fail_on"):
        if settings[key] is False:
            settings[key] = "off"
        if settings[key] not in _LEVELS:
            raise bad(key, f"must be one of {', '.join(_LEVELS)}")
    never = settings["never_contain"]
    if not isinstance(never, list) or not all(
            isinstance(n, str) and n.startswith("agent:") and n.isprintable() for n in never):
        raise bad("never_contain", 'must be a list like ["agent:billing-agent"]')
    window = settings["window_seconds"]
    if isinstance(window, bool) or not isinstance(window, (int, float)) or not math.isfinite(window) or window <= 0:
        raise bad("window_seconds", "must be a number of seconds above 0")
    tools = settings["tools"]
    if not isinstance(tools, dict) or not all(isinstance(t, list) for t in tools.values()):
        raise bad("tools", "must be a list of 'name: [what it does]' lines")
    if tools:
        try:
            starter._normalize(tools)
        except (ValueError, TypeError) as exc:
            raise bad("tools", str(exc)) from None
    return settings


_COMMENTS = {
    "policy": "The safety rules your agent loads.",
    "trails": "Where your agent records what it did: a name you choose, then the file.\n"
              "Folders of exported cloud or server logs can be added the same way.",
    "quarantine": "The list of stopped agents. Your agent's code must open this same file.",
    "alerts": "Where findings are kept. To see them: marshal-ai alerts list <this file>",
    "contain": 'Stop an attacking agent by itself? "off" (only tell me), or "low", "medium", "high", "critical".',
    "never_contain": 'Agents never to stop by itself, e.g. ["agent:billing-agent"].',
    "window_seconds": "How far back `marshal-ai defend` looks, in seconds (900 is 15 minutes).",
    "scan_fail_on": '`marshal-ai scan` reports failure (for automatic builds) on problems this serious or worse:\n'
                    '"off", "low", "medium", "high" or "critical".',
    "tools": "Your tools and what each does. A tool not listed here is refused.",
}


def _settings_text(settings: dict[str, Any], name: str) -> str:
    values = {k: settings[k] for k in _DEFAULTS if settings[k] not in (None, {})}
    if name.endswith(".json"):
        return json.dumps({"version": 1, **values}, indent=2) + "\n"
    lines = [
        "# Marshal settings for this project, used by `marshal-ai scan`, `defend` and `redteam` in this folder.",
        "# Change any value. What you type on the command line wins over this file. Do not put passwords here.",
        "version: 1",
    ]
    for key, value in values.items():
        lines += ["", *starter._comment(0, _COMMENTS[key])]
        if key == "trails":
            lines += ["trails:", *(f"  {starter._quote(n)}: {starter._quote(p)}" for n, p in value.items())]
        elif key == "tools":
            lines += ["tools:", *(f"  {starter._quote(n)}: {starter._inline(sorted(t))}" for n, t in value.items())]
        elif key == "window_seconds":
            lines.append(f"{key}: {starter._scalar(value)}")
        else:
            lines.append(f"{key}: {starter._inline(value)}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Filling in what was not typed
# --------------------------------------------------------------------------


def apply_settings(args: argparse.Namespace) -> None:
    """Give `scan`, `defend` and `redteam` what the command line left out."""
    name = find_settings()
    settings = load_settings(name) if name else dict(_DEFAULTS)
    notes: list[str] = []
    if args.command == "scan":
        if args.fail_on is None and settings["scan_fail_on"] != "off":
            args.fail_on = settings["scan_fail_on"]
            notes.append(f"Fails on {args.fail_on} problems or worse.")
    elif args.command == "redteam":
        from_file = args.path is None or (
            settings["policy"] is not None and Path(args.path).resolve() == Path(settings["policy"]).resolve())
        args.path = args.path or settings["policy"]
        if args.path is None:
            raise PolicyConfigError(
                "no rules file. Run `marshal-ai` to set one up, or: marshal-ai redteam policies.yaml")
        if not Path(args.path).is_file():
            raise PolicyConfigError(f"no rules file at {args.path}")
        roles = ("send_external", "read_untrusted", "read_private", "destructive", "destructive_tier", "default_tier")
        if from_file and settings["tools"] and all(getattr(args, r) is None for r in roles):
            for role, value in starter._targets(starter._normalize(settings["tools"])).items():
                setattr(args, role, value)
            notes.append("Testing with the tools listed in it.")
        args.destructive_tier = args.destructive_tier or "high"
        args.default_tier = args.default_tier or "low"
    else:
        args.from_settings = not args.trails
        if not args.trails:
            args.trails = [f"{n}={p}" for n, p in settings["trails"].items()]
            outside = [p for p in settings["trails"].values() if not _inside(p)]
            if outside:
                notes.append(f"It reads trails from outside this folder: {', '.join(outside)}")
        window_from_file = args.window is None and settings["window_seconds"] != 900
        args.window = float(args.window if args.window is not None else settings["window_seconds"])
        if window_from_file:
            notes.append(f"Looks back {args.window:g} seconds.")
        if args.contain is None and settings["contain"] != "off":
            args.contain = settings["contain"]
            notes.append(f"Agents found at {args.contain} severity or above will be stopped.")
        if args.contain == "off":
            args.contain = None
        if not args.never and settings["never_contain"]:
            args.never = list(settings["never_contain"])
            notes.append(f"Never stopped: {', '.join(args.never)}")
        if args.alerts is None:
            args.alerts = settings["alerts"]
        if args.quarantine is None and settings["quarantine"] is not None:
            # Only looking needs no list of stopped agents yet; stopping one does, and `defend` checks it.
            if args.contain or Path(settings["quarantine"]).is_file():
                args.quarantine = settings["quarantine"]
    if name:
        _say(" ".join([f"Using settings from {Path(name).resolve()}.", *notes]), file=sys.stderr)


_CONNECT = (
    "    from marshal_ai import load_project",
    "    marshal = load_project()",
    '    marshal.run_tool("chat-1", your_function, "its_name", {"its": "arguments"})',
)


def nothing_recorded(path: str) -> bool:
    """Whether a trail has never had anything written to it. Anything this
    can't tell about is left for `defend` to read and report."""
    target = Path(path)
    try:
        if not target.exists():
            return True
        # Any other empty file is an empty log export, which `defend` reports as a gap.
        if target.is_file() and target.stat().st_size == 0:
            return path.endswith((".jsonl", *_DATABASES))
        if not path.endswith(_DATABASES) or not target.is_file():
            return False
        with closing(sqlite3.connect(f"{target.resolve().as_uri()}?mode=ro", uri=True)) as conn:
            return conn.execute("SELECT 1 FROM audit_entries WHERE kind != 'start' LIMIT 1").fetchone() is None
    except (OSError, sqlite3.Error):
        return False


def no_trail_message(trails: "dict[str, str]") -> str:
    if not trails:
        return ("NO TRAIL: I don't know where your agent records what it does, so nothing was checked.\n"
                "Run `marshal-ai` to set this up, or name the file: marshal-ai defend audit.db")
    return (f"NO TRAIL YET: nothing has been recorded in {', '.join(trails.values())}, so nothing was checked.\n"
            "To connect your agent, run its tools through Marshal:\n"
            + "\n".join(_CONNECT) + "\n"
            "(With rules you wrote yourself: give each ToolGuard an audit_sink that writes to that file.)\n"
            "Then use your agent, and run this again.")


# --------------------------------------------------------------------------
# Finding the agent's tools (reading only)
# --------------------------------------------------------------------------

_TOOL_NAME = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_TOOL_CLASSES = frozenset({"Tool", "StructuredTool", "FunctionTool", "ToolGuard", "from_function", "from_defaults"})
_MAX_TOOLS = 60


def _last(node: ast.AST) -> str:
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _string(node: Optional[ast.AST]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _names_in(tree: ast.AST) -> "tuple[list[str], list[str], set[str]]":
    """(names declared as tools, names listed in `tools=[...]`, functions defined)."""
    declared: list[str] = []
    listed: list[str] = []
    functions: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.add(node.name)
            if scan._is_tool(node):
                given = None
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Call):
                        values = [*decorator.args[:1], *(k.value for k in decorator.keywords
                                                         if k.arg in ("name", "name_override"))]
                        given = given or next(filter(None, map(_string, values)), None)
                declared.append(given or node.name)
        elif isinstance(node, ast.Call):
            if _last(node.func) in _TOOL_CLASSES:
                declared += [s for k in node.keywords if k.arg in ("name", "tool_name") if (s := _string(k.value))]
            for keyword in node.keywords:
                if keyword.arg == "tools" and isinstance(keyword.value, (ast.List, ast.Tuple)):
                    listed += [n.id for n in keyword.value.elts if isinstance(n, ast.Name)]
        elif isinstance(node, ast.Assign) and any(_last(t).lower().endswith("tools") for t in node.targets):
            if isinstance(node.value, (ast.List, ast.Tuple)):
                listed += [n.id for n in node.value.elts if isinstance(n, ast.Name)]
        elif isinstance(node, ast.Dict):
            entries = {_string(k): v for k, v in zip(node.keys, node.values) if k is not None}
            if {"input_schema", "inputSchema", "parameters"} & entries.keys():
                if (s := _string(entries.get("name"))):
                    declared.append(s)
    return declared, listed, functions


def find_tools(root: str = ".") -> "tuple[dict[str, str], int]":
    """`{tool name: file}` for the Python tools in a project, and how many
    names were left out for having unusual characters. Nothing is imported."""
    walker = scan._Scan(Path(root).resolve())
    found: dict[str, str] = {}
    listed: list[tuple[str, str]] = []
    functions: set[str] = set()
    skipped: set[str] = set()

    def add(name: str, file: str) -> None:
        if not _TOOL_NAME.fullmatch(name):
            skipped.add(name)
        elif len(found) < _MAX_TOOLS:
            found.setdefault(name, file)

    for rel, real in walker.walk():
        parts = rel.lower().split("/")
        if not rel.endswith(".py") or parts[-1].startswith(("test_", "conftest")) or "tests" in parts[:-1]:
            continue
        text = walker.read(rel, real, scan.MAX_TEXT_BYTES)
        if text is None:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                declared, names, defined = _names_in(ast.parse(text))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        functions |= defined
        listed += [(n, rel) for n in names]
        for name in declared:
            add(name, rel)
    for name, rel in listed:
        if name in functions:
            add(name, rel)
    return found, len(skipped)


_FOREVER = frozenset("delete remove drop destroy purge wipe erase pay refund charge transfer wire purchase buy "
                     "terminate revoke cancel deploy".split())
_RUNS_ANYTHING = frozenset("run exec execute eval shell bash command sql python code terminal".split())
_SENDS = frozenset("send post publish notify share upload message sms tweet reply forward submit email webhook".split())
_CHANGES = frozenset("create update set add edit write save insert modify rename move assign close open".split())
_READS = frozenset("get read list search find lookup load view show query check fetch browse scrape crawl".split())
_ONLINE = frozenset("fetch browse scrape crawl web url http https website internet".split())
_OUTSIDE = frozenset("email emails inbox mail ticket tickets review reviews comment comments message messages "
                     "issue issues".split())
_PRIVATE = frozenset("customer customers user users account accounts employee employees staff order orders invoice "
                     "invoices payment payments record records database db profile profiles crm".split())
_EITHER = frozenset("file files doc docs document documents".split())
_HARMLESS = frozenset({"calculator", "calculate", "get_time", "get_current_time", "get_date", "get_current_date"})


def guess_traits(name: str) -> list[str]:
    """A guess from the name alone. When it says too little: `unsure`, which
    makes a person approve every use."""
    if name.lower() in _HARMLESS:
        return ["none"]
    words = [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)]
    if not words or _RUNS_ANYTHING & set(words):
        return ["unsure"]
    verb, every = words[0], set(words)
    traits: set[str] = set()
    if every & _FOREVER:
        traits.add("irreversible")
    if verb in _SENDS:
        traits.add("sends_out")
    elif verb in _CHANGES:
        traits.add("changes_things")
    elif verb in _READS or every & _ONLINE:
        if every & _ONLINE:
            # Fetching an address also tells that address whatever is written in it.
            traits |= {"reads_outside", "sends_out"}
        if every & (_OUTSIDE | _EITHER):
            traits |= {"reads_outside", "reads_private"}
        if every & _PRIVATE:
            traits.add("reads_private")
    elif every & _SENDS:
        traits.add("sends_out")
    return [t for t in starter.TRAITS if t in traits] or ["unsure"]


# --------------------------------------------------------------------------
# The questions
# --------------------------------------------------------------------------

_SHORT = {
    "reads_private": "reads private data", "reads_outside": "reads outsiders' text",
    "sends_out": "sends information out", "changes_things": "changes things", "irreversible": "cannot be undone",
    "none": "nothing risky", "unsure": "not sure",
}


def _ask(question: str) -> str:
    return input(question + " > ").strip()


def _choose(question: str, choices: "tuple[str, ...]", default: str) -> str:
    while True:
        answer = _ask(question).lower() or default
        if answer in choices:
            return answer
        _say(f"  Type {', '.join(filter(None, choices))}, or press Enter.")


def _check_project() -> None:
    _say("Checking this project. Files are only read; nothing is run...")
    try:
        report = scan.scan_project(".")
    except OSError as exc:
        _say(f"  Could not check it: {exc}")
        return
    if not report.findings:
        _say("  No problems found by these checks (that is not a guarantee).")
    else:
        totals = ", ".join(f"{n} {s}" for s in scan.SEVERITIES if (n := sum(f.severity == s for f in report.findings)))
        _say(f"  Found {len(report.findings)} problem(s): {totals}.")
        for f in report.findings[:3]:
            _say(f"    - {f.title} ({f.file})")
    _say("  Full report, with how to fix each: marshal-ai scan")


def _show_tools(tools: "dict[str, list[str]]", files: "dict[str, str]") -> None:
    width = max(map(len, tools), default=0)
    for number, (name, traits) in enumerate(tools.items(), 1):
        what = ", ".join(_SHORT[t] for t in traits)
        asks = "  -> asks you first" if starter._needs_approval(frozenset(traits)) else ""
        where = f"  [{files[name]}]" if name in files else ""
        _say(f"  {number:>2}. {name:<{width}}  {what}{asks}{where}")


def _change(name: str, current: "list[str]") -> "list[str]":
    _say(f"\nWhat does {name} do? Type one or more numbers, e.g. 1,3")
    for number, text in enumerate(starter.TRAITS.values(), 1):
        _say(f"  {number}) {text}")
    _say("  0) none of these, e.g. a calculator")
    _say("  9) not sure: ask me every time")

    def convert(answer: str) -> "list[str]":
        if not answer:
            return current
        return ["unsure"] if answer == "9" else starter._trait_choice(answer)

    return starter._ask("Enter keeps it as it is > ", convert)


def _new_tool(tools: "dict[str, list[str]]", name: str) -> None:
    if not _TOOL_NAME.fullmatch(name):
        _say("  Use the name from your code: letters, digits, _ . : - (up to 64).")
    else:
        tools[name] = _change(name, tools.get(name) or guess_traits(name))


def _ask_about_tools(known: "dict[str, list[str]]") -> "dict[str, list[str]]":
    """The tools found and remembered, confirmed by the user."""
    _say("\nYour agent's tools (what it can do)")
    files, skipped = find_tools()
    tools = {name: list(traits) for name, traits in known.items()}
    for name in files:
        tools.setdefault(name, guess_traits(name))
    if skipped:
        _say(f"  {skipped} name(s) with unusual characters were left out.")
    if not tools:
        _say("  I found none in the Python code. Type their names one at a time.")
        while (name := _ask("Tool name, e.g. send_email (Enter when done)")):
            _new_tool(tools, name)
        return tools
    _say("What each does is my guess from its name. Please check it.")
    while True:
        _say()
        _show_tools(tools, files)
        _say("A tool not in this list is refused.")
        answer = _ask("Enter = accept. A number = change it, -number = remove it, + = add one")
        if not answer and tools:
            return tools
        number = answer.lstrip("-")
        if number.isdecimal() and 1 <= int(number) <= len(tools):
            name = list(tools)[int(number) - 1]
            if answer.startswith("-"):
                del tools[name]
            else:
                tools[name] = _change(name, tools[name])
        elif answer.startswith("+"):
            name = answer[1:].strip() or _ask("Its name in your code")
            if name:
                _new_tool(tools, name)
        else:
            _say("  I did not understand that.")
        if not tools:
            _say("  The list is empty: add a tool with +, or press Ctrl-C to stop.")


def _ask_hosts(current: "list[str]") -> "list[str]":
    _say("\nWhich websites may your tools contact? e.g. api.yourshop.com, *.yourshop.com")
    keep = f"keep {', '.join(current)}" if current else "none (any web address is refused)"

    def convert(answer: str) -> "list[str]":
        return [starter._check_host(h) for h in re.split(r"[,\s]+", answer) if h] if answer else current

    return starter._ask(_terminal_safe(f"Enter = {keep} > "), convert)


# --------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------


def _stage(text: str, suffix: str, folder: str = "") -> str:
    """`text` in a new file beside its destination, so putting it in place is one step."""
    path = os.path.join(folder, f".marshal-new-{secrets.token_hex(8)}{suffix}")
    with open(path, "x", encoding="utf-8") as file:
        file.write(text)
    return path


def _backup(path: str) -> str:
    number = 1
    while os.path.lexists(name := f"{path}.bak" if number == 1 else f"{path}.bak{number}"):
        number += 1
    with open(name, "xb") as file:
        file.write(Path(path).read_bytes())
    return name


def _commit(files: "dict[str, str]") -> None:
    """Put every staged file in place, or none of the new ones."""
    created: list[str] = []
    try:
        for destination, staged in files.items():
            new = not os.path.lexists(destination)
            os.replace(staged, destination)
            if new:
                created.append(destination)
    except BaseException:
        for destination in created:
            os.unlink(destination)
        raise


def _write(settings: "dict[str, Any]", name: str, policy: Optional[str]) -> Any:
    """Write the settings, and the rules if `policy` is their text. The rules
    are attacked before they are put in place; returns that report."""
    staged: dict[str, str] = {}
    report = None
    try:
        if policy is not None:
            destination = settings["policy"]
            staged[destination] = _stage(policy, Path(destination).suffix)
            report = starter.check_policy_file(staged[destination], settings["tools"])
            if not report.passed:
                return report
        staged[name] = _stage(_settings_text(settings, name), Path(name).suffix)
        try:
            load_settings(staged[name])  # never leave a settings file the other commands would refuse
        except PolicyConfigError as exc:
            raise PolicyConfigError(str(exc).replace(staged[name], name)) from None
        _commit(staged)
        return report
    finally:
        for path in staged.values():
            if os.path.exists(path):
                os.unlink(path)


# --------------------------------------------------------------------------
# First run
# --------------------------------------------------------------------------


def _setup() -> int:
    try:
        import yaml  # noqa: F401
    except ImportError:
        _say('Setup needs one extra package. Run: pip install "marshal-ai[config]"  then run marshal-ai again.')
        return 2
    _say("Marshal setup. Press Enter to take the safe suggestion.")
    _say("Ctrl-C stops. Nothing is written until the last question is answered.")
    _say()
    _check_project()

    policy_path = next((p for p in ("policies.yaml", "policies.json") if os.path.lexists(p)), None)
    keep = replace = False
    if policy_path:
        _say(f"\n{policy_path} already exists.")
        replace = _choose("  1) keep it (Enter)  2) write new rules, saving a copy of the old", ("1", "2"), "1") == "2"
        keep = not replace
        if not _inside(policy_path):
            _say(f"{policy_path} links outside this folder, so I will not use it. Remove it and run me again.")
            return 2
        if keep:
            load_policies(policy_path)  # a broken rules file is better found now
    policy_path = policy_path or "policies.yaml"

    tools: dict[str, list[str]] = {}
    text = None
    if not keep:
        tools = _ask_about_tools({})
        if not tools:
            _say("\nNo tools, so no rules yet. Nothing was written. Run marshal-ai again when you know them.")
            return 0
        hosts = _ask_hosts([]) if any("sends_out" in t for t in tools.values()) else []
        text = starter.starter_policy(tools, hosts, format="json" if policy_path.endswith(".json") else "yaml")

    _say("\nWatching for attacks")
    _say("If an agent acts as if it was taken over, what should happen?")
    stop = _choose("  1) only tell me (Enter)  2) also stop that agent until you release it", ("1", "2"), "1") == "2"

    trail = next((p for p in ("audit.db", "audit.jsonl") if os.path.isfile(p) and _inside(p)), "audit.db")
    settings = {**_DEFAULTS, "policy": policy_path, "trails": {"app": trail}, "quarantine": "quarantine.db",
                "alerts": "alerts.db", "contain": "high" if stop else "off", "tools": tools}
    backup = _backup(policy_path) if replace else None
    new_list = not os.path.lexists("quarantine.db")
    report = _write(settings, "marshal.yaml", text)
    if report is not None and not report.passed:
        _say("\nThe new rules did not stop every known attack, so nothing was changed.")
        _say_lines("\n".join(starter._describe(report)))
        return 1
    if new_list and _inside("quarantine.db"):
        from marshal_ai.quarantine import Quarantine

        Quarantine("quarantine.db").close()
    _done(settings, report, backup)
    return 0


def _done(settings: "dict[str, Any]", report: Any, backup: Optional[str]) -> None:
    policy, trail = settings["policy"], settings["trails"]["app"]
    _say("\n" + "=" * 60)
    _say("DONE.")
    if report is not None:
        tried = sum(r.passed is not None for r in report.results)
        _say(f"Your rules stopped all {tried} known attacks I tried on them.")
    wrote = [f"{policy} (rules)"] if report is not None else []
    wrote += ["marshal.yaml (settings)", f"{settings['quarantine']} (stopped agents)"]
    _say(f"Wrote: {', '.join(wrote)}.")
    if backup:
        _say(f"Your old rules are saved as {backup}.")
    _say("\nONE THING LEFT: connect your agent.")
    if report is not None:
        _say("Put the first two lines at the top, and use the third wherever a tool is called now:")
        _say()
        _say_lines("\n".join(_CONNECT))
        _say('\n"chat-1" is the conversation: keep it the same for a whole conversation. Run your agent from this folder.')
    else:
        sink = "SQLiteAuditSink" if trail.endswith(".db") else "JSONLAuditSink"
        _say("Keep your code, and give each ToolGuard these (so Marshal can watch and stop):")
        _say()
        _say(f"    log = {sink}({trail!r})")
        _say(f"    policy = QuarantineToolPolicy(policies.tool_policy, Quarantine({settings['quarantine']!r}))")
        _say("    guard = ToolGuard(my_tool, policy=policy, audit_sink=log)")
    _say("\nThen run this to look for attacks (every few minutes keeps watch):  marshal-ai defend")
    _say("To stop every agent at once:  marshal-ai stop")
    _say("To change anything, run marshal-ai again or edit marshal.yaml.")


# --------------------------------------------------------------------------
# Later runs
# --------------------------------------------------------------------------


def _change_rules(settings: "dict[str, Any]", name: str) -> int:
    path = settings["policy"] or "policies.yaml"
    if os.path.lexists(path):
        _say(f"\nThis writes a new {path}. Changes you made to it by hand are not carried over.")
        _say("A copy of the old one is kept.")
        if _choose("Replace it? y/N", ("y", "n"), "n") != "y":
            _say("Nothing was changed.")
            return 0
    hosts: list[str] = []
    if os.path.isfile(path):
        rules = _load_source(path)
        load_policies(rules)
        for step in (rules.get("tool_policy") or {}).get("wrappers") or []:
            if step["type"] == "egress":
                hosts = list(step["allowed_hosts"])
    tools = _ask_about_tools(settings["tools"])
    if not tools:
        _say("No tools, so nothing was changed.")
        return 0
    if hosts or any("sends_out" in t for t in tools.values()):
        hosts = _ask_hosts(hosts)
    text = starter.starter_policy(tools, hosts, format="json" if path.endswith(".json") else "yaml")
    settings = {**settings, "policy": path, "tools": tools}
    backup = _backup(path) if os.path.lexists(path) else None
    report = _write(settings, name, text)
    if not report.passed:
        _say("\nThe new rules did not stop every known attack, so nothing was changed.")
        _say_lines("\n".join(starter._describe(report)))
        return 1
    _say(f"\nDone. New rules are in {path} and passed the attack tests.")
    if backup:
        _say(f"The old rules are saved as {backup}.")
    _say("Restart your agent to use them.")
    return 0


def _settings_menu(settings: "dict[str, Any]", name: str) -> int:
    stopping = settings["contain"] != "off"
    _say(f"\nSettings are in {Path(name).resolve()}")
    _say(f"  Rules file:             {settings['policy'] or 'none'}")
    _say(f"  Record of the agent:    {', '.join(settings['trails'].values()) or 'none'}")
    _say(f"  Stop attacking agents:  {'yes, at ' + settings['contain'] + ' or worse' if stopping else 'no, only tell me'}")
    _say(f"  Never stopped:          {', '.join(settings['never_contain']) or 'none'}")
    _say("Everything else: open the file in a text editor. Each line says what it does.")
    wanted = "stop doing that" if stopping else "start stopping them"
    if _choose(f"  1) {wanted}  Enter) leave it", ("1", ""), "") != "1":
        return 0
    _say("This rewrites the file; comments you added yourself are dropped.")
    if _choose("Go ahead? y/N", ("y", "n"), "n") != "y":
        _say("Nothing was changed.")
        return 0
    settings = {**settings, "contain": "off" if stopping else "high"}
    if not stopping and settings["quarantine"] is None:
        settings["quarantine"] = "quarantine.db"
    _write(settings, name, None)
    _say("Saved.")
    if not stopping:
        from marshal_ai.quarantine import Quarantine

        Quarantine(settings["quarantine"]).close()
        _say(f"Your agent's code must check {settings['quarantine']} for this to stop anything.")
    return 0


def _happening() -> int:
    """`defend`, looking only: nothing is stopped and no alert is recorded."""
    from marshal_ai.cli import build_parser

    args = build_parser().parse_args(["defend"])
    apply_settings(args)
    args.contain = args.alerts = None
    _say("Looking only; nothing is changed.")
    _say()
    args.func(args)
    return 0


def _menu(name: str) -> int:
    settings = load_settings(name)
    _say(f"This project is set up. Settings: {Path(name).resolve()}")
    _say()
    _say("  1) Check the project again (Enter)")
    _say("  2) Change the rules")
    _say("  3) See what is happening")
    _say("  4) Settings")
    _say("  q) Quit")
    choice = _choose("Number", ("1", "2", "3", "4", "q"), "1")
    if choice == "1":
        _check_project()
    elif choice == "2":
        return _change_rules(settings, name)
    elif choice == "3":
        return _happening()
    elif choice == "4":
        return _settings_menu(settings, name)
    return 0


def run() -> None:
    """`marshal-ai` with no arguments, in a terminal."""
    try:
        name = find_settings()
        status = _menu(name) if name else _setup()
    except (KeyboardInterrupt, EOFError):
        _say("\nStopped. Nothing half-written was left behind.")
        raise SystemExit(1)
    except (PolicyConfigError, ValueError, OSError, sqlite3.Error) as exc:
        _say_lines(str(exc), file=sys.stderr)
        raise SystemExit(2)
    if status:
        raise SystemExit(status)
