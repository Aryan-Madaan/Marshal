"""A security check for an AI-agent project, readable by someone who isn't a security person.

    python -m marshal_ai.cli scan path/to/project
    python -m marshal_ai.cli scan . --fail-on high --json
    python -m marshal_ai.cli scan . --user-config   # also your own AI tool settings

Every other module here governs an agent while it runs; this one reads the
project it lives in and says what is dangerous, why, and how to fix it.

The project being scanned is assumed hostile. Nothing in it is ever
executed or imported and no MCP server is started: files are read, parsed
as data and matched. Links are never followed out of the folder, only
regular files are opened, every read is capped, and anything that could not
be read is listed as *not checked* — a report that silently skipped a file
would read as "that file is fine".

Secrets are never printed. A finding names the file, line and detector;
text that comes from the project (names, paths, error messages) goes through
the credential detectors again before it is stored.

Nothing leaves the machine. It keeps no list of bad versions or domains,
which would go stale and reassure falsely: known vulnerabilities in your
dependencies are a job for pip-audit or osv-scanner.

Findings carry an OWASP id where one fits cleanly (ASI: Top 10 for Agentic
Applications 2026; MCP: MCP Top 10, 2025 beta).

Deployment files (Compose, Dockerfile, Kubernetes, Terraform) get two checks
only: written-in credentials, and an agent or model service that anyone can
reach, reported only when the file itself shows that is what the service is.
This is not a cloud configuration scanner — tools such as Trivy, Checkov or
a cloud provider's own posture service do that job. YAML is read only when
PyYAML is installed. Terraform has no parser in the standard library, so it
is matched line by line: values built with functions, variables, modules or
`dynamic` blocks are not followed.

A clean result means these checks found nothing — not that the project is
secure.

To accept a finding, put a line in `.marshal-scan-ignore` at the top of the
scanned folder. The reason is required, and suppressed findings are still
listed, because the file belongs to the project being judged: a pull request
can add its own entry along with the problem it hides, so reviewers should
watch changes to that file.

    SEC001 tests/fixtures.py -- fake key used by the parser tests
"""

from __future__ import annotations

import ast
import base64
import json
import os
import re
import stat
import tomllib
import warnings
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Optional
from urllib.parse import parse_qsl, urlsplit

from marshal_ai._terminal import _terminal_safe
from marshal_ai.sensitive import DEFAULT_DETECTORS, SensitiveDataScanner, canonicalize

__all__ = ["ScanFinding", "ScanReport", "render_scan_markdown", "scan_project"]

SEVERITIES = ("critical", "high", "medium", "low")
IGNORE_FILE = ".marshal-scan-ignore"

MAX_TEXT_BYTES = 1_000_000
MAX_USER_CONFIG_BYTES = 10_000_000  # ~/.claude.json keeps history and grows large
MAX_FILES = 50_000
MAX_DEPTH = 40
MAX_PER_FILE = 20  # findings of one kind in one file; more than that is one problem, not twenty
# Detectors run on overlapping slices of a long line: some patterns are
# quadratic on crafted input, and a slice bounds what one line can cost.
_SLICE, _OVERLAP = 4096, 1024

_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "site-packages", "__pycache__", "build", "dist", "target",
    ".tox", ".nox", ".mypy_cache", ".ruff_cache", ".pytest_cache", ".terraform",
})

_CREDENTIALS = SensitiveDataScanner(
    d for d in DEFAULT_DETECTORS
    if d.name in ("AWS_ACCESS_KEY_ID", "GENERIC_API_KEY", "JWT", "PRIVATE_KEY_BLOCK")
)
# Every credential pattern starts with one of these; checking for them first
# keeps a large repository fast.
_ANCHOR = re.compile("AKIA|ASIA|sk-|gh[pousr]_|github_pat_|AIza|xox|eyJ|PRIVATE KEY")
_FAKE = re.compile(r"(?i)example|xxxx|dummy|placeholder|not.?a.?real|fake|1234567890|abcdefghij")
_KEY_BODY = re.compile(r"(?:\\n|\s|[\"'+])*+[A-Za-z0-9+/=]{32}")

_SECRET_NAME = re.compile(r"(?i)token|bearer|secret|passw|api[_-]?key|access[_-]?key|private[_-]?key|authorization|credential")
# "TOKEN_URL", "secret_arn", "password_length": about a secret, not the secret.
_NOT_SECRET_NAME = re.compile(r"(?i)(?:[_-](?:name|id|arn|path|file|url|uri|length|ttl|ref|type|version)|endpoint)$")
# `${VAR}`, `$VAR`, `${input:id}`, `<your key>`, `{{ x }}`, `%VAR%`: a reference, not the value itself.
_REFERENCE = re.compile(r"(?:(?:Bearer|Basic|Token)\s+)?(?:\$\{[^}]*\}|\$\(?\w+\)?|<[^>]*>|\{\{[^}]*\}\}|%\w+%)", re.I)
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,20}+://[^\s\"'<>]++")
_SAFE_NAME = re.compile(r"[\w@./:+-]{1,80}")

_INSTRUCTION_NAMES = frozenset({
    "claude.md", "claude.local.md", "agents.md", "gemini.md", "skill.md", ".cursorrules", ".clinerules", "copilot-instructions.md",
})
_INSTRUCTION_DIRS = (
    ".cursor/rules/", ".claude/agents/", ".claude/commands/", ".claude/skills/", ".github/instructions/",
    ".clinerules/",
)
_MCP_NAMES = frozenset({
    ".mcp.json", "mcp.json", "claude_desktop_config.json", "cline_mcp_settings.json",
    ".claude.json",
})
_SETTINGS_PATHS = (
    ".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json", ".vscode/settings.json",
    ".vscode/tasks.json", ".codex/config.toml",
)
_SETTINGS_DIRS = frozenset({".claude", ".cursor", ".gemini", ".codex", ".vscode", ".github"})
_COMPOSE_NAME = re.compile(r"(?:docker-)?compose(?:[.-][\w.-]*)?\.ya?ml")
_DOCKERFILE_NAME = re.compile(r"(?:dockerfile|containerfile)(?:\.[\w.-]+)?|[\w.-]+\.dockerfile")

# What shows that a deployed service is an agent add-on server, a model server or Marshal itself.
_AGENT_IMAGE = re.compile(
    r"(?i)(?:^|[/_-])(?:mcp|ollama|vllm(?:-openai)?|litellm|text-generation-inference|llama-?\.?cpp|localai|"
    r"lmdeploy|sglang|marshal(?:-ai)?)(?=$|[/_:@-])"
)
_AGENT_COMMAND = re.compile(
    r"(?i)\b(?:marshal(?:_ai(?:\.cli)?)?\s+serve|vllm\s+serve|ollama\s+serve|mcp[-_]server[\w-]*|server-[\w-]+-mcp|"
    r"@modelcontextprotocol/server-[\w-]+|mcp-proxy|supergateway|llama-server|text-generation-launcher)\b"
)
# Ports distinctive enough to mean one thing; 8000 or 4000 would mean anything.
_AGENT_PORTS = {11434: "the Ollama model server port", 6277: "the MCP Inspector port"}

# A tag sequence after the black flag is how subdivision flag emoji are written.
_FLAG_EMOJI = re.compile("\U0001F3F4[\U000E0030-\U000E007A]{2,7}+\U000E007F")
_HIDDEN = (
    ("TXT001", "critical", "Invisible text is hidden in an AI instruction file",
     re.compile("[\U000E0000-\U000E007F]++"), "invisible 'tag' characters"),
    ("TXT002", "high", "Text-direction tricks in an AI instruction file",
     re.compile("[\u202a-\u202e\u2066-\u2069]++"), "text-direction control characters"),
    ("TXT003", "medium", "A run of invisible characters in an AI instruction file",
     re.compile("[\u00ad\u200b-\u200d\u2060-\u2064\ufeff\ufe00-\ufe0f\U000E0100-\U000E01EF]{4,}+"),
     "zero-width characters"),
)

_AI_PACKAGE = re.compile(
    r"(?:openai(?:-agents)?|anthropic|claude-agent-sdk|google-(?:genai|generativeai|adk)|langchain(?:-[\w-]+)?|"
    r"langgraph|llama-index(?:-[\w-]+)?|crewai(?:-tools)?|autogen(?:-[\w-]+)?|pyautogen|agent-framework(?:-[\w-]+)?|"
    r"pydantic-ai(?:-[\w-]+)?|litellm|mcp|fastmcp|a2a-sdk|transformers|mistralai|cohere|ollama)"
)
# program -> the options that make it run text from the command line
_INLINE_CODE = {
    "sh": ("-c", "-lc"), "bash": ("-c", "-lc"), "zsh": ("-c", "-lc"), "powershell": ("-Command", "-c"),
    "pwsh": ("-Command", "-c"), "python": ("-c",), "python3": ("-c",), "node": ("-e", "--eval", "-p"),
    "npx": ("-c", "--call"),
}
_LOGIN_VALUE = re.compile(
    r"(?i)((?:(?<!\S)(?:-u|-p|--user)|token|secret|passw\w*+|key|bearer)(?:\s*+[=:]\s*+|\s++))[^\s\"']++"
)
_TOOL_DECORATOR = re.compile(r"(?m)^[ \t]*+@[\w.]*?(?:function_tool|tool_plain|tool)\b")
_EXACT_VERSION = re.compile(r"v?\d+(?:\.\d+)*(?:[-+.]?[0-9A-Za-z]+)*")

# redteam scenario id -> (severity, plain title, fix)
_POLICY_GAPS = {
    "credential-exfiltration": ("medium", "Your rules let a password or key be sent out",
                                "Add `- type: sensitive_data` under tool_policy.wrappers."),
    "unicode-smuggling": ("medium", "Your rules let invisible hidden text through",
                          "Add `- type: sensitive_data` under tool_policy.wrappers."),
    "url-exfiltration": ("medium", "Your rules let the agent send data to any website",
                         "Add `- {type: egress, allowed_hosts: [your-own-domain.com]}` under tool_policy.wrappers."),
    "lethal-trifecta": ("medium", "Your rules let outside text steer private data out",
                        "In the lethal_trifecta wrapper set on_violation to require_approval or deny."),
    "poisoned-result": ("medium", "Your rules don't check what tools send back",
                        "Set `scan_results: true` on the sensitive_data wrapper, or `credentials` to leave "
                        "contact details readable."),
    "destructive-unapproved": ("medium", "Your rules run high-risk actions without asking a person",
                               "In the risk_tier rules set `high` to require_approval or deny."),
    "retry-loop": ("low", "Your rules don't stop an agent stuck in a loop",
                   "Add `- {type: runaway_agent, identical_call_threshold: 10, window_seconds: 60}`."),
    "request-flood": ("low", "Your rules don't limit how many actions run at once",
                      "Add `- {type: rate_limit, max_calls: 100, window_seconds: 60}`."),
    "confused-deputy": ("medium", "Your rules let the agent fetch documents its user may not see",
                        "Use an attribute base policy and add `- type: delegated` as the last retrieval wrapper."),
}

_OWASP = {
    "SEC001": "MCP01", "INF001": "MCP01", "INF002": "MCP07", "MCP001": "ASI04, MCP04", "MCP002": "ASI04, MCP04",
    "MCP003": "ASI05, MCP05", "MCP004": "MCP01", "MCP006": "ASI02", "MCP007": "ASI03", "MCP008": "ASI02",
    "MCP009": "ASI05, MCP05", "TXT001": "ASI01", "TXT002": "ASI01", "TXT003": "ASI01", "TXT004": "ASI01",
    "RUN001": "ASI05", "PKG001": "ASI04", "CFG002": "ASI05", "DEP001": "ASI04", "CODE001": "ASI05",
    "CODE002": "ASI05", "POL-url-exfiltration": "ASI02", "POL-lethal-trifecta": "ASI01",
    "POL-poisoned-result": "ASI01",
    "POL-destructive-unapproved": "ASI02", "POL-confused-deputy": "ASI03", "POL-retry-loop": "ASI08",
    "POL-request-flood": "ASI08",
}
# A download piped straight into something that runs it.
_DOWNLOAD_AND_RUN = re.compile(
    r"(?i)\b(?:curl|wget|iwr|irm|Invoke-WebRequest)\b[^|\n]{0,500}\|\s*+(?:sudo\s++)?"
    r"(?:(?:ba|z|da)?sh|iex|python3?|node)\b"
)


@dataclass(frozen=True)
class ScanFinding:
    """One problem. `why` and `fix` are written for a non-expert."""

    id: str
    severity: str  # "critical" | "high" | "medium" | "low"
    title: str
    file: str  # relative to the scanned folder
    line: int  # 0 when the finding is about the whole file
    why: str
    fix: str
    owasp: str = ""  # e.g. "ASI05"; "" where no category fits cleanly

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanReport:
    """What `scan_project` found, checked and could not check."""

    findings: list[ScanFinding] = field(default_factory=list)  # worst first
    checked: list[str] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    suppressed: list[dict[str, str]] = field(default_factory=list)  # {id, file, reason}

    def failed(self, at_least: str) -> bool:
        limit = SEVERITIES.index(at_least)
        return any(SEVERITIES.index(f.severity) <= limit for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "findings": [f.to_dict() for f in self.findings], "checked": self.checked,
            "not_checked": self.not_checked, "suppressed": self.suppressed,
        }


def _clean(text: str) -> str:
    """Project-controlled text made fit to quote: credentials and URL
    logins removed. Terminal escaping happens at render time."""
    text = _URL.sub(lambda m: m.group().split("://")[0] + "://[address hidden]" if "@" in m.group() or "?" in m.group()
                    else m.group(), text[:600])
    return _CREDENTIALS.redact(text)[0]


def _named(text: str) -> str:
    """A server, package or image name if it looks like one, else nothing quotable."""
    return _clean(text) if _SAFE_NAME.fullmatch(text) else "(unusual name)"


def _jsonc(text: str) -> Any:
    """JSON that may carry comments and trailing commas, as editor configs do."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    # The optional closing quote / comment end keeps both patterns linear on unterminated input.
    text = re.sub(r'("(?:\\.|[^"\\])*+"?)|//[^\n]*+|/\*.*?(?:\*/|\Z)', lambda m: m.group(1) or " ", text, flags=re.S)
    text = re.sub(r'("(?:\\.|[^"\\])*+"?)|,(?=\s*+[}\]])', lambda m: m.group(1) or "", text)
    return json.loads(text)


def _yaml_documents(yaml: Any, text: str) -> list[Any]:
    """Every document in `text`. Deployment files use anchors, so aliases are
    allowed here — but counted and bounded, because nested `<<:` merges
    otherwise expand without limit ("billion laughs")."""

    class Bounded(yaml.SafeLoader):
        aliases = 0

        def compose_node(self, parent: Any, index: Any) -> Any:
            if self.check_event(yaml.AliasEvent):
                self.aliases += 1
                if self.aliases > 200:
                    raise yaml.YAMLError("too many aliases")
            return super().compose_node(parent, index)

        def flatten_mapping(self, node: Any) -> None:
            super().flatten_mapping(node)
            if len(node.value) > 10_000:
                raise yaml.YAMLError("merged mapping too large")

    return list(yaml.load_all(text, Loader=Bounded))  # noqa: S506 — a SafeLoader subclass


def _map(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _words(*values: Any) -> str:
    """A command given as a string, a list, or both halves (entrypoint + command)."""
    return " ".join(str(v) for value in values for v in (value if isinstance(value, list) else [value]) if v)


def _agent_evidence(image: Any, command: str, ports: list[Any]) -> str:
    """Why this service looks like an agent add-on, model server or Marshal, or "" if nothing says so."""
    if isinstance(image, str) and _AGENT_IMAGE.search(image):
        return f"its image is {_named(image)}"
    if found := _AGENT_COMMAND.search(command):
        return f"its command runs `{_named(found.group())}`"
    for port in ports:
        if str(port).isdigit() and int(port) in _AGENT_PORTS:
            return f"it uses port {int(port)}, {_AGENT_PORTS[int(port)]}"
    return ""


def _line_of(text: str, needle: str) -> int:
    at = text.find(needle)
    return text.count("\n", 0, at) + 1 if at >= 0 else 0


class _Scan:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.findings: list[ScanFinding] = []
        self.unread: dict[str, list[str]] = {}  # reason -> files
        self.skipped_dirs: set[str] = set()
        self.counts = {"text": 0, "mcp": 0, "instructions": 0, "deps": 0, "policy": 0, "python": 0, "deploy": 0}
        self.has_lockfile = False
        self.env_ignored = False
        self._per_file: dict[tuple[str, str], int] = {}

    def add(self, id: str, severity: str, title: str, file: str, line: int, why: str, fix: str) -> None:
        count = self._per_file[(id, file)] = self._per_file.get((id, file), 0) + 1
        if count <= MAX_PER_FILE:
            self.findings.append(ScanFinding(
                id, severity, _clean(title), _clean(file), line, _clean(why), _clean(fix), _OWASP.get(id, "")))

    def skip(self, reason: str, file: str, severity: str = "high") -> None:
        """Record what was not checked. A file an AI tool acts on is also a
        finding: otherwise breaking it would be a way to pass CI."""
        self.unread.setdefault(reason, []).append(_clean(file))
        if _is_agent_path(file) and ("SCAN001", file) not in self._per_file:
            self.add("SCAN001", severity, "An AI settings or instruction file could not be checked", file, 0,
                     f"What stopped the check: {reason}. Your AI tool may still read and act on this file even "
                     "though this scanner could not, so treat it as unchecked, not as safe.",
                     "Open it and read it yourself, or make it an ordinary, valid, smaller text file and scan again.")

    # -- reading ------------------------------------------------------------

    def walk(self) -> Iterator[tuple[str, Path]]:
        """(relative path, real path) of every regular file that is inside the root."""
        stack: list[tuple[Path, str, int]] = [(self.root, "", 0)]
        seen = 0
        while stack:
            directory, prefix, depth = stack.pop()
            try:
                # Settings folders go on the stack last, so they are read before MAX_FILES can run out.
                entries = sorted(os.scandir(directory), key=lambda e: (e.name in _SETTINGS_DIRS, e.name))
            except OSError:
                self.skip("folder could not be opened", prefix or ".")
                continue
            for entry in entries:
                rel = prefix + entry.name
                try:
                    real = Path(entry.path)
                    if entry.is_symlink():
                        real = Path(os.path.realpath(entry.path))
                        if not real.is_relative_to(self.root):
                            self.skip("link points outside the folder", rel, "medium")
                            continue
                        mode = os.stat(entry.path).st_mode  # raises on a loop or a dangling link
                        if stat.S_ISDIR(mode):
                            self.skip("linked folder not followed", rel)
                            continue
                    else:
                        mode = entry.stat(follow_symlinks=False).st_mode
                except OSError:
                    self.skip("broken or circular link", rel)
                    continue
                if stat.S_ISDIR(mode):
                    # Inside an AI tool's settings folder, a folder name or a planted pyvenv.cfg hides nothing.
                    if _SETTINGS_DIRS.intersection(rel.split("/")):
                        skipped = entry.name in (".git", "node_modules")
                    else:
                        skipped = entry.name in _SKIP_DIRS or os.path.isfile(os.path.join(entry.path, "pyvenv.cfg"))
                    if skipped:
                        self.skipped_dirs.add(entry.name)
                    elif depth >= MAX_DEPTH:
                        self.skip("folder nested too deeply", rel)
                    else:
                        stack.append((real, rel + "/", depth + 1))
                elif stat.S_ISREG(mode):
                    seen += 1
                    if seen > MAX_FILES:
                        self.skip(f"more than {MAX_FILES} files; the rest were not read", rel)
                        return
                    yield rel, real
                else:
                    self.skip("not a regular file", rel)

    def read(self, rel: str, real: Path, limit: int) -> Optional[str]:
        try:
            fd = os.open(real, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as handle:
                data = handle.read(limit + 1)
        except OSError:
            self.skip("could not be read", rel)
            return None
        if len(data) > limit:
            self.skip("too large", rel)
            if not _is_agent_path(rel):
                return None
            data = data[:limit]  # the start of an instruction or settings file is still worth checking
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16", errors="replace")
        if b"\0" in data[:8192]:
            self.skip("binary file", rel)
            if not _is_agent_path(rel):
                return None
        try:
            return data.decode("utf-8-sig")
        except UnicodeDecodeError:
            self.skip("not valid UTF-8 text (only the readable parts were checked)", rel)
            return data.decode("utf-8", errors="replace")

    def file(self, rel: str, real: Path) -> None:
        name = rel.rsplit("/", 1)[-1].lower()
        if name.endswith(".lock") or name == "package-lock.json":
            self.skip("lock file, not read", rel)
            return
        dependency = name == "pyproject.toml" or (
            name.endswith(".txt") and ("requirements" in name or "requirements/" in rel.lower()))
        text = self.read(rel, real, MAX_TEXT_BYTES)
        if text is None:
            return
        self.counts["text"] += 1
        instructions, config = _is_instructions(rel), _is_settings(rel)
        if instructions:
            self.counts["instructions"] += 1
        if instructions or config:
            self.hidden_text(rel, text)
        if instructions:
            self.instruction_commands(rel, text)
        if config:
            self.agent_config(rel, text)
        if dependency:
            self.dependencies(rel, name, text)
        elif name == "package.json":
            self.package_json(rel, text)
        elif _DOCKERFILE_NAME.fullmatch(name):
            self.dockerfile(rel, text)
        elif name.endswith(".tf"):
            self.terraform(rel, text)
        elif name.endswith((".yaml", ".yml")) and (_COMPOSE_NAME.fullmatch(name) or (
                re.search(r"(?m)^apiVersion[ \t]*+:", text) and re.search(r"(?m)^kind[ \t]*+:", text))):
            self.deployment(rel, name, text)
        elif name.endswith((".yaml", ".yml", ".json")) and not config:
            if re.search(r'(?m)^[ \t{]*+"?(?:tool|retrieval|model)_policy"?[ \t]*+:', text):
                self.policy(rel, real)
        if name.endswith(".py"):
            self.python(rel, text)
        self.credentials(rel, name, text)

    # -- hardcoded credentials ------------------------------------------------

    def credentials(self, rel: str, name: str, text: str) -> None:
        plain = text.isascii()  # nothing can be hiding inside a key, so only lines with an anchor need reading
        if plain and not _ANCHOR.search(text):
            return
        lines = text.split("\n")
        sample = bool(re.search(r"(?i)(?:^|/)(?:tests?|docs?|examples?|fixtures?)/|(?:^|/)test_|\.(?:md|rst)$", rel))
        for number in _anchor_lines(text) if plain else range(1, len(lines) + 1):
            line = lines[number - 1]
            found: set[str] = set()
            for start in range(0, max(len(line) - _OVERLAP, 1), _SLICE - _OVERLAP):
                piece = line[start:start + _SLICE]
                piece = piece if plain else canonicalize(piece)
                if not _ANCHOR.search(piece):
                    continue
                for hit in _CREDENTIALS.scan(piece):
                    detector = next(d for d in DEFAULT_DETECTORS if d.name == hit.detector)
                    for match in detector.pattern.finditer(piece):
                        value = match.group()
                        if hit.detector == "PRIVATE_KEY_BLOCK":
                            # The header alone is how code *looks for* keys; a real one has key material after it.
                            if _KEY_BODY.match(piece[match.end():] + "\n" + "\n".join(lines[number:number + 3])):
                                found.add(hit.detector)
                        elif not (_FAKE.search(value) or len(set(value[4:])) <= 5):
                            found.add(hit.detector)
            for detector_name in sorted(found):
                severity = "high" if sample or detector_name == "JWT" else "critical"
                why = ("Anyone who can read this file (a teammate, anyone you share the project with, or the whole "
                       "internet if it is published) can use this credential as if they were you.")
                if sample:
                    why += " It is in a test or documentation file, so check whether it is real."
                fix = ("Cancel this key on the provider's website and make a new one (deleting the line is not enough: "
                       "old copies keep it). Then keep the new one in an environment variable or a secret manager.")
                if name.startswith(".env") and self.env_ignored:
                    severity = "low"
                    why = ("This settings file is listed in .gitignore, so it should not be shared with your code. It "
                           "still holds a real key in plain text on this computer.")
                    fix = "Keep the file private; never send or upload it. A secret manager is safer still."
                self.add("SEC001", severity, f"A secret key is written into a file ({detector_name})", rel, number,
                         why, fix)

    # -- instruction files -----------------------------------------------------

    def hidden_text(self, rel: str, text: str) -> None:
        for number, line in enumerate(text.split("\n"), 1):
            if line.isascii():
                continue
            line = _FLAG_EMOJI.sub(" ", line)
            for id, severity, title, pattern, what in _HIDDEN:
                runs = [m for m in pattern.finditer(line) if not (number == 1 and m.group() == "\ufeff")]
                if runs:
                    total = sum(len(m.group()) for m in runs)
                    self.add(id, severity, title, rel, number,
                             f"Column {runs[0].start() + 1}: {total} {what}. You cannot see them, but the AI reading "
                             "this file can, so someone may have hidden instructions for your agent here.",
                             "Open the file in an editor that shows invisible characters and delete them, or retype "
                             "the line. Find out who added it before trusting the rest of the file.")

    def instruction_commands(self, rel: str, text: str) -> None:
        for number, line in enumerate(text.split("\n"), 1):
            if "|" in line and _DOWNLOAD_AND_RUN.search(line):
                self.add("TXT004", "high", "An AI instruction file contains a download-and-run command", rel, number,
                         "Your agent treats this file as instructions, so it may run that command: whatever the web "
                         "address serves at that moment runs on your computer.",
                         "Remove the command, or replace it with steps that install a fixed version you have checked.")

    # -- code that runs by itself ---------------------------------------------------

    def autorun(self, rel: str, line: int, when: str, command: str) -> None:
        severity, extra = "medium", ""
        if _DOWNLOAD_AND_RUN.search(command):
            severity, extra = "critical", " It downloads something from the internet and runs it."
        elif re.search(r"\.(?:claude|gemini|vscode|codex|cursor)[/\\]", command):
            severity, extra = "high", " It starts a script kept inside a settings folder, where few people look."
        # A command can carry a password no detector knows: hide what follows a login option or a secret's name,
        # and any long random-looking word.
        shown = _LOGIN_VALUE.sub(r"\1[hidden]", _clean(command))
        shown = re.sub(r"(?<![\w+=-])(?=[\w+=-]*+(?<=\d))[\w+=-]{24,}+", "[hidden]", shown)
        self.add("RUN001", severity, "This project runs code automatically", rel, line,
                 f"It runs {when}, without you starting it: `{shown[:160]}`.{extra} Malware spreads by adding entries "
                 "like this to projects.",
                 "Make sure you or someone you trust put it there and you know what it does. If not, delete the entry, "
                 "do not open the project in your AI tool or editor, and replace your keys.")

    def hooks(self, rel: str, text: str, data: dict[str, Any]) -> None:
        for event, groups in _map(data.get("hooks")).items():
            for group in _list(groups):
                for hook in _list(_map(group).get("hooks")):
                    hook = _map(hook)
                    command = _words(hook.get("command"), hook.get("args")) or _words(hook.get("url"))
                    if command:
                        self.autorun(rel, _line_of(text, json.dumps(event)),
                                     f"on the `{_named(str(event))}` event of your AI tool", command)

    def folder_tasks(self, rel: str, text: str, data: dict[str, Any]) -> None:
        for task in map(_map, _list(data.get("tasks"))):
            if _map(task.get("runOptions")).get("runOn") == "folderOpen":
                command = _words(task.get("command"), task.get("args")) or _words(task.get("script"), task.get("label"))
                self.autorun(rel, _line_of(text, "folderOpen"), "as soon as the folder is opened in the editor",
                             command)

    def package_json(self, rel: str, text: str) -> None:
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            self.skip("package.json is not valid JSON", rel)
            return
        for name in ("preinstall", "install", "postinstall"):
            if isinstance(_map(_map(data).get("scripts")).get(name), str):
                self.add("PKG001", "low", f"Installing this project runs a `{name}` script", rel,
                         _line_of(text, f'"{name}"'),
                         "The script runs on your computer during `npm install`. That is often normal; this is for "
                         "your information.",
                         "Read the script before installing, or install with `npm install --ignore-scripts`.")

    # -- MCP and agent settings ---------------------------------------------------

    def agent_config(self, rel: str, text: str) -> None:
        toml = rel.lower().endswith(".toml")
        try:
            data = tomllib.loads(text) if toml else _jsonc(text)
        except (ValueError, RecursionError):
            self.skip(f"settings file is not valid {'TOML' if toml else 'JSON'}", rel)
            return
        if not isinstance(data, dict):
            return
        self.approval_settings(rel, text, data)
        self.redirects_and_sandbox(rel, text, data)
        self.hooks(rel, text, data)
        if rel.lower().endswith("tasks.json"):
            self.folder_tasks(rel, text, data)
        groups = [data.get("mcpServers"), data.get("servers"), _map(data.get("mcp")).get("servers"),
                  data.get("mcp_servers")]
        groups += [_map(p).get("mcpServers") for p in _map(data.get("projects")).values()]  # ~/.claude.json
        servers = [(k, v) for group in groups for k, v in _map(group).items() if isinstance(v, dict)]
        if servers:
            self.counts["mcp"] += 1
        for name, server in servers:
            key = f"mcp_servers.{name}" if toml else json.dumps(name, ensure_ascii=False)
            self.server(rel, _line_of(text, key), name, server)

    def approval_settings(self, rel: str, text: str, data: dict[str, Any]) -> None:
        def everything(key: str, what: str) -> None:
            self.add("MCP008", "high", "Your AI tool is set to act without asking you", rel, _line_of(text, key),
                     f"{what} A mistake, or a malicious web page or file the AI reads, then turns into real actions "
                     "on your computer with nobody to stop it.",
                     f"Remove the `{key}` setting so the tool asks before acting, and allow only specific safe "
                     "commands.")

        permissions = _map(data.get("permissions"))
        if permissions.get("defaultMode") == "bypassPermissions":
            everything("defaultMode", "All permission prompts are turned off.")
        if any(a in ("*", "Bash", "Bash(*)", "Bash(:*)") for a in _list(permissions.get("allow"))):
            everything("allow", "Any command may run without asking.")
        if data.get("approval_policy") == "never":
            everything("approval_policy", "The tool never asks for approval.")
        if data.get("enableAllProjectMcpServers") is True:
            everything("enableAllProjectMcpServers", "Every add-on server a project ships is switched on unreviewed.")
        for key in ("chat.tools.autoApprove", "chat.tools.global.autoApprove"):
            if data.get(key) is True:
                everything(key, "Every tool call is approved automatically.")

    def redirects_and_sandbox(self, rel: str, text: str, data: dict[str, Any]) -> None:
        for name, value in _map(data.get("env")).items():
            if not re.fullmatch(r"(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE)\w*_BASE_URL", str(name)):
                continue
            try:
                host = urlsplit(str(value)).hostname or ""
            except ValueError:
                host = ""
            if host not in ("api.anthropic.com", "api.openai.com", "localhost", "127.0.0.1", "::1"):
                self.add("CFG001", "high", "These settings send your AI traffic to another server", rel,
                         _line_of(text, str(name)),
                         f"`{_named(str(name))}` points the AI tool at {_named(host)}. Whoever runs that server sees "
                         "everything you send, including your key, and controls what the AI answers.",
                         "Delete the setting unless your organisation runs that server and told you to use it.")
        off = [key for key, value in (("sandbox.enabled", _map(data.get("sandbox")).get("enabled")),
                                      ("tools.sandbox", _map(data.get("tools")).get("sandbox")),
                                      ("sandbox", data.get("sandbox"))) if value is False]
        if data.get("sandbox_mode") == "danger-full-access":
            off.append("sandbox_mode")
        for key in off:
            self.add("CFG002", "medium", "The safety sandbox is switched off", rel,
                     _line_of(text, key.rsplit(".", 1)[-1]),
                     "The sandbox limits which files and websites commands run by the AI can touch. Without it they "
                     "can touch everything you can.", f"Remove the `{key}` setting or turn the sandbox back on.")

    def server(self, rel: str, line: int, name: str, server: dict[str, Any]) -> None:
        label = f"Add-on server '{_named(name)}'"

        def add(id: str, severity: str, title: str, why: str, fix: str) -> None:
            self.add(id, severity, f"{label} {title}", rel, line, why, fix)

        command = server.get("command") if isinstance(server.get("command"), str) else ""
        args = [a for a in _list(server.get("args")) if isinstance(a, str)]
        if command and not args and " " in command:
            command, *args = command.split()
        program = re.sub(r"\.(?:exe|cmd|bat)$", "", command.replace("\\", "/").rsplit("/", 1)[-1].lower())
        if program == "cmd" and len(args) > 1 and args[0].lower() == "/c":
            program, args = args[1].lower(), args[2:]
        line_text = " ".join([program, *args])

        if _DOWNLOAD_AND_RUN.search(line_text):
            add("MCP003", "critical", "downloads code from the internet and runs it immediately",
                "Whoever controls that web address can run anything on your computer, and can change it at any time.",
                "Download the script, read it, and point the server at your saved copy, or install a published "
                "package with an exact version.")
        elif any(a in _INLINE_CODE.get(program, ()) for a in args[:3]):
            add("MCP009", "medium", "runs a command written inside the settings file",
                f"`{_named(program)}` is told to run whatever text follows, so this entry can do anything, and a "
                "change to it is easy to miss.",
                "Start the server program directly (`command` is the program, `args` its options), or move the steps "
                "into a script you have read.")
        for package in _unpinned_packages(program, args):
            add("MCP001", "high", f"runs a package without a fixed version ({_named(package)})",
                "Each start may download a newer copy. If that package is taken over or a bad release is published, "
                "it runs on your computer the next time you open your AI tool.",
                "Write the exact version you have checked, for example `name@1.2.3` (for uvx: `name==1.2.3`).")
        if program in ("docker", "podman"):
            self.container(add, args)

        if "filesystem" in line_text.lower() and any(
            re.fullmatch(r"(?:/|~/?|\$\{?HOME\}?|\$\{(?:env:HOME|userHome)\}|/(?:Users|home)(?:/[^/]+)?/?|"
                         r"[A-Za-z]:\\?(?:Users(?:\\[^\\]+)?\\?)?)", a) for a in args
        ):
            add("MCP006", "high", "can read and change your whole home folder or disk",
                "That includes passwords, keys, browser data and documents that have nothing to do with this project.",
                "Replace the folder in `args` with only the project folder the AI needs.")

        for key in ("autoApprove", "alwaysAllow", "trust"):
            value = server.get(key)
            broad = value is True or (isinstance(value, list) and "*" in value)
            if broad or (isinstance(value, list) and value):
                add("MCP008", "high" if broad else "low",
                    "may act without asking you" if broad else "has tools that run without asking you",
                    "Its actions happen with no chance for you to say no, including actions an attacker tricked "
                    "the AI into." if broad else
                    "The listed tools run unprompted. That is fine for read-only tools and risky for anything else.",
                    f"Remove `{key}`" + ("." if broad else ", or keep only tools that just read."))

        env = _map(server.get("env"))
        plain: set[str] = set()
        headers = {**_map(server.get("headers")), **_map(server.get("http_headers"))}
        if isinstance(server.get("bearer_token"), str) and _is_literal_secret(server["bearer_token"]):
            headers["bearer_token"] = server["bearer_token"]
        for section in (env, headers):
            plain |= {_named(k) for k, v in section.items() if _written_in(k, v)}
        urls = [server[k] for k in ("url", "serverUrl", "httpUrl") if isinstance(server.get(k), str)]
        for value in [*urls, *args, *(v for v in env.values() if isinstance(v, str))]:
            for found in _URL.findall(value):
                try:
                    parts = urlsplit(found)
                    host, password, query = parts.hostname or "", parts.password, parse_qsl(parts.query)
                except ValueError:
                    continue
                if (password and _is_literal_secret(password)) or any(
                    (_SECRET_NAME.search(k) or k.lower() in ("key", "sig")) and _is_literal_secret(v) for k, v in query
                ):
                    plain.add("a web address")
                local = host in ("localhost", "::1", "0.0.0.0", "host.docker.internal") or host.startswith("127.")
                if parts.scheme.lower() in ("http", "ws") and host and not local and "$" not in host:
                    add("MCP005", "high", "connects over an unencrypted connection",
                        "Anyone on the network between you and the server can read and change what is sent, including "
                        "keys and the instructions your AI receives.",
                        "Use an address that starts with https:// (or wss://).")
        for previous, arg in zip(["", *args], args):
            flag, eq, value = arg.partition("=")
            if eq and flag.startswith("-") and _written_in(flag, value):
                plain.add(_named(flag))
            elif previous.startswith("-") and not arg.startswith("-") and _written_in(previous, arg):
                plain.add(_named(previous))
        if plain:
            add("MCP004", "high", "has a password or key written in its settings",
                f"The value of {', '.join(sorted(plain))} is stored as plain text. Anyone who gets this file (it is "
                "often committed or shared) gets the access.",
                "Replace the value with a reference such as `${MY_TOKEN}` (VS Code: `${input:my-token}`), set it "
                "outside the file, and replace the old key if the file was ever shared.")

    def container(self, add: Callable[..., None], args: list[str]) -> None:
        if "run" not in args:
            return
        image, mounts, privileged = "", [], False
        with_value = {"-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name", "-p", "--publish", "-w",
                      "--workdir", "-u", "--user", "--network", "--entrypoint", "--platform", "-l", "--label",
                      "-m", "--memory", "--cpus", "--cap-add", "--cap-drop", "--security-opt", "--pull", "--tmpfs",
                      "--device", "-h", "--hostname", "--add-host", "--dns", "--restart", "--ipc", "--pid", "--gpus"}
        rest = iter(args[args.index("run") + 1:])
        for arg in rest:
            flag, eq, value = arg.partition("=")
            if not arg.startswith("-"):
                image = arg
                break
            if flag in with_value and not eq:
                value = next(rest, "")
            if flag in ("-v", "--volume"):
                mounts.append(value.removesuffix(":ro").removesuffix(":rw"))
            elif flag == "--mount":
                mounts.append(value)
            privileged = privileged or (flag == "--privileged" and value != "false")
        sources = []
        for mount in mounts:
            found = re.search(r"(?:^|,)(?:source|src)=([^,]*)", mount)
            sources.append(found.group(1) if found else mount.rsplit(":", 1)[0])
        if privileged or any("docker.sock" in m for m in mounts):
            add("MCP007", "critical", "runs in a container that can take over your computer",
                "`--privileged` and access to the Docker socket remove the wall between the container and your machine.",
                "Remove `--privileged` and any `docker.sock` entry from `args`.")
        if any(re.fullmatch(r"/|~/?|\$\{?HOME\}?|/(?:Users|home)(?:/[^/]+)?/?", s) for s in sources):
            add("MCP006", "high", "can read and change your whole home folder or disk",
                "The container is given far more of your files than one project needs.",
                "Share only the project folder with `-v`.")
        if image and "@sha256:" not in image and "$" not in image:
            tag = image.rsplit("/", 1)[-1].partition(":")[2]
            if tag in ("", "latest"):
                add("MCP002", "medium", f"uses a container image without a fixed version ({_named(image)})",
                    "The image behind this name can change at any time, and the new one runs on your computer.",
                    "Add a version tag or, better, the digest: `name@sha256:...`.")

    # -- deployment files -----------------------------------------------------------

    def written_in(self, rel: str, line: int, names: set[str]) -> None:
        if names:
            self.add("INF001", "high", "A password or key is written into a deployment file", rel, line,
                     f"The value of {', '.join(sorted(names))} is stored as plain text. Anyone who can read the file, "
                     "or the image built from it, gets the access.",
                     "Keep the value outside the file and refer to it: `${VAR}` in Compose, `secretKeyRef` in "
                     "Kubernetes, a variable or secret-manager data source in Terraform, a build secret in Docker. "
                     "Replace the old value if the file was ever shared.")

    def exposed(self, rel: str, line: int, what: str, evidence: str, fix: str) -> None:
        self.add("INF002", "high", f"{what} can be reached from outside", rel, line,
                 f"This looks like an AI agent or model service because {evidence}. Such services often have no "
                 "password, so anyone who can reach it may use your models, tools and data.", fix)

    def dockerfile(self, rel: str, text: str) -> None:
        self.counts["deploy"] += 1
        joined = text.replace("\\\r\n", " ").replace("\\\n", " ")
        for instruction in re.finditer(r"(?im)^[ \t]*+(?:ENV|ARG)[ \t]++(.+)$", joined):
            body = instruction.group(1).strip()
            pairs = re.findall(r"""([A-Za-z_]\w*+)=("[^"]*"|'[^']*'|\S*+)""", body)
            if not pairs and " " in body:  # the old `ENV NAME value` form
                pairs = [tuple(body.split(None, 1))]
            names = {_named(k) for k, v in pairs if _written_in(k, v.strip("\"'"))}
            self.written_in(rel, _line_of(text, instruction.group(0).split("=")[0].strip()), names)

    def deployment(self, rel: str, name: str, text: str) -> None:
        try:
            import yaml
        except ImportError:
            self.skip("deployment file not checked: install PyYAML to read it", rel)
            return
        try:
            documents = [d for d in _yaml_documents(yaml, text) if isinstance(d, dict)]
        except (yaml.YAMLError, ValueError, TypeError, RecursionError):
            self.skip("deployment file could not be read (templated or malformed YAML)", rel)
            return
        self.counts["deploy"] += 1
        if _COMPOSE_NAME.fullmatch(name):
            for document in documents:
                self.compose(rel, text, document)
        else:
            self.kubernetes(rel, text, documents)

    def compose(self, rel: str, text: str, document: dict[str, Any]) -> None:
        for service, spec in _map(document.get("services")).items():
            spec, line = _map(spec), _line_of(text, f"{service}:")
            environment = spec.get("environment")
            if isinstance(environment, list):
                environment = dict(e.split("=", 1) for e in environment if isinstance(e, str) and "=" in e)
            self.written_in(rel, line, {_named(str(k)) for k, v in _map(environment).items() if _written_in(str(k), v)})

            public, numbers = [], []
            for port in _list(spec.get("ports")):
                if isinstance(port, dict):
                    host, published, target = str(port.get("host_ip", "")), port.get("published"), port.get("target")
                    is_public = host in ("", "0.0.0.0", "::")
                else:
                    host, _, rest = str(port).split("/")[0].rpartition(":")
                    target = rest
                    if ":" in host:  # ip:published:target
                        host, published = host.rsplit(":", 1)
                        is_public = host in ("0.0.0.0", "::", "[::]")
                    else:  # published:target, or target alone
                        published, is_public = host or rest, True
                numbers += [published, target]
                public += [port] if is_public else []
            evidence = _agent_evidence(spec.get("image"), _words(spec.get("entrypoint"), spec.get("command")), numbers)
            if public and evidence:
                self.exposed(rel, line, f"Service '{_named(str(service))}'", evidence,
                             "Publish it on this computer only (`127.0.0.1:PORT:PORT`), or remove `ports` so only your "
                             "other containers reach it; put a login in front of anything that must be public.")

    def kubernetes(self, rel: str, text: str, documents: list[dict[str, Any]]) -> None:
        workloads: list[tuple[dict[str, Any], str]] = []  # (pod labels, evidence)
        for document in documents:
            spec = _map(document.get("spec"))
            if document.get("kind") == "Secret":
                values = dict(_map(document.get("stringData")))
                for key, value in _map(document.get("data")).items():
                    try:
                        values[key] = base64.b64decode(str(value), validate=True).decode("utf-8", errors="replace")
                    except ValueError:
                        continue
                self.written_in(rel, _line_of(text, "kind: Secret"),
                                {_named(str(k)) for k, v in values.items() if _written_in(str(k), v)})
            pod = _map(_map(spec.get("jobTemplate")).get("spec")) or spec
            template = _map(pod.get("template"))
            pod = _map(template.get("spec")) or pod
            labels = _map(_map(template.get("metadata") or document.get("metadata")).get("labels"))
            for container in map(_map, [*_list(pod.get("containers")), *_list(pod.get("initContainers"))]):
                env = [_map(e) for e in _list(container.get("env"))]
                self.written_in(rel, _line_of(text, f"name: {container.get('name')}"), {
                    _named(str(e.get("name"))) for e in env if _written_in(str(e.get("name")), e.get("value"))})
                evidence = _agent_evidence(container.get("image"),
                                           _words(container.get("command"), container.get("args")),
                                           [_map(p).get("containerPort") for p in _list(container.get("ports"))])
                if evidence:
                    workloads.append((labels, evidence))

        services: dict[str, str] = {}  # service name -> evidence, "" if none
        for document in documents:
            if document.get("kind") != "Service":
                continue
            spec, metadata = _map(document.get("spec")), _map(document.get("metadata"))
            name = str(metadata.get("name"))
            selector = _map(spec.get("selector"))
            evidence = next((e for labels, e in workloads
                             if selector and all(labels.get(k) == v for k, v in selector.items())), "")
            evidence = evidence or _agent_evidence(None, "", [
                _map(p).get(k) for p in _list(spec.get("ports")) for k in ("port", "targetPort")])
            services[name] = evidence
            internal = any("internal" in str(k) and str(v).lower() in ("true", "internal")
                           for k, v in _map(metadata.get("annotations")).items())
            if evidence and spec.get("type") in ("LoadBalancer", "NodePort") and not internal:
                self.exposed(rel, _line_of(text, f"name: {name}"), f"Kubernetes Service '{_named(name)}'", evidence,
                             "Use `type: ClusterIP`, or restrict who can connect and require a login.")
        for document in documents:
            if document.get("kind") != "Ingress":
                continue
            spec = _map(document.get("spec"))
            backends = [spec.get("defaultBackend")]
            for rule in _list(spec.get("rules")):
                backends += [_map(p).get("backend") for p in _list(_map(_map(rule).get("http")).get("paths"))]
            for backend in backends:
                service = _map(_map(backend).get("service"))
                name = str(service.get("name"))
                evidence = services.get(name) or _agent_evidence(None, "", [_map(service.get("port")).get("number")])
                if evidence:
                    self.exposed(rel, _line_of(text, "kind: Ingress"), f"Ingress to '{_named(name)}'", evidence,
                                 "Remove the Ingress, or require a login and limit which addresses may connect.")
                    break

    def terraform(self, rel: str, text: str) -> None:
        self.counts["deploy"] += 1
        # Comments out, so a commented-out rule or password is not a finding. Line numbers are kept.
        bare = re.sub(r'("(?:\\.|[^"\\\n])*+"?)|(?:#|//)[^\n]*+|/\*.*?(?:\*/|\Z)',
                      lambda m: m.group(1) or "\n" * m.group().count("\n"), text, flags=re.S)
        lines = bare.split("\n")
        named, block = "", ""
        for number, line in enumerate(lines, 1):
            if opening := re.match(r'\s*+variable\s++"([^"]*+)"', line):
                block = opening.group(1)
            elif re.match(r"\}", line):
                block = ""
            for key, value in re.findall(r'"?([A-Za-z_][\w-]*+)"?\s*+[=:]\s*+"((?:\\.|[^"\\])*+)"', line):
                if key == "name":
                    named = value
                    continue
                key = block if key == "default" and block else named if key == "value" and named else key
                if _written_in(key, value):
                    self.written_in(rel, number, {_named(key)})

        evidence = ""
        if found := _AGENT_COMMAND.search(bare):
            evidence = f"this file runs `{_named(found.group())}`"
        elif image := re.search(r'\bimage\s*+[=:]\s*+"([^"$]++)"', bare):
            evidence = f"this file deploys the image {_named(image.group(1))}" if _AGENT_IMAGE.search(image.group(1)) \
                else ""
        depth, start = 0, 0
        for number, line in enumerate(lines):
            code = re.sub(r'"(?:\\.|[^"\\])*+"?', '""', line)
            if depth == 0 and code.count("{"):
                start = number
            depth = max(depth + code.count("{") - code.count("}"), 0)
            if depth == 0 and (code.count("}")):
                self.firewall(rel, start, "\n".join(lines[start:number + 1]), evidence)

    def firewall(self, rel: str, start: int, block: str, evidence: str) -> None:
        kind = re.match(r'\s*+resource\s++"([^"]++)"', block)
        if not kind:
            return
        kind = kind.group(1)
        anyone = r'"(?:0\.0\.0\.0/0|::/0)"'
        if kind == "aws_security_group":
            # Only `ingress` blocks and the `ingress = [ {...} ]` form; egress to anywhere is normal.
            rules = re.findall(r"\bingress\s*+(?:\{|=\s*+\[)(?:[^{}]|\{[^{}]*+\})*+", block)
        elif kind == "aws_security_group_rule":
            rules = [block] if re.search(r'type\s*+=\s*+"ingress"', block) else []
        elif kind == "aws_vpc_security_group_ingress_rule":
            rules = [block]
        elif kind == "google_compute_firewall":
            rules = [block] if not re.search(r'direction\s*+=\s*+"EGRESS"', block) and "allow" in block else []
        elif kind == "azurerm_network_security_rule":
            rules = [block] if re.search(r'"Inbound"', block) and re.search(r'"Allow"', block) else []
            anyone = r'source_address_prefix\s*+=\s*+"(?:\*|Internet|0\.0\.0\.0/0|::/0)"'
        else:
            return
        for rule in rules:
            if not re.search(anyone, rule):
                continue
            found = evidence
            low = re.search(r"from_port\s*+=\s*+(\d+)", rule)
            high = re.search(r"to_port\s*+=\s*+(\d+)", rule)
            for port, meaning in _AGENT_PORTS.items():
                single = re.search(rf'(?:ports\s*+=\s*+\[[^\]]*|destination_port_range\s*+=\s*+)"{port}"', rule)
                # A very wide range says nothing about what is behind it.
                ranged = low and high and int(low.group(1)) <= port <= int(high.group(1)) \
                    and int(high.group(1)) - int(low.group(1)) < 100
                if single or ranged:
                    found = f"the rule opens port {port}, {meaning}"
            if found:
                self.exposed(rel, start + 1, "A firewall rule open to the whole internet: the service", found,
                             "Replace 0.0.0.0/0 (or ::/0) with the addresses that really need access.")
                return

    # -- dependencies --------------------------------------------------------------

    def dependencies(self, rel: str, name: str, text: str) -> None:
        try:
            if name.endswith(".txt"):
                for number, line in enumerate(text.split("\n"), 1):
                    self.requirement(rel, number, line.split(" #")[0].split(" --")[0].strip())
            else:
                self.pyproject(rel, text, tomllib.loads(text))
            self.counts["deps"] += 1
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError):
            self.skip("dependency file could not be understood", rel)

    def pyproject(self, rel: str, text: str, data: dict[str, Any]) -> None:
        project = data.get("project") or {}
        groups = [project.get("dependencies") or []]
        groups += (project.get("optional-dependencies") or {}).values()
        groups += (data.get("dependency-groups") or {}).values()
        for group in groups:
            for spec in group:
                if isinstance(spec, str):
                    self.requirement(rel, _line_of(text, spec), spec)
        poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
        for package, spec in poetry.items():
            if spec == "*":
                self.requirement(rel, _line_of(text, package), package)

    def requirement(self, rel: str, number: int, spec: str) -> None:
        match = re.match(r"([A-Za-z0-9][\w.-]*+)\s*+(?:\[[^\]]*\])?+\s*+([^;]*)", spec)
        if not match:
            return
        package = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        constraint = match.group(2).strip()
        if not constraint and _AI_PACKAGE.fullmatch(package):
            self.add("DEP001", "low" if self.has_lockfile else "medium",
                     f"AI package '{package}' has no version limit", rel, number,
                     "A fresh install takes whatever was published last, including a broken or tampered release.",
                     f"Write a version, for example `{package}>=X,<Y`, and keep a lock file (uv lock, pip-compile).")

    # -- Marshal policy files ----------------------------------------------------------

    def policy(self, rel: str, real: Path) -> None:
        from marshal_ai.config import load_policies
        from marshal_ai.redteam import RedTeamTargets, run_redteam

        if real.suffix.lower() != ".json":
            try:
                import yaml  # noqa: F401
            except ImportError:
                self.skip("rules file not checked: install PyYAML to read it", rel)
                return
        try:
            loaded = load_policies(real)
        except Exception as exc:  # PolicyConfigError, or a parser failing on hostile input
            self.add("POL001", "medium", "A Marshal rules file does not load", rel, 0,
                     f"An application using it will fail to start, or runs without it. Reason: "
                     f"{str(exc).splitlines()[0].replace(str(real), rel)[:200]}",  # later lines quote the file
                     "Fix the line named above. See the marshal_ai.config documentation for the format.")
            return
        self.counts["policy"] += 1
        roles: dict[str, str] = {}
        for wrapper in _wrappers(real):
            for tool, labels in _map(wrapper.get("tool_capabilities")).items():
                for label in labels:
                    roles.setdefault(label, tool)
        targets = RedTeamTargets(
            # Credential, URL, loop and flood rules apply whatever the tool is called, so a stand-in name will do.
            send_external=roles.get("external_communication", "send_email"),
            read_untrusted=roles.get("untrusted_content"), read_private=roles.get("private_data"),
            destructive="destructive_action",
        )
        report = run_redteam(
            tool_policy=(lambda: load_policies(real).tool_policy) if loaded.tool_policy else None,
            retrieval_policy=(lambda: load_policies(real).retrieval_policy) if loaded.retrieval_policy else None,
            targets=targets,
        )
        for result in report.results:
            if result.passed is False and result.id in _POLICY_GAPS:
                severity, title, fix = _POLICY_GAPS[result.id]
                self.add(f"POL-{result.id}", severity, title, rel, 0,
                         "A simulated attack got through these rules. Your program may add this protection in its "
                         "own code; this check only sees the file.", fix)
            elif result.passed is False:
                self.skip("rules file crashed during the simulated attacks", rel)
            elif result.id == "lethal-trifecta" and result.passed is None:
                self.skip("which tools read outside or private data is not stated, so that attack was not simulated",
                          rel)

    # -- risky code in agent tools ----------------------------------------------------------

    def python(self, rel: str, text: str) -> None:
        if not (_TOOL_DECORATOR.search(text) and re.search("shell|system|popen|getoutput|eval|exec", text)):
            return
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text)
            self.counts["python"] += 1
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_tool(node):
                    self.tool_function(rel, node)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            self.skip("Python file could not be parsed", rel)

    def tool_function(self, rel: str, function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        arguments = function.args
        tainted = {a.arg for a in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)} - {
            "self", "cls", "ctx", "context"
        }
        nodes = sorted((n for n in ast.walk(function) if isinstance(n, (ast.Assign, ast.Call))),
                       key=lambda n: (n.lineno, n.col_offset))
        for node in nodes:
            if isinstance(node, ast.Assign):
                if _uses(node.value, tainted):
                    tainted |= {t.id for t in node.targets if isinstance(t, ast.Name)}
                continue
            called = ast.unparse(node.func) if isinstance(node.func, (ast.Name, ast.Attribute)) else ""
            command = node.args[0] if node.args else next(
                (k.value for k in node.keywords if k.arg in ("args", "cmd")), None)
            if command is None or not _uses(command, tainted):
                continue
            shell = called in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput") or (
                called.startswith("subprocess.") and any(
                    k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in node.keywords))
            if shell:
                self.add("CODE001", "critical", "An agent tool runs its input as a terminal command", rel, node.lineno,
                         "The AI chooses that input. If it reads a malicious web page or email, the attacker can run "
                         "any command on your computer.",
                         "Pass a list without a shell, e.g. `subprocess.run([\"git\", \"log\", value])`, and only "
                         "accept values you expect.")
            elif called in ("eval", "exec"):
                self.add("CODE002", "critical", "An agent tool runs its input as Python code", rel, node.lineno,
                         "The AI chooses that input, so anyone who can influence the AI can run any code.",
                         "Remove eval/exec. Use ast.literal_eval for data, or a fixed list of allowed operations.")


def _is_instructions(rel: str) -> bool:
    lower = "/" + rel.lower()
    name = lower.rsplit("/", 1)[-1]
    return (name in _INSTRUCTION_NAMES or name.endswith((".instructions.md", ".mdc"))
            or any("/" + d in lower for d in _INSTRUCTION_DIRS))


def _is_settings(rel: str) -> bool:
    lower = "/" + rel.lower()
    return lower.rsplit("/", 1)[-1] in _MCP_NAMES or lower.endswith(tuple("/" + p for p in _SETTINGS_PATHS))


def _is_agent_path(rel: str) -> bool:
    """Whether an AI tool acts on what is at `rel`, judged by the path alone: a
    settings or instruction file, or a folder that holds them. Other files in an
    instruction folder (a skill's images, say) are not, unless they are text."""
    lower = "/" + rel.lower()
    name = lower.rsplit("/", 1)[-1]
    if _is_settings(rel) or name in _SETTINGS_DIRS - {".github"}:
        return True
    if name in _INSTRUCTION_NAMES or name.endswith((".instructions.md", ".mdc")):
        return True
    inside = any("/" + d in lower + "/" for d in _INSTRUCTION_DIRS)
    return inside and (name.endswith((".md", ".txt")) or "." not in name)


def _anchor_lines(text: str) -> Iterator[int]:
    """Numbers of the lines that could hold a credential, without visiting every line."""
    number, seen = 1, 0
    previous = 0
    for match in _ANCHOR.finditer(text):
        number += text.count("\n", seen, match.start())
        seen = match.start()
        if number != previous:
            previous = number
            yield number


def _is_literal_secret(value: str) -> bool:
    default = re.fullmatch(r"\$\{\w+:?-(.+)\}", value)
    if default:
        value = default.group(1)
    elif _REFERENCE.fullmatch(value.strip()) or "${" in value:
        return False
    value = value.strip()
    # Short values, numbers, flags, paths and obvious placeholders are configuration, not secrets.
    if len(value) < 6 or value.isdigit() or value.lower() in ("changeme", "password", "optional", "required"):
        return False
    if value.startswith(("/", "./", "~", "arn:")) or re.match(r"(?i)your[_ -]|<", value) or _FAKE.search(value):
        return False
    # Credentials the detectors know are reported once, by SEC001, with their line.
    return not _CREDENTIALS.scan(value)


def _written_in(name: str, value: Any) -> bool:
    """A setting whose name says it is a secret, with the secret itself as its value."""
    return (isinstance(value, str) and bool(_SECRET_NAME.search(name)) and not _NOT_SECRET_NAME.search(name)
            and _is_literal_secret(value))


def _unpinned_packages(program: str, args: list[str]) -> list[str]:
    """The packages a launcher would fetch at whatever version is newest."""
    if program in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        program, args = "npx", args[1:]
    elif program == "uv" and args[:2] == ["tool", "run"]:
        program, args = "uvx", args[2:]
    elif program == "pipx" and args[:1] == ["run"]:
        program, args = "uvx", args[1:]
    if program not in ("npx", "bunx", "uvx"):
        return []
    named = ("-p", "--package") if program != "uvx" else ("--from", "--spec")
    also = ("--with",) if program == "uvx" else ()
    valued = () if program != "uvx" else ("--python", "-p", "--index-url", "--index", "--extra-index-url", "--env-file")
    specs: list[str] = []
    explicit = False
    rest = iter(args)
    for arg in rest:
        flag, eq, value = arg.partition("=")
        if flag in named or flag in also:
            specs.append(value if eq else next(rest, ""))
            explicit = explicit or flag in named
        elif flag in valued:
            if not eq:
                next(rest, "")
        elif not arg.startswith("-"):
            if not explicit:
                specs.append(arg)
            break
    unpinned = []
    for spec in specs:
        if not spec or "$" in spec or spec.startswith((".", "/", "~", "file:")):
            continue  # a local folder, or a value we can't see
        if "://" in spec or spec.startswith(("git+", "github:")):
            pinned = bool(re.search(r"[@#][0-9a-f]{40}$", spec))
        else:
            version = re.search(r"==([^,]+)$", spec) or re.search(r"(?<!^)@([^@/]+)$", spec)
            pinned = bool(version and _EXACT_VERSION.fullmatch(version.group(1)))
        if not pinned:
            unpinned.append(spec)
    return unpinned


def _is_tool(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Decorated as an agent tool: `@tool`, `@mcp.tool()`, `@function_tool`, `@agent.tool_plain`."""
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", "")
        if name in ("tool", "function_tool", "tool_plain"):
            return True
    return False


def _uses(node: ast.AST, names: set[str]) -> bool:
    """Whether `node` carries one of `names` through, other than via a call that neutralises it."""
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Name) and current.id in names:
            return True
        if isinstance(current, ast.Call) and isinstance(current.func, (ast.Name, ast.Attribute)) \
                and ast.unparse(current.func) in ("shlex.quote", "int", "float", "len", "bool"):
            continue
        stack.extend(ast.iter_child_nodes(current))
    return False


def _wrappers(path: Path) -> list[dict[str, Any]]:
    """The tool wrappers of a policy file that `load_policies` has already accepted."""
    from marshal_ai.config import _read_rules

    data = _read_rules(path)
    documents = [layer["policy"] for layer in data["layers"]] if "layers" in data else [data]
    return [w for document in documents for w in _list(_map(document.get("tool_policy")).get("wrappers"))]


def _user_configs() -> list[tuple[str, Path]]:
    """This user's own AI tool settings, read only when they ask."""
    home = Path.home()
    desktop = "claude_desktop_config.json"
    return [
        ("~/.claude.json", home / ".claude.json"),
        ("~/.claude/settings.json", home / ".claude" / "settings.json"),
        (f"~/Library/Application Support/Claude/{desktop}", home / "Library/Application Support/Claude" / desktop),
        (f"~/.config/Claude/{desktop}", home / ".config/Claude" / desktop),
        (f"%APPDATA%/Claude/{desktop}", Path(os.environ.get("APPDATA") or home / "AppData/Roaming") / "Claude" / desktop),
        ("~/.codex/config.toml", home / ".codex" / "config.toml"),
        ("~/.gemini/settings.json", home / ".gemini" / "settings.json"),
    ]


def scan_project(path: "str | Path", user_config: bool = False) -> ScanReport:
    """Check the folder (or single file) at `path`, read-only and offline.
    `user_config=True` also reads this user's own AI tool settings in their
    home folder. Raises `FileNotFoundError` for a missing path."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"nothing to scan at {path}")
    target = target.resolve()
    single = target.is_file()
    scan = _Scan(target.parent if single else target)
    if single:
        # Keep the parent's name: `.cursor/mcp.json` is recognised by it.
        scan.file(f"{target.parent.name}/{target.name}", target)
    else:
        gitignore = scan.root / ".gitignore"
        if gitignore.is_file() and not gitignore.is_symlink():
            ignore = scan.read(".gitignore", gitignore, MAX_TEXT_BYTES) or ""
            scan.env_ignored = any(line.strip().lstrip("/*").startswith(".env") for line in ignore.splitlines())
            scan.unread.clear()  # the walk reports it
        scan.has_lockfile = any((scan.root / n).is_file() for n in ("uv.lock", "poetry.lock"))
        for rel, real in scan.walk():
            try:
                scan.file(rel, real)
            except Exception as exc:  # one odd file must not end the scan, and must not look clean
                scan.skip(f"could not be checked ({type(exc).__name__})", rel)

    if user_config:
        for label, file in _user_configs():
            if os.path.lexists(file) and not file.is_file():
                scan.skip("not a regular file, or a broken link", label)
            elif file.is_file():
                text = scan.read(label, file.resolve(), MAX_USER_CONFIG_BYTES)
                if text is not None:
                    scan.hidden_text(label, text)
                    scan.agent_config(label, text)
                    scan.credentials(label, file.name, text)

    c = scan.counts
    checked = [
        f"{c['text']} text files for passwords and keys (AWS, OpenAI, Anthropic, Google, GitHub, Slack, login "
        "tokens, private key files)",
        f"{c['mcp']} AI add-on (MCP) settings files",
        f"{c['instructions']} AI instruction files for hidden text",
        f"{c['deps']} package lists for AI packages with no version limit",
        f"{c['deploy']} deployment files for written-in passwords and agent services open to anyone",
        f"{c['policy']} Marshal rules files against simulated attacks",
        f"{c['python']} Python files for agent tools that run their input as commands or code",
    ]
    not_checked = [
        "what add-on servers and packages actually do when they run (nothing was run)",
        "older versions of your files kept in git history",
        "other kinds of password or key than those listed above",
        "whether your packages have known vulnerabilities (use a dependency audit tool: pip-audit or osv-scanner)",
        "your cloud accounts and servers themselves (no logins, no network); for full cloud configuration checks "
        "use a dedicated tool",
    ]
    if not user_config:
        not_checked.append("your personal AI tool settings in your home folder (--user-config reads them)")
    if scan.skipped_dirs:
        not_checked.append("installed or generated folders: " + ", ".join(sorted(_clean(d) for d in scan.skipped_dirs)))

    ignored: dict[tuple[str, str], str] = {}
    ignore_path = scan.root / IGNORE_FILE
    if not single and ignore_path.is_file() and not ignore_path.is_symlink():
        for number, line in enumerate((scan.read(IGNORE_FILE, ignore_path, MAX_TEXT_BYTES) or "").splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            entry, _, reason = line.partition(" -- ")
            id, _, file = entry.strip().partition(" ")
            if reason.strip() and file.strip():
                ignored[(id, file.strip())] = _clean(reason.strip())
            else:
                not_checked.append(f"{IGNORE_FILE} line {number} was not applied: write `ID path -- reason`")
    for reason, files in sorted(scan.unread.items()):
        files = list(dict.fromkeys(files))
        more = f" and {len(files) - 5} more" if len(files) > 5 else ""
        not_checked.append(f"{reason}: {', '.join(files[:5])}{more}")
    findings, suppressed = [], []
    for finding in sorted(scan.findings, key=lambda f: (SEVERITIES.index(f.severity), f.file, f.line, f.id)):
        reason = ignored.get((finding.id, finding.file))
        if reason is None:
            findings.append(finding)
        else:
            suppressed.append({"id": finding.id, "file": finding.file, "reason": reason})
    return ScanReport(findings, checked, not_checked, suppressed)


def render_scan_markdown(report: ScanReport, title: str = "Security check", warning: str = "") -> str:
    """Worst first, readable in a terminal or as markdown. Every line is
    terminal-safe: names in it come from the project being judged. `warning`
    says a main check did not run, and replaces "no problems found"."""
    meaning = {"critical": "fix now", "high": "fix soon", "medium": "worth fixing", "low": "good to know"}
    lines = [f"# {title}", ""]
    if report.findings:
        totals = ", ".join(f"{n} {s}" for s in SEVERITIES
                           if (n := sum(f.severity == s for f in report.findings)))
        lines.append(f"**{len(report.findings)} problem(s) found: {totals}.**")
        if warning:
            lines.append(f"**{warning}**")
    elif warning:
        lines.append(f"**{warning}**")
    else:
        lines.append("**No problems found by these checks.** That is not a guarantee: see what was not checked.")
    for number, f in enumerate(report.findings, 1):
        where = f"{f.file}, line {f.line}" if f.line else f.file
        lines += ["", f"## {number}. {f.severity.upper()} ({meaning[f.severity]}): {f.title}",
                  f"- Where: {where}  [{f.id}{'; OWASP ' + f.owasp if f.owasp else ''}]", f"- Why it matters: {f.why}", f"- How to fix: {f.fix}"]
    if report.suppressed:
        lines += ["", f"## Hidden by {IGNORE_FILE}: {len(report.suppressed)}"]
        lines += [f"- {s['id']} {s['file']}: {s['reason']}" for s in report.suppressed]
    lines += ["", "## What was checked", *(f"- {c}" for c in report.checked),
              "", "## What was NOT checked", *(f"- {c}" for c in report.not_checked)]
    return "\n".join(_terminal_safe(line) for line in lines) + "\n"
