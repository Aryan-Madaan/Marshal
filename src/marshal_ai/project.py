"""Connect an agent to the project `marshal-ai` set up, in two lines:

    from marshal_ai import load_project
    marshal = load_project()          # reads marshal.yaml in the current folder

    marshal.run_tool("chat-1", send_email, "send_email", {"to": "ann@example.com"})

The rules, the record, the limits and the list of stopped agents all come
from that file, so changing the rules needs a restart and no new code.

Every start is recorded with the Marshal version, a fingerprint of its
installed code and the version of the rules, so the trail shows which copy
was deciding. That catches an accident or a clumsy change. It can't catch a
malicious copy of Marshal, which would record whatever it likes: check where
your copy came from before you run it (docs/getting-started/verify-your-copy.md).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from marshal_ai._runctx import current_parent_run_id, current_run_id
from marshal_ai.audit import AuditSink, JSONLAuditSink, register_entry_type
from marshal_ai.config import LoadedPolicies, PolicyConfigError, load_policies
from marshal_ai.policy import Principal
from marshal_ai.quarantine import Quarantine, QuarantineToolPolicy
from marshal_ai.sinks import SQLiteAuditSink
from marshal_ai.state import SQLiteState
from marshal_ai.tools import ApprovalHandler, ToolGuard, ToolPolicy


def code_fingerprint() -> str:
    """SHA-256 over the name and content of every Python file in the
    installed package. The same release gives the same value everywhere."""
    root = Path(__file__).resolve().parent
    files = sorted((p.relative_to(root).as_posix(), p) for p in root.rglob("*.py"))
    digest = hashlib.sha256()
    for name, path in files:
        content = path.read_bytes()
        digest.update(f"{name}\0{len(content)}\0".encode("utf-8"))
        digest.update(content)
    return digest.hexdigest()


def install_source() -> dict[str, str]:
    """Where the installer says this copy came from: `url`, and `commit` for
    a git install. Empty for a package index or when it isn't known."""
    try:
        raw = metadata.distribution("marshal-ai").read_text("direct_url.json")
        data = json.loads(raw) if raw else {}
        found = {"url": data.get("url"), "commit": (data.get("vcs_info") or {}).get("commit_id")}
    except (metadata.PackageNotFoundError, ValueError, AttributeError, OSError):
        return {}
    return {k: v for k, v in found.items() if isinstance(v, str)}


@dataclass(frozen=True)
class StartEntry:
    """An agent started with this copy of Marshal and these rules."""

    timestamp: float
    principal_id: str  # always "marshal"
    marshal_version: str
    code_fingerprint: str
    policy_version: Optional[str]
    commit: Optional[str] = None
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "start", **asdict(self)}


register_entry_type("start", StartEntry)


@dataclass(frozen=True)
class Project:
    """An agent connected to the settings in `marshal.yaml`: its rules, record,
    limits and stop list. Get one from `load_project`."""

    policies: LoadedPolicies
    tool_policy: ToolPolicy
    audit_sink: AuditSink
    risk_tiers: dict[str, str]
    agent: str = "agent"
    approval_handler: Optional[ApprovalHandler] = None
    attributes: frozenset[str] = frozenset()

    def run_tool(self, conversation_id: str, function: Callable[..., Any], name: str, arguments: dict[str, Any],
                 *, on_behalf_of: Optional[Principal] = None, context: Optional[dict[str, Any]] = None) -> Any:
        """Run one tool through the rules. Use the same `conversation_id` for a
        whole conversation: limits are counted per conversation. A tool the
        settings file doesn't list is refused.

        `on_behalf_of` is the person the agent works for, with their
        attributes, and `context` holds facts about this call, such as
        `{"jurisdiction": "EU"}`. Both decide which layers of rules apply:
        take them from your own login and records, never from the model."""
        guard = ToolGuard(
            function, policy=self.tool_policy, tool_name=name, audit_sink=self.audit_sink,
            approval_handler=self.approval_handler, policy_version=self.policies.version,
        )
        principal = Principal(f"{self.agent}/{conversation_id}", self.attributes, on_behalf_of)
        return guard.call(principal, arguments, risk_tier=self.risk_tiers.get(name, "unlisted"), context=context)


def load_project(settings_file: "str | Path" = "marshal.yaml", agent: str = "agent",
                 approval_handler: Optional[ApprovalHandler] = None, attributes: Iterable[str] = ()) -> Project:
    """The project described by a settings file. File names in it are relative
    to its own folder. Give each agent its own `agent` name: it is how one is
    stopped or recognised in the record. `attributes` say what the agent is,
    such as `team:payments`, for rules that depend on it. Raises `PolicyConfigError` if anything is missing: an
    agent must not start without its rules."""
    from marshal_ai import __version__, setup_guide, starter

    if not agent or "/" in agent:
        raise ValueError("agent must be a name without '/'")
    path = Path(settings_file)
    folder = path.parent
    settings = setup_guide.load_settings(str(path))
    if settings["policy"] is None or not settings["tools"]:
        raise PolicyConfigError(
            f"{path}: needs 'policy' and 'tools'. Run `marshal-ai` to write them, or connect rules you wrote "
            "yourself with load_policies and ToolGuard")
    trail = settings["trails"].get("app")
    if trail is None or not setup_guide._inside(trail, folder) or not setup_guide._inside("marshal-state.db", folder):
        raise PolicyConfigError(f"{path}: trails: needs 'app', a file in this folder where the agent's actions are recorded")
    sink: AuditSink = (SQLiteAuditSink if trail.endswith(setup_guide._DATABASES) else JSONLAuditSink)(folder / trail)
    policies = load_policies(folder / settings["policy"], state=SQLiteState(folder / "marshal-state.db"), audit_sink=sink)
    if policies.tool_policy is None:
        raise PolicyConfigError(f"{folder / settings['policy']}: has no tool_policy")
    policy = policies.tool_policy
    stop = None
    if settings["quarantine"] is not None:
        stop = Quarantine(folder / settings["quarantine"], audit_sink=sink)
        policy = QuarantineToolPolicy(policy, stop)
    if policies.ai_act is not None:
        policies.ai_act.start(agent, audit_sink=sink, stop=stop, approvals=approval_handler)
    sink.write(StartEntry(time.time(), "marshal", __version__, code_fingerprint(), policies.version,
                          install_source().get("commit")))
    return Project(policies, policy, sink, starter.risk_tiers(settings["tools"]), agent, approval_handler,
                   frozenset(attributes))
