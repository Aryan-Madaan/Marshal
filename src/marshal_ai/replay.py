"""Policy replay: "if I ship this policy change, what will it change?" —
answered from recorded traffic, before deploying.

    from marshal_ai.config import load_policies
    from marshal_ai.replay import render_replay_markdown, replay

    report = replay(sink, lambda clock: load_policies("new-policies.yaml", clock=clock))
    print(render_replay_markdown(report))

Every `tool_call` and `model_call` in the trail is put to the new policy,
oldest first, and compared with what was decided at the time. The factory
is handed the *trail's* clock and must build every stateful policy on it
(`load_policies(clock=)`, or `InMemoryState(clock)` / `BudgetPolicy(clock=)`
by hand), so a limit of 100 calls a minute means a minute of recorded
traffic, not of replay time. It must build fresh state and be given no
`audit_sink` or shared store: replaying must not touch production.

Nothing is executed. Recorded outcomes, model usage and retrieval / MCP
resource flow labels are fed to the new policy, so breakers, budgets and
the lethal trifecta behave. `since` limits what is *compared*; earlier
entries still warm up the state.

What a trail can't replay — a decision that depends on these may differ
from reality:

- Arguments are the redacted view (`would_redact_fields` names which), so
  egress and sensitive-data checks can't see what was hidden, and calls
  that differed only there look identical to a runaway breaker.
- `context` isn't recorded (jurisdiction, retention ceiling, prompt
  fingerprint, token estimates, MCP annotations). A call the new policy
  refuses for want of it is counted as `needs_context`, not as a change.
  Policies that merely skip when it is absent look looser than they are.
- Principal attributes aren't recorded; pass `principals=` (keyed by the
  id in the trail, pseudonym included) if the policy depends on them.
- Outcomes exist only where `audit_outcomes=True` / `record_outcome` was
  used, and are fed even if the new policy would have refused that call.
- Flow labels exist only if the live `FlowTracker` had an audit sink
  (`load_policies(audit_sink=)`) and the live policy labelled documents.
  Session and breaker `reset()` calls aren't recorded.
- Retrieval decisions aren't replayed: documents' metadata isn't recorded.
  Nor are tool results, so result scanning and size limits aren't compared.
- Denials made outside the policy (MCP tool pins, hosted-tool checks,
  malformed arguments) are skipped and counted as `not_policy`.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Mapping, Optional

from marshal_ai.audit import AuditSink
from marshal_ai.config import LoadedPolicies
from marshal_ai.models import AllowAllModels, ModelCallRequest
from marshal_ai.policy import Principal
from marshal_ai.tools import AllowAllTools, ToolCallRequest

__all__ = ["CHANGE_KINDS", "ReplayGroup", "ReplayReport", "render_replay_markdown", "replay"]

# Most dangerous first: the order changes are reported in.
# "newly_allowed" is anything that was refused and can now run, approval or not.
CHANGE_KINDS = ("newly_allowed", "approval_dropped", "newly_denied", "newly_needs_approval", "rerouted")

_SEVERITY = {"allow": 0, "require_approval": 1, "deny": 2}

# Every one of these means the old policy asked for a human.
_RECORDED = {
    "allow": "allow", "deny": "deny", "require_approval": "require_approval", "approved": "require_approval",
    "declined": "require_approval", "pending_approval": "require_approval", "deferred_to_host": "require_approval",
}

# Reasons of denials the policy never made: replaying them would report
# every one as newly allowed.
_NOT_POLICY = (
    "tool definition changed since", "tool name is already provided by MCP server",
    "tool definition is not pinned", "tool is not offered by this MCP server",
    "tool arguments must be a JSON object", "provider-hosted tool(s) not allowed",
    "hosted MCP server host(s) not on",
)

_MISSING_CONTEXT = "not provided in context"


@dataclass(frozen=True)
class ReplayGroup:
    """Calls that changed the same way for the same reason."""

    change: str
    surface: str  # "tool" | "model"
    name: str  # tool name / logical model name
    risk_tier: Optional[str]
    old: str
    new: str
    reason: str  # the new policy's, with principal ids and counts blanked
    old_model: Optional[str]
    new_model: Optional[str]
    count: int
    principals: int
    redacted: int  # of `count`, how many were judged on redacted arguments
    first_seen: float
    last_seen: float
    sample_run_id: Optional[str]


@dataclass(frozen=True)
class ReplayReport:
    """What a changed policy file would do to recorded calls."""

    total: int  # decisions compared
    surfaces: dict[str, int]
    changes: dict[str, int]  # every kind in CHANGE_KINDS, zeros included
    groups: list[ReplayGroup] = field(default_factory=list)
    redacted: int = 0  # compared decisions judged on redacted arguments
    needs_context: int = 0  # couldn't be compared: context isn't recorded
    not_policy: int = 0  # skipped: refused by something other than the policy
    attributes_supplied: bool = False
    since: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _principal(entry: Any, known: Mapping[str, Principal]) -> Principal:
    """The recorded actor and delegation chain, with whatever attributes
    the caller can supply for each."""
    subject: Optional[Principal] = None
    for pid in reversed([entry.principal_id, *entry.on_behalf_of]):
        attributes = known[pid].attributes if pid in known else frozenset()
        subject = Principal(pid, attributes, on_behalf_of=subject)
    assert subject is not None
    return subject


def _blank(reason: str, principal_id: str) -> str:
    """So "6 calls by 'a'" and "7 calls by 'b'" group together."""
    reason = reason.replace(repr(principal_id), "<principal>")
    return re.sub(r"(?<![\w.-])\$?\d+(\.\d+)?(?![\w.-])", "N", reason)


def _change(old: str, new: str) -> Optional[str]:
    if new == old:
        return None
    if _SEVERITY[new] > _SEVERITY[old]:
        return "newly_denied" if new == "deny" else "newly_needs_approval"
    return "newly_allowed" if old == "deny" else "approval_dropped"


def replay(
    sink: AuditSink,
    policies: Callable[[Callable[[], float]], LoadedPolicies],
    since: Optional[float] = None,
    principals: Optional[Mapping[str, Principal]] = None,
) -> ReplayReport:
    """Put the trail's tool and model calls to the policies `policies(clock)`
    builds and report what would be decided differently. A surface the new
    policies leave out is judged allow-all, as a guard given none would."""
    entries = sorted(sink.all_entries(), key=lambda e: e.timestamp)
    now = entries[0].timestamp if entries else 0.0
    loaded = policies(lambda: now)
    tool_policy = loaded.tool_policy if loaded.tool_policy is not None else AllowAllTools()
    model_policy = loaded.model_policy if loaded.model_policy is not None else AllowAllModels()
    known = principals or {}

    total = redacted = needs_context = not_policy = 0
    surfaces = {"tool": 0, "model": 0}
    changes = dict.fromkeys(CHANGE_KINDS, 0)
    groups: dict[tuple, dict[str, Any]] = {}

    for entry in entries:
        now = entry.timestamp
        data = entry.to_dict()
        kind = data["kind"]
        if kind == "flow_label":
            if loaded.flow_tracker is not None and entry.source.startswith(("retrieval:", "mcp_resource:")):
                loaded.flow_tracker.add(_principal(entry, known), entry.labels_added, entry.source)
            continue
        if kind == "tool_outcome":
            request = ToolCallRequest(entry.tool_name, {}, _principal(entry, known))
            tool_policy.record_outcome(request, entry.success, entry.latency_ms, entry.error)
            continue
        if kind == "model_outcome":
            model_policy.record_outcome(
                _principal(entry, known), entry.model, entry.success, entry.latency_ms, entry.error
            )
            continue
        if kind == "model_usage":
            model_policy.record_usage(
                _principal(entry, known), entry.model, entry.prompt_tokens, entry.completion_tokens
            )
            continue
        if kind not in ("tool_call", "model_call"):
            continue

        compared = since is None or entry.timestamp >= since
        if entry.outcome == "deny" and entry.reason.startswith(_NOT_POLICY):
            not_policy += compared
            continue

        principal = _principal(entry, known)
        old = _RECORDED.get(entry.outcome, "deny")
        old_model = new_model = risk_tier = None
        hidden = False
        # Fail closed, as the guards do: a policy that raises is a denial.
        try:
            if kind == "tool_call":
                surface, name, risk_tier = "tool", entry.tool_name, entry.risk_tier
                hidden = bool(entry.would_redact_fields)
                context = {"mcp_server": entry.mcp_server} if entry.mcp_server else {}
                request = ToolCallRequest(name, dict(entry.arguments), principal, risk_tier, context)
                decision = tool_policy.evaluate(request)
                tool_policy.redact_arguments(request)
            else:
                surface, name = "model", entry.logical_name
                decision = model_policy.resolve(ModelCallRequest(name, principal))
            new = decision.outcome if decision.outcome in _SEVERITY else "deny"
            reason = decision.reason
            if surface == "model" and new != "allow":
                new = "deny"  # model decisions have no approval step, and ModelGuard refuses anything else
            elif surface == "model":
                # A shadow denial's model is a stand-in, not a routing decision.
                if old == "allow":
                    old_model, new_model = entry.resolved_model, decision.resolved_model
        except Exception as exc:
            new, reason = "deny", f"policy error ({type(exc).__name__}) — failing closed"

        if not compared:
            continue
        if new == "deny" and old != "deny" and _MISSING_CONTEXT in reason:
            needs_context += 1
            continue
        total += 1
        surfaces[surface] += 1
        redacted += hidden
        change = _change(old, new)
        if change is None and old_model != new_model:
            change = "rerouted"
        if change is None:
            continue
        if change != "rerouted":
            old_model = new_model = None
        changes[change] += 1
        reason = _blank(reason, principal.id)
        key = (change, surface, name, risk_tier, old, new, reason, old_model, new_model)
        group = groups.get(key)
        if group is None:
            group = groups[key] = {
                "count": 0, "who": set(), "redacted": 0, "first_seen": now, "sample_run_id": entry.run_id,
            }
        group["count"] += 1
        group["who"].add(principal.id)
        group["redacted"] += hidden
        group["last_seen"] = now
        group["sample_run_id"] = group["sample_run_id"] or entry.run_id

    built = [
        ReplayGroup(
            change=change, surface=surface, name=name, risk_tier=risk_tier, old=old, new=new, reason=reason,
            old_model=old_model, new_model=new_model, principals=len(group.pop("who")), **group,
        )
        for (change, surface, name, risk_tier, old, new, reason, old_model, new_model), group in groups.items()
    ]
    built.sort(key=lambda g: (CHANGE_KINDS.index(g.change), -g.count, g.surface, g.name, g.reason))
    return ReplayReport(
        total=total, surfaces=surfaces, changes=changes, groups=built, redacted=redacted,
        needs_context=needs_context, not_policy=not_policy, attributes_supplied=principals is not None, since=since,
    )


def _cell(text: str) -> str:
    """Tool names and reasons are untrusted: nothing in them may break out
    of the table, render as markup or control a terminal."""
    text = "".join(c if c.isprintable() else f"\\x{{{ord(c):x}}}" for c in text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\|`\[\]*])", r"\\\1", text)


def render_replay_markdown(report: ReplayReport) -> str:
    """A `ReplayReport` as a Markdown page."""
    lines = [
        f"# Policy replay: {sum(report.changes.values())} of {report.total} decisions would change",
        "",
        f"Compared {report.surfaces['tool']} tool and {report.surfaces['model']} model decisions. "
        + ", ".join(f"{kind}: {report.changes[kind]}" for kind in CHANGE_KINDS) + ".",
        "",
        f"Limits: context isn't recorded ({report.needs_context} call(s) not comparable for want of it), "
        f"{report.redacted} decision(s) were judged on redacted arguments, "
        + ("principal attributes are as supplied" if report.attributes_supplied else
           "no principal attributes were supplied")
        + f", {report.not_policy} non-policy denial(s) skipped, and retrieval isn't replayed.",
    ]
    if report.groups:
        lines += [
            "",
            "| Change | Surface | Name | Tier | Was | Now | New reason | Calls | Principals | Redacted | Sample run |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for g in report.groups:
            old = f"{g.old} ({g.old_model})" if g.old_model else g.old
            new = f"{g.new} ({g.new_model})" if g.new_model else g.new
            cells = [g.change, g.surface, g.name, g.risk_tier or "-", old, new, g.reason, str(g.count),
                     str(g.principals), str(g.redacted), g.sample_run_id or "-"]
            lines.append("| " + " | ".join(_cell(c) for c in cells) + " |")
    return "\n".join(lines) + "\n"
