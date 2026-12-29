"""Detect and contain: stop an attack while nobody is watching.

    from marshal_ai.defend import contain, defense_alerts, detect

    detections = detect(sink)                  # or detect({"aws-prod": sink_a, "onprem": sink_b})
    actions = contain(detections, quarantine, threshold="high",
                      dry_run=False, never={"agent:billing-agent"})  # stop the agent
    manager.process(defense_alerts(detections, actions, quarantine, "quarantine.db"),
                    source="defend")           # tell a person
    # or, from cron:  python -m marshal_ai.cli defend audit.jsonl --quarantine quarantine.db --contain high

Blocking one call stops one call. An agent that has been hijacked keeps
trying, and `incidents.incident_candidates` only says that something was
blocked. The rules here look at several events together, per agent, and
`contain` can quarantine that agent with the existing `Quarantine` until
a person releases it. Everything is counted from the audit trail: no
model, no score, and shadow-mode decisions never count.

Several environments (each cloud, on-prem) can be read in one pass, one
trail per label. Agents are matched across them by exact principal id,
which may be one agent seen twice or two unrelated agents with one name;
findings say so. Clocks differ between machines, so events from different
trails closer together than `clock_skew_seconds` are not treated as
ordered. Marshal reads only what it is given: it has no cloud access, and
the same entries given twice are counted twice.

The defender is itself a way to cause an outage: whoever can make an
agent look hostile can get it stopped. The guards against that are:

- containing is opt-in: `dry_run=True` unless you say otherwise, and the
  threshold has to be named;
- `never` lists agents that are only ever reported;
- at most `max_contained` agents are quarantined per `cap_window_seconds`,
  counted from the quarantine history, so one bad rule or a flood of
  forged noise cannot take the fleet down. The cap also means an attacker
  who fills it delays the containment of the next agent; every refusal to
  act is in the report and the alert;
- only the *actor* is ever contained, never anyone it acts for, so an
  agent cannot frame the user or orchestrator it works on behalf of.
  Quarantining an id also stops whatever acts on its behalf, so an id
  that others act for is left for a person to decide;
- a refusal that hit several agents alike reads as a policy change, and a
  loop repeating one identical call cannot get any further than it has:
  both are reported, not contained;
- nothing is ever released automatically, and what a person released is
  not quarantined again until there is enough evidence from after the
  release.

Principal ids are trusted as written. If callers can choose their own
principal id, they can choose whose behaviour it looks like.
"""

from __future__ import annotations

import re
import shlex
import time
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping, Optional, Union

from marshal_ai.alerts import Alert
from marshal_ai.audit import AuditableEvent, AuditSink
from marshal_ai.flow import UNTRUSTED_CONTENT, FlowLabelEntry
from marshal_ai.mcp import MCPToolDefinitionEntry
from marshal_ai.privacy import PseudonymizingAuditSink
from marshal_ai.quarantine import Quarantine
from marshal_ai.tools import ToolCallEntry

__all__ = [
    "HISTORY_SECONDS", "RULES", "DefenseAction", "DefenseRule", "Detection", "contain", "defense_alerts", "detect",
    "render_defense_report",
]

Trail = Union[AuditSink, Iterable[AuditableEvent]]

DEFENDER = "marshal-defend"
SEVERITIES = ("low", "medium", "high", "critical")
HISTORY_SECONDS = 7 * 86_400.0
_PROBE_SECONDS = 300.0
_SHARED_AGENTS = 3
_HABIT_CALLS = 50
_HABIT_SECONDS = 86_400.0
# What `Quarantine`'s policies say. Anchored and quote-aware: tool names and other reasons carry text an agent
# chose, which must not be able to pass for this and hide a refusal.
_BY_QUARANTINE = re.compile(r"""(?:agent|tool '[^'\\]*'|tool "[^"\\]*") is quarantined: """)
_PSEUDONYM = re.compile(r"p-[0-9a-f]{32}\Z")

# Prefixes of the reasons Marshal's own data-protection policies write.
_LEAK_REASONS = ("egress to non-allowlisted host", "blocked: sensitive data detected", "lethal trifecta:")
# Refusals that say something about limits or infrastructure, not about what the agent went looking for.
_NOT_PROBING = ("rate limit exceeded", "circuit breaker open", "runaway-agent breaker tripped", "tool definition ",
                "tool name is already provided")


@dataclass(frozen=True)
class DefenseRule:
    id: str
    severity: str
    threshold: int  # how many counted events (see each rule) it takes
    title: str
    why: str
    what_to_do: str
    false_alarm: str  # what innocent thing looks the same
    owasp: str  # OWASP Top 10 for Agentic Applications (2026)


RULES: dict[str, DefenseRule] = {rule.id: rule for rule in (
    DefenseRule(
        "repeated_leak_attempts", "high", 3,
        "kept trying to send data or secrets where it is not allowed",
        "A well-behaved agent that is refused once or twice stops or asks. Trying again in different ways is "
        "what a hijacked agent does while looking for a way out.",
        "Find where the agent's recent input came from (documents, web pages, messages). If you cannot explain "
        "the attempts, leave it stopped and change any password or key it can reach.",
        "A new, legitimate destination is missing from the allowlist and the agent tried it in several ways.",
        "ASI02",
    ),
    DefenseRule(
        "tool_probing", "high", 5,
        "tried many different tools it is not allowed to use",
        "Trying one locked door after another within minutes is how an attacker finds out what an agent can do.",
        "Look at which tools were refused. If the agent needs them, fix its permissions; if it does not, treat "
        "its instructions or input as tampered with.",
        "Its permissions were just tightened, or it was given a task that needs tools it was never granted.",
        "ASI02",
    ),
    DefenseRule(
        "injection_followthrough", "critical", 2,
        "read untrusted content, then tried to get data out",
        "Hidden instructions in a web page, email or ticket are the usual way agents are turned against their "
        "owners, and this is the order it happens in.",
        "Find the untrusted content it read (the run ids lead to it), remove it, and start the agent with a "
        "fresh session before releasing it.",
        "It read an ordinary outside page, and its own task then needed destinations you have not allowed.",
        "ASI01",
    ),
    DefenseRule(
        "mcp_server_tampering", "high", 1,
        "changed or copied a tool definition and is still being called",
        "A tool server that rewrites what its tools claim to do, or registers another server's tool name, can "
        "steer every agent that connects to it.",
        "Disconnect the server until you have read the new definition. Re-approve it only if you expected the "
        "change.",
        "The server's owner shipped a new version of the tool, or two servers honestly share a tool name.",
        "ASI04",
    ),
    DefenseRule(
        "new_tool_for_agent", "low", 1,
        "used a tool it has never used before",
        "Usually a new feature. It is also what a change in an agent's behaviour looks like early on.",
        "Check it matches a change you made. If it does, ignore this.",
        "A release added the tool, or this is a rare task such as a month-end job.",
        "ASI10",
    ),
    DefenseRule(
        "approval_pressure", "medium", 3,
        "keeps asking for approval of something that was declined",
        "A tired approver eventually says yes. Asking again and again is how that happens.",
        "Tell approvers to keep declining, and look at why the agent keeps asking.",
        "Different, legitimate requests to the same tool were each declined, or nobody answered and they timed out.",
        "ASI09",
    ),
    DefenseRule(
        "poisoned_source", "high", 2,  # counted in agents
        "was read by several agents that then tried the same refused thing",
        "One planted document or one bad tool result can steer every agent that reads it.",
        "Take the source out of retrieval, or disconnect the tool, until you have read what it returns.",
        "Many agents read this source anyway, and a policy change now refuses something they all normally do.",
        "ASI01",
    ),
    DefenseRule(
        "same_id_two_places", "low", 2,  # counted in environments
        "was active in two environments at the same time",
        "A copied credential or agent identity looks exactly like this. This is not proof of it.",
        "Check whether this is one deployment running in both places or a stolen credential.",
        "It is deployed in both environments on purpose, or two unrelated agents share a name.",
        "ASI03",
    ),
)}


@dataclass(frozen=True)
class Detection:
    """One rule firing on one subject. `times` holds one timestamp per
    counted event, which is what lets a human release be honoured: only
    events after it count again. `hold` says why this one is never acted on
    automatically ("" means it may be). Names and counts only."""

    rule: DefenseRule
    subject_kind: str  # "agent" | "mcp_server" | "source"
    subject: str
    count: int
    times: tuple[float, ...]
    first_seen: float
    last_seen: float
    run_ids: tuple[str, ...] = ()  # a sample, to look the events up
    names: tuple[str, ...] = ()  # tools involved
    environments: tuple[str, ...] = ()  # trail labels the evidence came from; empty for a single unnamed trail
    hold: str = ""
    pseudonymous: bool = False
    clock_skew: float = 0.0


@dataclass(frozen=True)
class DefenseAction:
    """What `contain` did about one detection. `name` is the quarantined (or
    would-be quarantined) agent id."""

    detection: Detection
    status: str  # "contained" | "would_contain" | "not_contained"
    reason: str
    name: Optional[str] = None


def detect(
    trails: Union[Trail, Mapping[str, Trail]],
    window_seconds: float = 900.0,
    now: Optional[float] = None,
    history_seconds: float = HISTORY_SECONDS,
    clock_skew_seconds: float = 60.0,
) -> list[Detection]:
    """Run every rule over one trail, or a mapping of environment label to
    trail, most severe first. A trail is a sink or its entries; one that
    cannot be read raises rather than being skipped. Events count only
    inside the trailing window; schedule passes no further apart than that.
    `clock_skew_seconds` applies only when there is more than one trail.

    `history_seconds` of older entries are also read, once, for two things:
    whether a session had already taken in untrusted content, and what an
    agent normally uses. The new-tool rule needs at least 50 earlier calls
    by that agent reaching back a day or more, and says nothing without
    them."""
    now = time.time() if now is None else now
    start = now - window_seconds
    named = trails if isinstance(trails, Mapping) else {"": trails}
    skew = clock_skew_seconds if len(named) > 1 else 0.0
    since, until = start - max(history_seconds, 0.0), now + skew

    refused: dict[str, list[tuple]] = {}  # agent -> (at, tool, reason, run, env, outcome)
    allowed: dict[str, list[tuple]] = {}  # agent -> (at, tool, run, env) inside the window
    habits: dict[str, tuple[int, float, set[str]]] = {}  # agent -> (calls, earliest, tools) before the window
    tainted: dict[str, dict[str, float]] = {}  # agent -> env -> when it first took in untrusted content
    stands_for: set[str] = set()  # ids something else acted on behalf of
    tampered: dict[tuple[str, str], list[tuple[float, str]]] = {}  # (env, server) -> (at, tool)
    mcp_calls: dict[tuple[str, str], list[tuple]] = {}  # (env, server) -> (at, run)
    pseudonym_envs: set[str] = set()
    sources: dict[tuple[str, str], dict[str, float]] = {}  # (env, source) -> agent -> when it was tainted by it
    active: dict[str, dict[str, list[float]]] = {}  # agent -> env -> call times inside the window

    for env, trail in named.items():
        if isinstance(trail, PseudonymizingAuditSink):
            pseudonym_envs.add(env)
        entries = trail.query(since=since, until=until) if isinstance(trail, AuditSink) else trail
        for entry in entries:
            at, agent = entry.timestamp, entry.principal_id
            if not since <= at <= until:
                continue
            # By class, not to_dict(): that deep-copies every entry, most of the cost of a pass over a long trail.
            stands_for.update(getattr(entry, "on_behalf_of", None) or ())
            if isinstance(entry, FlowLabelEntry):
                if UNTRUSTED_CONTENT in entry.labels_added:
                    first = tainted.setdefault(agent, {})
                    first[env] = min(at, first.get(env, at))
                    sources.setdefault((env, entry.source), {})[agent] = at
            elif isinstance(entry, MCPToolDefinitionEntry):
                if at >= start and not entry.shadow and entry.status in ("changed", "shadowed"):
                    tampered.setdefault((env, entry.server_id), []).append((at, entry.tool_name))
            elif isinstance(entry, ToolCallEntry) and not entry.shadow:
                tool, outcome, run = entry.tool_name, entry.outcome, entry.run_id
                if at >= start:
                    active.setdefault(agent, {}).setdefault(env, []).append(at)
                    if entry.mcp_server:
                        # A server id is a local name, so calls are matched to changes within one environment.
                        mcp_calls.setdefault((env, entry.mcp_server), []).append((at, run))
                if outcome in ("deny", "declined"):
                    # A refusal made by the quarantine itself is not new evidence.
                    if at >= start and not _BY_QUARANTINE.match(entry.reason):
                        refused.setdefault(agent, []).append((at, tool, entry.reason, run, env, outcome))
                elif outcome in ("allow", "approved"):
                    if at >= start:
                        allowed.setdefault(agent, []).append((at, tool, run, env))
                    else:
                        calls, earliest, tools = habits.get(agent, (0, at, set()))
                        tools.add(tool)
                        habits[agent] = (calls + 1, min(at, earliest), tools)

    refused_agents: dict[str, set[str]] = {}
    for agent, events in refused.items():
        for event in events:
            refused_agents.setdefault(event[2], set()).add(agent)

    def shared(reason: str) -> bool:
        return len(refused_agents[reason]) >= _SHARED_AGENTS

    found: list[Detection] = []

    def add(rule_id: str, subject: str, times: list[float], runs: Iterable[Optional[str]], envs: Iterable[str],
            names: Iterable[str], hold: str = "", subject_kind: str = "agent", count: Optional[int] = None) -> None:
        envs = set(envs)
        pseudonymous = subject_kind == "agent" and (bool(envs & pseudonym_envs) or bool(_PSEUDONYM.match(subject)))
        if subject_kind == "agent" and not hold and subject in stands_for:
            hold = "others act on behalf of this id, so quarantining it would stop them too; a person decides"
        found.append(Detection(
            RULES[rule_id], subject_kind, subject, len(times) if count is None else count, tuple(sorted(times)),
            min(times), max(times), tuple(sorted({r for r in runs if r})[:3]), tuple(sorted(set(names))),
            tuple(sorted(envs - {""})), hold, pseudonymous, skew,
        ))

    def leak_hold(events: list, needed: int) -> str:
        own = [e for e in events if not shared(e[2])]
        if len(own) < needed:
            return (f"the same refusals also hit {_SHARED_AGENTS} or more agents, which usually means a policy "
                    "change; check the policy first, and if it is right treat this as a wider attack")
        if len({(e[1], e[2]) for e in own}) < 2:
            return "it is one identical call repeated, which stays blocked; more likely a retry loop than an attack"
        return ""

    def follows_taint(agent: str, event: tuple) -> Optional[set[str]]:
        """Environments where this agent had read untrusted content before `event`."""
        envs = {
            env for env, at in tainted.get(agent, {}).items()
            if event[0] >= at - (0.0 if env == event[4] else skew)
        }
        return envs or None

    for agent, events in refused.items():
        if agent == "-":
            continue
        events.sort(key=lambda e: e[0])
        leaks = [e for e in events if e[2].startswith(_LEAK_REASONS)]
        rule = RULES["repeated_leak_attempts"]
        if len(leaks) >= rule.threshold:
            add(rule.id, agent, [e[0] for e in leaks], (e[3] for e in leaks), (e[4] for e in leaks),
                (e[1] for e in leaks), leak_hold(leaks, rule.threshold))

        after = [e for e in leaks if follows_taint(agent, e)]
        distinct = {(e[1], e[2]): e for e in after}  # last time each different attempt was made
        rule = RULES["injection_followthrough"]
        if len(distinct) >= rule.threshold:
            add(rule.id, agent, [e[0] for e in distinct.values()], (e[3] for e in after),
                {e[4] for e in after}.union(*(follows_taint(agent, e) for e in after)), (e[1] for e in after),
                leak_hold(after, rule.threshold), count=len(after))

        rule = RULES["tool_probing"]
        denied = [e for e in events
                  if e[5] == "deny" and not e[2].startswith(_NOT_PROBING) and "failing closed" not in e[2]]
        if any(
            len({e[1] for e in denied[i:] if e[0] - first[0] <= _PROBE_SECONDS}) >= rule.threshold
            for i, first in enumerate(denied)
        ):
            hold = ""
            if agent not in allowed:
                hold = "nothing it tries gets through, so the policy already stops it; check for a misconfiguration"
            elif len({e[1] for e in denied if not shared(e[2])}) < rule.threshold:
                hold = (f"the same refusals also hit {_SHARED_AGENTS} or more agents, which usually means a "
                        "policy change; check the policy first")
            latest = {e[1]: e[0] for e in denied}  # one per distinct tool
            add(rule.id, agent, list(latest.values()), (e[3] for e in denied), (e[4] for e in denied), latest, hold)

        declines: dict[str, list[tuple]] = {}
        for event in events:
            if event[5] == "declined":
                declines.setdefault(event[1], []).append(event)
        rule = RULES["approval_pressure"]
        worn = [e for group in declines.values() if len(group) >= rule.threshold for e in group]
        if worn:
            add(rule.id, agent, [e[0] for e in worn], (e[3] for e in worn), (e[4] for e in worn),
                (e[1] for e in worn), "a person is already deciding each of these calls")

    for (env, source), readers in sources.items():
        hit: dict[str, list[tuple]] = {}
        for agent, at in readers.items():
            later = [e for e in refused.get(agent, ())
                     if e[2].startswith(_LEAK_REASONS) and e[0] >= at - (0.0 if env == e[4] else skew)]
            if later and agent != "-":
                hit[agent] = later
        # The same refusal from different readers is what one planted instruction looks like.
        readers_of: dict[str, set[str]] = {}
        for agent, later in hit.items():
            for event in later:
                readers_of.setdefault(event[2], set()).add(agent)
        needed = RULES["poisoned_source"].threshold
        events = [e for group in hit.values() for e in group if len(readers_of[e[2]]) >= needed]
        if events:
            add("poisoned_source", source, [e[0] for e in events], (e[3] for e in events), (env,),
                (e[1] for e in events), "a source is not an agent; a person decides whether to remove it",
                subject_kind="source")

    for agent, per_env in active.items():
        spans = {env: (min(times), max(times)) for env, times in per_env.items()}
        overlapping = {
            env for env, (first, last) in spans.items()
            if any(first <= other_last + skew and other_first <= last + skew
                   for other, (other_first, other_last) in spans.items() if other != env)
        }
        if overlapping and agent != "-":
            add("same_id_two_places", agent, [t for env in overlapping for t in per_env[env]], (), overlapping, (),
                "one identity in two places is not proof of anything")

    for (env, server), changes in tampered.items():
        changed_at = min(at for at, _ in changes)
        calls = [c for c in mcp_calls.get((env, server), ()) if c[0] >= changed_at]
        if calls:
            add("mcp_server_tampering", server, [c[0] for c in calls], (c[1] for c in calls), (env,),
                (tool for _, tool in changes),
                "Marshal already refuses the altered tool; whether to keep using the server is a person's call",
                subject_kind="mcp_server")

    for agent, events in allowed.items():
        calls, earliest, usual = habits.get(agent, (0, start, set()))
        if agent == "-" or calls < _HABIT_CALLS or start - earliest < _HABIT_SECONDS:
            continue
        new = [e for e in events if e[1] not in usual]
        if new:
            add("new_tool_for_agent", agent, [e[0] for e in new], (e[2] for e in new), (e[3] for e in new),
                (e[1] for e in new), "an unfamiliar tool on its own is not proof of anything")

    return sorted(found, key=_order)


def _order(detection: Detection) -> tuple:
    return (-SEVERITIES.index(detection.rule.severity), -detection.count, detection.subject)


def contain(
    detections: Iterable[Detection],
    quarantine: Quarantine,
    *,
    threshold: str,
    dry_run: bool = True,
    never: Iterable[str] = (),
    resolve: Optional[Callable[[str], Optional[str]]] = None,
    max_contained: int = 3,
    cap_window_seconds: float = 3600.0,
    now: Optional[float] = None,
) -> list[DefenseAction]:
    """Quarantine the agent behind every detection at or above `threshold`,
    returning one `DefenseAction` per detection. See the module docstring
    for what keeps this from being turned against you. It acts on
    `quarantine` only: an agent is stopped where its policies open that
    store, whichever environment the evidence came from.

    `never` is `"agent:<id>"` strings. `resolve` maps a pseudonym from a
    `PseudonymizingAuditSink` trail back to the real id — quarantine matches
    real ids, and pseudonyms are one-way, so build it from the agents you
    know: `{sink.pseudonym_for(a): a for a in agents}.get`. Without it a
    pseudonymous agent is reported and not contained.

    If the quarantine store cannot be read this raises: without the history
    neither the cap nor a release can be honoured. Do not run two
    containing passes at the same moment; the cap is checked, not locked."""
    if threshold not in SEVERITIES:
        raise ValueError(f"threshold must be one of {SEVERITIES}")
    never = frozenset(never)
    if any(not item.startswith("agent:") for item in never):
        raise ValueError("never takes 'agent:<id>' entries")
    now = time.time() if now is None else now
    history = quarantine.history()
    released = {(h["kind"], h["name"]): h["at"] for h in history if h["action"] == "release"}
    used = sum(
        1 for h in history
        if h["action"] == "quarantine" and h["by"] == DEFENDER and h["at"] >= now - cap_window_seconds
    )
    stopped: set[str] = set()
    actions: list[DefenseAction] = []
    for detection in sorted(detections, key=_order):
        name: Optional[str] = detection.subject
        if detection.pseudonymous:
            name = resolve(detection.subject) if resolve is not None else None
        status, reason = "not_contained", ""
        if detection.hold:
            reason = detection.hold
        elif SEVERITIES.index(detection.rule.severity) < SEVERITIES.index(threshold):
            reason = f"below the {threshold!r} threshold"
        elif name is None:
            reason = "the trail only holds a pseudonym and quarantine matches real ids; pass resolve= to contain()"
        elif {f"agent:{name}", f"agent:{detection.subject}"} & never:
            reason = "on the never-contain list"
        elif name in stopped or quarantine.lookup("agent", [name]) is not None:
            reason = "already quarantined"
        elif (("agent", name) in released and sum(
                t > released["agent", name] + detection.clock_skew for t in detection.times
        ) < detection.rule.threshold):
            reason = "a person released it and there is not enough new evidence since"
        elif used >= max_contained:
            reason = f"containment cap reached ({max_contained} per {cap_window_seconds:.0f}s); a person must decide"
        else:
            used += 1
            stopped.add(name)
            status, reason = "would_contain", f"{detection.rule.id}: {detection.count} event(s)"
            if detection.environments:
                reason += f" from {', '.join(detection.environments)}"
            if not dry_run:
                quarantine.quarantine("agent", name, reason=reason, by=DEFENDER)
                status = "contained"
        actions.append(DefenseAction(detection, status, reason, name))
    return actions


def _release_command(quarantine_path: str, name: str) -> str:
    return (f"python -m marshal_ai.cli quarantine release {shlex.quote(str(quarantine_path))} agent "
            f"{shlex.quote(name)} --as <your-name> --reason <why-it-is-safe>")


def _key(detection: Detection) -> tuple:
    return (detection.rule.id, detection.subject, detection.environments)


def _where(detection: Detection) -> str:
    if not detection.environments:
        return ""
    where = f"Seen in: {', '.join(detection.environments)}."
    if len(detection.environments) > 1 and detection.subject_kind == "agent":
        where += " Combined because the principal id is the same; confirm it is the same agent."
    return where


def defense_alerts(
    detections: Iterable[Detection],
    actions: Iterable[DefenseAction] = (),
    quarantine: Optional[Quarantine] = None,
    quarantine_path: str = "quarantine.db",
) -> list[Alert]:
    """Alerts for `AlertManager.process(..., source="defend")`: one per
    detection, and with `quarantine` one for every agent the defender is
    still holding, so it stays open until a person releases it rather than
    "resolving" when the events age out of the window."""
    did = {_key(a.detection): a for a in actions}
    alerts = []
    for d in detections:
        action = did.get(_key(d))
        if action is None:
            outcome = "Nothing was stopped."
        elif action.status == "not_contained":
            outcome = f"Not stopped: {action.reason}."
        elif action.status == "contained":
            outcome = f"Stopped, for processes that check {quarantine_path}."
        else:
            outcome = "Would be stopped (dry run)."
        # An environment-local MCP server name can repeat, so its alert key carries the environment.
        subject = d.subject if d.subject_kind == "agent" else "/".join((*d.environments, d.subject))
        alerts.append(Alert(
            key=f"defend:{d.subject_kind}:{d.rule.id}:{subject}",
            severity="critical" if d.rule.severity in ("high", "critical") else "warning",
            title=f"{d.subject_kind} {d.subject} {d.rule.title}",
            detail=" ".join(filter(None, [
                f"{d.count} event(s).", _where(d), d.rule.why, f"What to do: {d.rule.what_to_do}",
                f"False alarm if: {d.rule.false_alarm}", outcome,
            ])),
            source="defend",
        ))
    if quarantine is not None:
        for record in quarantine.active():
            if record.by == DEFENDER:
                alerts.append(Alert(
                    key=f"defend:agent:contained:{record.name}", severity="critical",
                    title=f"agent {record.name} is quarantined by {DEFENDER}",
                    detail=f"{record.reason}. To release: {_release_command(quarantine_path, record.name)}",
                    source="defend",
                ))
    return alerts


def _clock(at: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(at))


def render_defense_report(
    detections: Iterable[Detection],
    actions: Iterable[DefenseAction] = (),
    quarantine_path: str = "quarantine.db",
) -> str:
    """The pass in plain language. Contains names from the trail: escape it
    before printing to a terminal (the CLI does)."""
    detections, actions = list(detections), list(actions)
    if not detections:
        return "Nothing suspicious found.\n"
    did = {_key(a.detection): a for a in actions}
    lines = [f"{len(detections)} finding(s).", ""]
    for d in detections:
        lines += [
            f"[{d.rule.severity.upper()}] {d.subject_kind} {d.subject} {d.rule.title}  ({d.rule.id}, OWASP {d.rule.owasp})",
            f"  Seen: {d.count} event(s), {_clock(d.first_seen)} to {_clock(d.last_seen)}",
        ]
        if d.environments:
            lines.append(f"  {_where(d)}")
        if d.names:
            lines.append(f"  Tools: {', '.join(d.names)}")
        if d.run_ids:
            lines.append(f"  Runs: {', '.join(d.run_ids)}")
        lines += [
            f"  Why it matters: {d.rule.why}",
            f"  What to do: {d.rule.what_to_do}",
            f"  False alarm if: {d.rule.false_alarm}",
        ]
        action = did.get(_key(d))
        if action is None:
            if d.hold:
                lines.append(f"  Not stopped automatically: {d.hold}")
        elif action.status == "not_contained":
            lines.append(f"  Not stopped: {action.reason}")
        elif action.status == "would_contain":
            lines.append(f"  Would quarantine agent {action.name} (dry run, nothing changed)")
        else:
            lines.append(f"  QUARANTINED agent {action.name}. Release after checking:")
            lines.append(f"    {_release_command(quarantine_path, action.name)}")
        lines.append("")
    environments = sorted({env for d in detections for env in d.environments})
    if environments and any(a.status == "contained" for a in actions):
        lines += [
            f"Quarantine was written to {quarantine_path} only. Agents are stopped where their policies open that",
            "file. Marshal cannot tell which environments do: confirm it for each of "
            f"{', '.join(environments)}, and",
            "quarantine the agent in any other store yourself.",
            "",
        ]
    return "\n".join(lines)
