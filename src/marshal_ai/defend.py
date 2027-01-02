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

Exported cloud, code-host and server logs (`marshal_ai.logs`) can be given to `detect` the same way.
Their events are about accounts, not agents, have rules of their own and are never contained: Marshal has
no access to those accounts. They are judged over everything read, not only the trailing window, because an
export is usually hours or days old. Alerts a cloud already raised (`marshal_ai.findings`) are shown beside
them with the vendor's severity and words; only critical and high ones are shown or alerted, the rest counted.

An id of the form `<agent>/<conversation>` is one conversation of `<agent>`. The rules for agents are judged
over all of an agent's conversations together, so that spreading attempts across them hides nothing, and the
finding names the agent when the evidence spans conversations and the conversation when it does not. Every report
says what was read and what was not checked.

Principal ids are trusted as written. If callers can choose their own
principal id, they can choose whose behaviour it looks like.
"""

from __future__ import annotations

import re
import shlex
import time
from bisect import bisect_left, bisect_right
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping, Optional, Union

from marshal_ai.alerts import Alert
from marshal_ai.audit import AuditableEvent, AuditSink
from marshal_ai.findings import VendorAlert
from marshal_ai.flow import UNTRUSTED_CONTENT, FlowLabelEntry
from marshal_ai.logs import LogEvent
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
_GUESS_SECONDS = 3600.0  # failed sign-ins this long before a success count against it
_AFTER_GUESS_SECONDS = 86_400.0  # access granted this long after one is treated as the attacker's
_BURST_SECONDS = 600.0
_PROBED_SERVICES = 3
_CHANGES = ("admin", "key_for_other", "grant", "public", "logging_off")
_CLOUDS = ("aws", "azure", "gcp", "oci", "alibaba")
# The first thing to do by hand about an account, by where it lives.
_FIRST_STEP = {
    "aws": "in the AWS console under IAM, deactivate this identity's access keys and change its password (for a "
           "role, use 'Revoke active sessions'; for the root user, change the password and check its MFA and keys)",
    "azure": "in the Microsoft Entra admin center, open the user, revoke their sessions and reset the password (for "
             "an application, delete its client secrets)",
    "entra": "in the Microsoft Entra admin center, open the user, revoke their sessions and reset the password",
    "gcp": "suspend the user in the Google Admin console, or for a service account disable it in IAM",
    "oci": "in the Oracle Cloud console under Identity, remove this user's API keys and auth tokens and reset their "
           "password",
    "alibaba": "in the Alibaba Cloud RAM console, disable this identity's AccessKeys and reset its password (for the "
               "root account, change its password and delete its AccessKeys)",
    "github": "in your GitHub organisation under People, remove this member until you have spoken to them",
    "ssh": "on that server, lock the account's password (sudo passwd -l <user>), remove keys you do not know "
           "from its authorized_keys and end its sessions",
}
_BY_QUARANTINE = re.compile(r"""(?:agent|tool '[^'\\]*'|tool "[^"\\]*") is quarantined: |everything is stopped: """)
_PSEUDONYM = re.compile(r"p-[0-9a-f]{32}\Z")
_SOURCES = {
    "aws": "AWS", "azure": "Azure activity", "entra": "Entra sign-ins", "gcp": "Google Cloud", "oci": "Oracle Cloud",
    "alibaba": "Alibaba Cloud", "github": "GitHub", "ssh": "server sign-ins (ssh)",
}
# The account rules each kind of log can never fire, because it does not record what they count. A new rule or
# source in `logs` belongs here too, or the report claims it was checked.
_BLIND = {
    "aws": (),
    "azure": ("guessed_password", "root_used", "stolen_key_probing", "mass_secret_read"),
    "gcp": ("guessed_password", "root_used"),
    "oci": ("guessed_password", "root_used", "mass_secret_read"),
    "alibaba": (),
    "github": ("guessed_password", "root_used", "stolen_key_probing", "mass_secret_read"),
    "ssh": ("logging_off", "admin_granted", "made_public", "stolen_key_probing", "mass_secret_read", "mass_deletion"),
}

# Prefixes of the reasons Marshal's own data-protection policies write.
_LEAK_REASONS = ("egress to non-allowlisted host", "blocked: sensitive data detected", "lethal trifecta:")
# Refusals that say something about limits or infrastructure, not about what the agent went looking for.
_NOT_PROBING = ("rate limit exceeded", "circuit breaker open", "runaway-agent breaker tripped", "tool definition ",
                "tool name is already provided")


@dataclass(frozen=True)
class DefenseRule:
    """One pattern `detect` looks for, with what to do and what looks the same."""

    id: str
    severity: str
    threshold: int  # how many counted events (see each rule) it takes
    title: str
    why: str
    what_to_do: str
    false_alarm: str  # what innocent thing looks the same
    owasp: str  # OWASP Top 10 for Agentic Applications (2026); "" for the rules about accounts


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
    DefenseRule(
        "logging_off", "critical", 1,
        "switched off logging, threat detection or a sign-in protection",
        "An intruder turns off the record, the alarm or the second lock before doing what they came to do.",
        "Turn it back on now, then go through what this account did before and after.",
        "Somebody was replacing or tidying up a log trail, a security tool or sign-in setup on purpose.",
        "",
    ),
    DefenseRule(
        "guessed_password", "high", 5,  # counted in failed sign-ins within an hour
        "signed in right after many failed attempts",
        "Many wrong passwords and then a right one is what a guessed or reused password looks like.",
        "Ask the owner whether it was them. If not, or nobody can say, treat the account as taken over: new "
        "password, two-factor sign-in, and check what it did afterwards.",
        "The owner forgot their password, or many people behind one office address mistyped theirs.",
        "",
    ),
    DefenseRule(
        "access_after_guessed_password", "critical", 1,
        "gave out access soon after a suspicious sign-in",
        "Once inside, an intruder makes a second way in, so that changing the password does not remove them.",
        "Remove the key, role or permission listed, then deal with the account that signed in.",
        "The owner mistyped their password several times and then did planned access changes.",
        "",
    ),
    DefenseRule(
        "root_used", "high", 1,
        "is the root account, and it was used",
        "The root account can do anything and cannot be limited. Day-to-day work should never need it.",
        "Confirm who used it and why. Give people their own accounts, turn on two-factor sign-in for root and "
        "delete its access keys.",
        "A task that only root can do, such as changing billing or closing the account, or a server you "
        "administer as root on purpose.",
        "",
    ),
    DefenseRule(
        "admin_granted", "medium", 1,
        "gave administrator rights or a new long-lived key",
        "Administrator rights and keys that never expire are how a short break-in becomes a lasting one.",
        "Check that you expected it. If not, remove it.",
        "Onboarding somebody, or a deployment tool such as Terraform creating a service account and its key.",
        "",
    ),
    DefenseRule(
        "made_public", "high", 1,
        "opened something to the whole internet",
        "Public storage, code, and open database or remote-login ports are found by scanners within hours.",
        "Close it again unless it is meant to be public. If it held data or secrets, assume they were copied "
        "and change the secrets.",
        "A public website, a deliberate open-source release, or a remote-login port you really mean to expose.",
        "",
    ),
    DefenseRule(
        "stolen_key_probing", "high", 10,  # counted in different refused operations
        "was refused many different things within minutes",
        "Somebody holding a stolen key tries everything to learn what it can do.",
        "Find where this key or session is kept and who could have copied it. If the calls are not yours, "
        "deactivate it.",
        "A security scanner, or a new tool or script running with too few permissions.",
        "",
    ),
    DefenseRule(
        "mass_secret_read", "medium", 25,  # counted in different secrets
        "read a large number of secrets within minutes",
        "Taking every secret at once is usually the step after getting in.",
        "Check that this identity has a reason to read them all. If not, deactivate it and change the secrets.",
        "Terraform, a backup or a deployment that loads all its settings at once.",
        "",
    ),
    DefenseRule(
        "mass_deletion", "high", 5,  # counted in different things destroyed
        "deleted many databases, stores or keys within minutes",
        "Destroying data, often with a demand for money, is how many break-ins end.",
        "Stop the account now, then check what is gone and what can be restored. Key deletions can often still "
        "be cancelled.",
        "A planned clean-up, or a test environment being torn down.",
        "",
    ),
    DefenseRule(
        "changed_outside_terraform", "medium", 1,
        "changed access, exposure or logging, and is not the account you named for Terraform",
        "If everything is meant to go through Terraform, a change by anyone else is a shortcut that will be "
        "overwritten, or somebody who should not be there.",
        "Ask who made it. Put it into Terraform or undo it.",
        "An emergency fix, first-time setup, or another tool that is allowed to make changes.",
        "",
    ),
)}


@dataclass(frozen=True)
class Detection:
    """One rule firing on one subject. `times` holds one timestamp per
    counted event, which is what lets a human release be honoured: only
    events after it count again. `hold` says why this one is never acted on
    automatically ("" means it may be). Names and counts only."""

    rule: DefenseRule
    subject_kind: str  # "agent" | "mcp_server" | "source" | "account" | "finding" (a vendor's alert)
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
    sources: tuple[str, ...] = ()  # network addresses, for accounts
    vendor: str = ""  # who raised a "finding", and the severity it gave
    vendor_severity: str = ""
    conversations: tuple[str, ...] = ()  # set when the subject is an agent and several of its conversations count


class Detections(list):
    """What `detect` found, with what it read and did not check. "Nothing found" means nothing without them."""

    def __init__(self, found: Iterable[Detection] = (), read: tuple[str, ...] = (),
                 not_checked: tuple[str, ...] = ()) -> None:
        super().__init__(found)
        self.read = read
        self.not_checked = not_checked


def _group(principal: str) -> str:
    """The agent an id belongs to: "bot/7" is a conversation of "bot". A URI is one id."""
    agent, _, conversation = principal.partition("/")
    return agent if agent and conversation and "://" not in principal else principal


@dataclass
class _Evidence:
    """What one agent rule saw in one set of events."""

    events: list
    times: list
    envs: set
    names: Iterable[str]
    hold: str = ""
    count: Optional[int] = None


@dataclass(frozen=True)
class DefenseAction:
    """What `contain` did about one detection. `name` is the quarantined (or
    would-be quarantined) agent id."""

    detection: Detection
    status: str  # "contained" | "would_contain" | "not_contained"
    reason: str
    name: Optional[str] = None


class _AgentRules:
    """One pass over the trails, then every rule about agents, tool servers and sources."""

    def __init__(self, start: float, since: float, until: float, skew: float) -> None:
        self.start, self.since, self.until, self.skew = start, since, until, skew
        self.found: list[Detection] = []
        self.judged_habits = 0
        # Agents, not conversations: one agent's conversations all refused alike is not a policy change.
        self.refused_agents: dict[str, set[str]] = {}
        # Keyed by agent, then by the id as written, which may be one of its conversations.
        self.refused: dict[str, dict[str, list[tuple]]] = {}  # (at, tool, reason, run, env, outcome, id)
        self.allowed: dict[str, list[tuple]] = {}  # agent -> (at, tool, run, env, id) inside the window
        self.habits: dict[str, tuple[int, float, set[str]]] = {}  # agent -> (calls, earliest, tools) before the window
        self.tainted: dict[str, dict[str, float]] = {}  # agent -> env -> when it first took in untrusted content
        self.stands_for: set[str] = set()  # ids something else acted on behalf of
        self.tampered: dict[tuple[str, str], list[tuple[float, str]]] = {}  # (env, server) -> (at, tool)
        self.mcp_calls: dict[tuple[str, str], list[tuple]] = {}  # (env, server) -> (at, run)
        self.pseudonym_envs: set[str] = set()
        self.sources: dict[tuple[str, str], dict[str, float]] = {}  # (env, source) -> agent -> when it was tainted by it
        self.active: dict[str, dict[str, list[float]]] = {}  # agent -> env -> call times inside the window
        self.active_ids: dict[str, set[str]] = {}
        self.inside: Counter = Counter()  # env -> agent events judged
        self.earlier: Counter = Counter()  # env -> older agent events, only history
        self.exports: list[dict] = []  # per trail, the kinds of log read: provider -> [records, first, last]
        self.logged: list[tuple[str, LogEvent]] = []  # (env, event) from exported logs
        self.raised: list[tuple[str, VendorAlert]] = []

    def read(self, named: Mapping) -> None:
        # Plain names: this loop runs once per entry of a long trail.
        since, until, start = self.since, self.until, self.start
        refused, allowed, habits, tainted = self.refused, self.allowed, self.habits, self.tainted
        tampered, mcp_calls, sources, stands_for = self.tampered, self.mcp_calls, self.sources, self.stands_for
        active, active_ids, inside, earlier = self.active, self.active_ids, self.inside, self.earlier
        pseudonym_envs = self.pseudonym_envs
        for env, trail in named.items():
            if isinstance(trail, PseudonymizingAuditSink):
                pseudonym_envs.add(env)
            entries = trail.query(since=since, until=until) if isinstance(trail, AuditSink) else trail
            self.exports.append(getattr(trail, "providers", {}))
            for entry in entries:
                if isinstance(entry, LogEvent):
                    self.logged.append((env, entry))
                    continue
                if isinstance(entry, VendorAlert):
                    self.raised.append((env, entry))
                    continue
                at, agent = entry.timestamp, entry.principal_id
                if not since <= at <= until:
                    continue
                (inside if at >= start else earlier)[env] += 1
                if agent.startswith("p-") and _PSEUDONYM.match(agent):
                    pseudonym_envs.add(env)
                group = _group(agent) if "/" in agent else agent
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
                        active.setdefault(group, {}).setdefault(env, []).append(at)
                        active_ids.setdefault(group, set()).add(agent)
                        if entry.mcp_server:
                            # A server id is a local name, so calls are matched to changes within one environment.
                            mcp_calls.setdefault((env, entry.mcp_server), []).append((at, run))
                    if outcome in ("deny", "declined"):
                        # A refusal made by the quarantine itself is not new evidence.
                        if at >= start and not _BY_QUARANTINE.match(entry.reason):
                            refused.setdefault(group, {}).setdefault(agent, []).append(
                                (at, tool, entry.reason, run, env, outcome, agent))
                    elif outcome in ("allow", "approved"):
                        if at >= start:
                            allowed.setdefault(group, []).append((at, tool, run, env, agent))
                        else:
                            calls, earliest, tools = habits.get(group, (0, at, set()))
                            tools.add(tool)
                            habits[group] = (calls + 1, min(at, earliest), tools)
        for group, per_id in refused.items():
            for events in per_id.values():
                events.sort(key=lambda e: e[0])
                for event in events:
                    self.refused_agents.setdefault(event[2], set()).add(group)

    def shared(self, reason: str) -> bool:
        return len(self.refused_agents[reason]) >= _SHARED_AGENTS

    def add(self, rule_id: str, subject: str, times: list[float], runs: Iterable[Optional[str]], envs: Iterable[str],
            names: Iterable[str], hold: str = "", subject_kind: str = "agent", count: Optional[int] = None,
            conversations: Iterable[str] = ()) -> None:
        envs = set(envs)
        pseudonymous = subject_kind == "agent" and (bool(envs & self.pseudonym_envs) or bool(_PSEUDONYM.match(subject)))
        # Stopping an agent stops its conversations, so somebody acting for any of them counts.
        if subject_kind == "agent" and not hold and any(
            other == subject or other.startswith(subject + "/") for other in self.stands_for
        ):
            hold = "others act on behalf of this id, so quarantining it would stop them too; a person decides"
        self.found.append(Detection(
            RULES[rule_id], subject_kind, subject, len(times) if count is None else count, tuple(sorted(times)),
            min(times), max(times), tuple(sorted({r for r in runs if r})[:3]), tuple(sorted(set(names))),
            tuple(sorted(envs - {""})), hold, pseudonymous, self.skew,
            conversations=tuple(sorted(set(conversations))),
        ))

    def leak_hold(self, events: list, needed: int) -> str:
        own = [e for e in events if not self.shared(e[2])]
        if len(own) < needed:
            return (f"the same refusals also hit {_SHARED_AGENTS} or more agents, which usually means a policy "
                    "change; check the policy first, and if it is right treat this as a wider attack")
        if len({(e[1], e[2]) for e in own}) < 2:
            return "it is one identical call repeated, which stays blocked; more likely a retry loop than an attack"
        return ""

    def follows_taint(self, event: tuple) -> Optional[set[str]]:
        """Environments where the conversation had read untrusted content before `event`."""
        envs = {
            env for env, at in self.tainted.get(event[6], {}).items()
            if event[0] >= at - (0.0 if env == event[4] else self.skew)
        }
        return envs or None

    def evidence(self, events: list, hold: str = "", count: Optional[int] = None,
                 names: Optional[Iterable[str]] = None) -> _Evidence:
        return _Evidence(events, [e[0] for e in events], {e[4] for e in events},
                         [e[1] for e in events] if names is None else names, hold, count)

    def leaking(self, events: list, group: str) -> Optional[_Evidence]:
        leaks = [e for e in events if e[2].startswith(_LEAK_REASONS)]
        needed = RULES["repeated_leak_attempts"].threshold
        return self.evidence(leaks, self.leak_hold(leaks, needed)) if len(leaks) >= needed else None

    def following_through(self, events: list, group: str) -> Optional[_Evidence]:
        after = [e for e in events if e[2].startswith(_LEAK_REASONS) and self.follows_taint(e)]
        distinct = {(e[1], e[2]): e for e in after}  # last time each different attempt was made
        needed = RULES["injection_followthrough"].threshold
        if len(distinct) < needed:
            return None
        seen = self.evidence(after, self.leak_hold(after, needed), len(after))
        seen.times = [e[0] for e in distinct.values()]
        seen.envs |= set().union(*(self.follows_taint(e) for e in after))
        return seen

    def probing(self, events: list, group: str) -> Optional[_Evidence]:
        needed = RULES["tool_probing"].threshold
        denied = [e for e in events
                  if e[5] == "deny" and not e[2].startswith(_NOT_PROBING) and "failing closed" not in e[2]]
        if not _tried_many(denied, needed):
            return None
        hold = ""
        if group not in self.allowed:
            hold = "nothing it tries gets through, so the policy already stops it; check for a misconfiguration"
        elif len({e[1] for e in denied if not self.shared(e[2])}) < needed:
            hold = (f"the same refusals also hit {_SHARED_AGENTS} or more agents, which usually means a "
                    "policy change; check the policy first")
        latest = {e[1]: e[0] for e in denied}  # one per distinct tool
        seen = self.evidence(denied, hold, names=latest)
        seen.times = list(latest.values())
        return seen

    def pressing(self, events: list, group: str) -> Optional[_Evidence]:
        declines: dict[str, list[tuple]] = {}
        for event in events:
            if event[5] == "declined":
                declines.setdefault(event[1], []).append(event)
        needed = RULES["approval_pressure"].threshold
        worn = [e for same in declines.values() if len(same) >= needed for e in same]
        return self.evidence(worn, "a person is already deciding each of these calls") if worn else None

    def scoped(self, rule_id: str, group: str, per_id: dict, judge: Callable) -> None:
        """Judge the agent over all its conversations, then name no more than the evidence supports."""
        events = sorted((e for own in per_id.values() for e in own), key=lambda e: e[0])
        seen = judge(events, group)
        if seen is None:
            return
        involved = {e[6] for e in seen.events}
        subject = group
        if len(involved) == 1:
            subject = next(iter(involved))
        elif len(per_id) > 1:
            alone = [(i, one) for i in involved for one in (judge(per_id[i], group),) if one and not one.hold]
            if len(alone) == 1:
                rest = judge([e for e in events if e[6] != alone[0][0]], group)
                if rest is None or rest.hold:
                    subject = alone[0][0]
        if subject != group:
            seen = judge(per_id[subject], group) or seen
        self.add(rule_id, subject, seen.times, (e[3] for e in seen.events), seen.envs, seen.names, seen.hold,
            count=seen.count, conversations=involved if subject == group and involved != {group} else ())

    def judge_refusals(self) -> None:
        for group, per_id in self.refused.items():
            if group == "-":
                continue
            self.scoped("repeated_leak_attempts", group, per_id, self.leaking)
            self.scoped("injection_followthrough", group, per_id, self.following_through)
            self.scoped("tool_probing", group, per_id, self.probing)
            self.scoped("approval_pressure", group, per_id, self.pressing)

    def judge_sources(self) -> None:
        for (env, source), readers in self.sources.items():
            hit: dict[str, list[tuple]] = {}
            for agent, at in readers.items():
                later = [e for e in self.refused.get(_group(agent), {}).get(agent, ())
                         if e[2].startswith(_LEAK_REASONS) and e[0] >= at - (0.0 if env == e[4] else self.skew)]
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
                self.add("poisoned_source", source, [e[0] for e in events], (e[3] for e in events), (env,),
                    (e[1] for e in events), "a source is not an agent; a person decides whether to remove it",
                    subject_kind="source")

    def judge_places(self) -> None:
        for group, per_env in self.active.items():
            spans = {env: (min(times), max(times)) for env, times in per_env.items()}
            overlapping = {
                env for env, (first, last) in spans.items()
                if any(first <= other_last + self.skew and other_first <= last + self.skew
                       for other, (other_first, other_last) in spans.items() if other != env)
            }
            if overlapping and group != "-":
                ids = self.active_ids[group]
                self.add("same_id_two_places", next(iter(ids)) if len(ids) == 1 else group,
                    [t for env in overlapping for t in per_env[env]], (), overlapping, (),
                    "one identity in two places is not proof of anything")

    def judge_servers(self) -> None:
        for (env, server), changes in self.tampered.items():
            changed_at = min(at for at, _ in changes)
            calls = [c for c in self.mcp_calls.get((env, server), ()) if c[0] >= changed_at]
            if calls:
                self.add("mcp_server_tampering", server, [c[0] for c in calls], (c[1] for c in calls), (env,),
                    (tool for _, tool in changes),
                    "Marshal already refuses the altered tool; whether to keep using the server is a person's call",
                    subject_kind="mcp_server")

    def judge_habits(self) -> None:
        for group, events in self.allowed.items():
            calls, earliest, usual = self.habits.get(group, (0, self.start, set()))
            if group == "-" or calls < _HABIT_CALLS or self.start - earliest < _HABIT_SECONDS:
                continue
            self.judged_habits += 1
            new = [e for e in events if e[1] not in usual]
            if new:
                ids = {e[4] for e in new}
                self.add("new_tool_for_agent", next(iter(ids)) if len(ids) == 1 else group, [e[0] for e in new],
                    (e[2] for e in new), (e[3] for e in new), (e[1] for e in new),
                    "an unfamiliar tool on its own is not proof of anything")


def detect(
    trails: Union[Trail, Mapping[str, Trail]],
    window_seconds: float = 900.0,
    now: Optional[float] = None,
    history_seconds: float = HISTORY_SECONDS,
    clock_skew_seconds: float = 60.0,
    terraform_accounts: Iterable[str] = (),
) -> Detections:
    """Run every rule over one trail, or a mapping of environment label to
    trail, most severe first. A trail is a sink or its entries; one that
    cannot be read raises rather than being skipped. Events count only
    inside the trailing window; schedule passes no further apart than that.
    `clock_skew_seconds` applies only when there is more than one trail.

    `history_seconds` of older entries are also read, once, for two things:
    whether a session had already taken in untrusted content, and what an
    agent normally uses. The new-tool rule needs at least 50 earlier calls
    by that agent reaching back a day or more, and says nothing without
    them.

    Ids of the form `<agent>/<conversation>` are judged together as `<agent>`. The result is a list that also
    carries `read` and `not_checked`, which the report prints.

    `marshal_ai.logs.LogEvent`s are all judged, whatever `window_seconds` and `now`
    say, by the account rules, and `marshal_ai.findings.VendorAlert`s are all passed
    on unless their vendor marks them closed. With `terraform_accounts`, a cloud
    change to access, exposure or logging by any other account is reported too; an
    id also covers what is under it ("…:assumed-role/terraform" covers its sessions).
    The account is what counts: a user agent saying Terraform proves nothing."""
    now = time.time() if now is None else now
    start = now - window_seconds
    named = trails if isinstance(trails, Mapping) else {"": trails}
    skew = clock_skew_seconds if len(named) > 1 else 0.0
    since, until = start - max(history_seconds, 0.0), now + skew

    rules = _AgentRules(start, since, until, skew)
    rules.read(named)
    rules.judge_refusals()
    rules.judge_sources()
    rules.judge_places()
    rules.judge_servers()
    rules.judge_habits()
    terraform_accounts = tuple(terraform_accounts)
    found = rules.found + _detect_accounts(rules.logged, terraform_accounts)
    read, not_checked = _coverage(
        named, rules.inside, rules.earlier, rules.pseudonym_envs, bool(rules.active) and not rules.judged_habits,
        rules.exports, rules.logged, rules.raised,
        window_seconds, start, bool(terraform_accounts),
    )
    return Detections(sorted(found + _vendor_detections(rules.raised), key=_order), read, not_checked)


def _coverage(
    named: Mapping, inside: Counter, earlier: Counter, pseudonym_envs: set, no_habits: bool, exports: list,
    logged: list, raised: list, window_seconds: float, start: float, terraform: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """What a "nothing found" actually covers, in short lines."""
    read, not_checked = [], []
    minutes = f"{window_seconds / 60:g} minutes"
    for env in named:
        if inside[env] or earlier[env]:
            where = f" in {env}" if env else ""
            older = f", and {earlier[env]} older one(s) only as history" if earlier[env] else ""
            read.append(f"Agent activity{where}: {inside[env]} event(s) from the last {minutes}{older}.")
    if inside:
        not_checked.append(
            f"Agent activity before {_clock(start)}: only the last {minutes} are judged. Nothing here shows that "
            "this runs on a schedule; runs further apart than that leave gaps.")
        not_checked.append("Agents and tool calls that do not go through Marshal or record to the trail(s) read.")
        if no_habits:
            not_checked.append(f"Unfamiliar tools: no agent has {_HABIT_CALLS} earlier calls over a day to compare.")
    elif earlier:
        not_checked.append(f"Your agents: nothing was recorded in the last {minutes}, and older activity is only "
                           "history. Run this at least that often.")
    else:
        not_checked.append("Your agents: no agent activity was read.")
    if pseudonym_envs:
        names = ", ".join(sorted(pseudonym_envs - {""}))
        not_checked.append(
            f"Attempts spread across conversations{f' in {names}' if names else ''}: the ids are pseudonyms, so "
            "Marshal cannot tell which belong to one agent. Each id was judged alone.")

    spans: dict[str, list] = {}  # provider -> [records, first, last]
    for export in exports:
        for provider, (count, first, last) in export.items():
            total, low, high = spans.get(provider, (0, None, None))
            spans[provider] = [total + count, min(filter(None, (low, first)), default=None),
                               max(filter(None, (high, last)), default=None)]
    # Events built by hand, or a sink of them, say for themselves where they are from.
    for provider in {event.provider for _, event in logged} - set(spans):
        times = [event.timestamp for _, event in logged if event.provider == provider]
        spans[provider] = [len(times), min(times), max(times)]
    for provider, (count, first, last) in sorted(spans.items()):
        when = "" if first is None else f", {_clock(first)} to {_clock(last)}"
        read.append(f"{_SOURCES.get(provider, provider)}: {count} log record(s){when}.")
    still, closed = _latest_alerts(raised)
    alerts = Counter(alert.vendor for _, alert in still)
    if raised:
        listed = ", ".join(f"{vendor} {count}" for vendor, count in sorted(alerts.items())) or "none open"
        read.append(f"Alerts from security tools: {listed}; {closed} closed.")
    else:
        not_checked.append("Alerts your clouds' own security tools raised: no export of them was given.")
    missing = [name for provider, name in _SOURCES.items() if provider not in spans]
    if missing:
        not_checked.append(f"No activity logs from: {', '.join(missing)}.")
    for provider in sorted(spans):
        blind = [r for r in _BLIND.get(provider, ()) if not (provider == "azure" and r == "guessed_password"
                                                             and "entra" in spans)]
        if blind:
            not_checked.append(f"In {_SOURCES[provider]} these rules cannot fire: {', '.join(blind)}.")
    if spans:
        not_checked.append("Anything the log exports leave out: other dates, accounts, regions or later pages.")
        if not terraform and set(spans) & set(_CLOUDS):
            not_checked.append("Changes made outside Terraform: no Terraform account was named.")
    return tuple(read), tuple(not_checked)


def _tried_many(denied: list, needed: int) -> bool:
    """Whether any few minutes hold refusals of `needed` different tools. One pass: a busy agent's
    conversations add up to a long list."""
    held: Counter = Counter()
    left = 0
    for event in denied:
        held[event[1]] += 1
        while event[0] - denied[left][0] > _PROBE_SECONDS:
            held[denied[left][1]] -= 1
            if not held[denied[left][1]]:
                del held[denied[left][1]]
            left += 1
        if len(held) >= needed:
            return True
    return False


def _latest_alerts(raised: Iterable[tuple[str, VendorAlert]]) -> tuple[list[tuple[set[str], VendorAlert]], int]:
    """Each alert once, as last updated: (still open, with the trails it came in; how many are closed)."""
    latest: dict[tuple[str, str], tuple[set[str], VendorAlert]] = {}
    for env, alert in raised:
        # An ARN names one finding everywhere, so GuardDuty's own export and Security Hub's copy merge.
        key = ("" if alert.finding_id.startswith("arn:") else alert.vendor, alert.finding_id)
        envs, held = latest.get(key, (set(), alert))
        newest = max(held, alert, key=lambda a: (a.timestamp, a.closed))
        latest[key] = (envs | {env}, newest)
    still = [pair for pair in latest.values() if not pair[1].closed]
    return still, len(latest) - len(still)


def _vendor_detections(raised: list[tuple[str, VendorAlert]]) -> list[Detection]:
    return [
        Detection(
            DefenseRule("vendor_alert", alert.severity, 1, alert.title, alert.description, alert.advice, "", ""),
            "finding", alert.finding_id, 1, (alert.timestamp,), alert.timestamp, alert.timestamp,
            names=(alert.principal_id,), environments=tuple(sorted(envs - {""})),
            hold=f"raised by {alert.vendor}; Marshal has not checked it and cannot act on it",
            vendor=alert.vendor, vendor_severity=alert.vendor_severity,
        )
        for envs, alert in _latest_alerts(raised)[0]
    ]


def _burst(events: list, item: Callable, enough: Callable[[Counter], bool]) -> list:
    """The events, in time order, that fall in any ten minutes whose distinct items are `enough`."""
    held: Counter = Counter()
    picked: list = []
    left = done = 0
    for right, pair in enumerate(events):
        held[item(pair[1])] += 1
        while pair[1].timestamp - events[left][1].timestamp > _BURST_SECONDS:
            old = item(events[left][1])
            held[old] -= 1
            if not held[old]:
                del held[old]
            left += 1
        if enough(held):
            picked += events[max(left, done):right + 1]
            done = right + 1
    return picked


def _several_services(operations: Iterable[str]) -> bool:
    """Of "service:operation" names. Stops at the answer: this runs once for every refusal."""
    services: set[str] = set()
    for name in operations:
        services.add(name.split(":", 1)[0])
        if len(services) >= _PROBED_SERVICES:
            return True
    return False


def _guessed(events: list) -> tuple[dict, dict]:
    """Sign-ins that worked after many that did not: account -> the events, and account -> [(time, address)]."""
    by_account: dict[str, list] = {}
    by_address: dict[str, list] = {}
    known: dict[tuple[str, str], float] = {}  # (account, address) -> first time it ever got in from there
    for pair in events:
        event = pair[1]
        if event.action == "signin" and event.outcome == "failure":
            if event.principal_id != "unknown":
                by_account.setdefault(event.principal_id, []).append(pair)
            if event.source:
                by_address.setdefault(event.source, []).append(pair)
    times = {id(group): [p[1].timestamp for p in group] for d in (by_account, by_address) for group in d.values()}
    found: dict[str, list] = {}
    when: dict[str, list[tuple[float, str]]] = {}
    for pair in events:
        event = pair[1]
        if event.action not in ("signin", "key_signin") or event.outcome != "success":
            continue
        account, at = event.principal_id, event.timestamp
        # A key cannot be guessed, but it does show that the account is at home at this address.
        if event.action == "signin":
            failed: Optional[tuple[list, int, int]] = None  # (failures, from, to)
            for group in (by_account.get(account), by_address.get(event.source)):
                if group is None:
                    continue
                low = bisect_left(times[id(group)], at - _GUESS_SECONDS)
                high = bisect_right(times[id(group)], at)
                usual = known.get((account, event.source), at) < (times[id(group)][low] if high > low else at)
                if high - low >= RULES["guessed_password"].threshold and not usual:
                    if failed is None or high - low > failed[2] - failed[1]:
                        failed = (group, low, high)
            if failed:
                if account not in found:  # evidence from the first time is enough; copying it each time is not
                    group, low, high = failed
                    found[account] = [*group[low:high], pair]
                when.setdefault(account, []).append((at, event.source))
        known.setdefault((account, event.source), at)
    return found, when


def _account_detection(rule_id: str, account: str, events: list, count: Optional[int] = None) -> Detection:
    times = tuple(sorted(event.timestamp for _, event in events))
    names = {" ".join(filter(None, (event.name, "" if event.action == "secret_read" else event.target)))
             for _, event in events}
    # Sign-in evidence ends with the success, so that is the one whose first step is given.
    step = _FIRST_STEP.get(events[-1][1].provider, "change its credentials")
    return Detection(
        RULES[rule_id], "account", account, len(events) if count is None else count, times, times[0], times[-1],
        names=tuple(sorted(filter(None, names))[:8]),
        environments=tuple(sorted({env for env, _ in events} - {""})),
        hold=f"Marshal has no access to your accounts or servers. First step if this was not you: {step}",
        sources=tuple(sorted({event.source for _, event in events} - {""})[:5]),
    )


def _detect_accounts(logged: list[tuple[str, LogEvent]], terraform_accounts: Iterable[str]) -> list[Detection]:
    """The rules for exported logs. Everything is per account; none of it is ever contained."""
    seen: set[tuple[str, str]] = set()
    events = []
    for env, event in sorted(logged, key=lambda pair: pair[1].timestamp):
        # One event is often delivered to several regions, trails or files.
        if event.event_id:
            if (event.provider, event.event_id) in seen:
                continue
            seen.add((event.provider, event.event_id))
        events.append((env, event))

    terraform = tuple(account.rstrip("/").casefold() for account in terraform_accounts)

    def by_hand(event: LogEvent) -> bool:
        account = event.principal_id.casefold()
        return (bool(terraform) and event.provider in _CLOUDS and event.outcome == "success" and not event.automatic
                and not any(account == own or account.startswith(own + "/") for own in terraform))

    guessed, suspicious = _guessed(events)
    times_of = {account: [at for at, _ in hits] for account, hits in suspicious.items()}
    from_address: dict[str, list[float]] = {}
    for hits in suspicious.values():
        for at, address in hits:
            if address:
                from_address.setdefault(address, []).append(at)
    for times in from_address.values():
        times.sort()

    def after_guess(event: LogEvent) -> bool:
        for times in (times_of.get(event.principal_id, []), from_address.get(event.source, [])):
            before = bisect_right(times, event.timestamp)
            if before and event.timestamp - times[before - 1] <= _AFTER_GUESS_SECONDS:
                return True
        return False

    by_rule: dict[tuple[str, str], list] = {}  # (rule, account) -> events
    for pair in events:
        event = pair[1]
        action, account = event.action, event.principal_id
        rules = []
        if event.root and event.outcome == "success":
            rules.append("root_used")
        if action == "logging_off":
            rules.append("logging_off")
        elif action == "public":
            rules.append("made_public")
        elif action in ("admin", "key_for_other", "grant"):
            if after_guess(event):
                rules.append("access_after_guessed_password")
            elif action != "grant":
                rules.append("admin_granted")
        elif action in ("denied", "secret_read", "delete") and not event.automatic:
            rules.append(action)
        if action in _CHANGES and by_hand(event):
            rules.append("changed_outside_terraform")
        for rule in rules:
            by_rule.setdefault((rule, account), []).append(pair)

    found = [
        _account_detection("guessed_password", account, hits, count=len(hits) - 1)
        for account, hits in guessed.items()
    ]
    for (rule_id, account), hits in by_rule.items():
        count = None
        if rule_id == "denied":
            rule_id = "stolen_key_probing"
            needed = RULES[rule_id].threshold
            hits = _burst([p for p in hits if not p[1].console], lambda e: e.name,
                          lambda held: len(held) >= needed and _several_services(held))
            count = len({p[1].name for p in hits})
        elif rule_id in ("secret_read", "delete"):
            rule_id = "mass_secret_read" if rule_id == "secret_read" else "mass_deletion"
            needed = RULES[rule_id].threshold

            def item(event: LogEvent) -> str:
                return event.target or event.event_id

            hits = _burst(hits, item, lambda held: len(held) >= needed)
            count = len({item(p[1]) for p in hits})
        if hits:
            found.append(_account_detection(rule_id, account, hits, count))
    return found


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
        elif {f"agent:{i}" for n in (name, detection.subject) for i in (n, _group(n))} & never:
            reason = "on the never-contain list"
        elif any(item.startswith(f"agent:{n}/") for item in never for n in (name, detection.subject)):
            reason = "a conversation of it is on the never-contain list, and stopping the agent would stop that too"
        elif {name, _group(name)} & stopped or quarantine.lookup("agent", list({name, _group(name)})) is not None:
            reason = "already quarantined"
        elif (cut := _released_at(released, name)) is not None and sum(
                t > cut + detection.clock_skew for t in detection.times
        ) < detection.rule.threshold:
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


def _released_at(released: dict, name: str) -> Optional[float]:
    """When a person last released this id, its agent or one of its conversations."""
    return max((at for (kind, other), at in released.items()
                if kind == "agent" and (other in (name, _group(name)) or other.startswith(name + "/"))), default=None)


def _release_command(quarantine_path: str, name: str) -> str:
    return (f"python -m marshal_ai.cli quarantine release {shlex.quote(str(quarantine_path))} agent "
            f"{shlex.quote(name)} --as <your-name> --reason <why-it-is-safe>")


def _key(detection: Detection) -> tuple:
    return (detection.rule.id, detection.subject, detection.environments)


def _spread(detection: Detection) -> str:
    ids = detection.conversations
    if not ids:
        return ""
    more = f" and {len(ids) - 3} more" if len(ids) > 3 else ""
    return f"Across {len(ids)} conversation(s) of this agent: {', '.join(ids[:3])}{more}."


def _where(detection: Detection) -> str:
    if not detection.environments:
        return ""
    where = f"Seen in: {', '.join(detection.environments)}."
    if len(detection.environments) > 1 and detection.subject_kind == "agent":
        where += " Combined because the principal id is the same; confirm it is the same agent."
    return where


def _vendor_lines(d: Detection) -> list[str]:
    return list(filter(None, [
        f"Resource: {d.names[0]}.",
        f"Severity it gave: {d.vendor_severity or 'none'}. Last seen {_clock(d.last_seen)}.",
        _where(d),
        d.rule.why and f"It says: {d.rule.why}",
        d.rule.what_to_do and f"It advises: {d.rule.what_to_do}",
    ]))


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
        if d.subject_kind == "finding":
            if d.rule.severity in ("high", "critical"):  # the rest would bury these
                alerts.append(Alert(
                    key=f"defend:finding:vendor_alert:{d.subject}", severity="critical",
                    title=f"{d.vendor} says: {d.rule.title}", source="defend",
                    detail=" ".join(["The vendor's alert, not checked by Marshal.", *_vendor_lines(d)]),
                ))
            continue
        action = did.get(_key(d))
        if d.subject_kind == "account":
            outcome = f"{d.hold}."
        elif action is None:
            outcome = "Nothing was stopped."
        elif action.status == "not_contained":
            outcome = f"Not stopped: {action.reason}."
        elif action.status == "contained":
            outcome = f"Stopped, for processes that check {quarantine_path}."
        else:
            outcome = "Would be stopped (dry run)."
        # An environment-local MCP server name can repeat, so its alert key carries the environment.
        subject = d.subject if d.subject_kind in ("agent", "account") else "/".join((*d.environments, d.subject))
        seen = "" if d.subject_kind != "account" else " ".join(filter(None, (
            f"Actions: {', '.join(d.names)}." if d.names else "",
            f"From: {', '.join(d.sources)}." if d.sources else "",
        )))
        alerts.append(Alert(
            key=f"defend:{d.subject_kind}:{d.rule.id}:{subject}",
            severity="critical" if d.rule.severity in ("high", "critical") else "warning",
            title=f"{d.subject_kind} {d.subject} {d.rule.title}",
            detail=" ".join(filter(None, [
                f"{d.count} event(s).", seen, _spread(d), _where(d), d.rule.why, f"What to do: {d.rule.what_to_do}",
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
    read, not_checked = getattr(detections, "read", ()), getattr(detections, "not_checked", None)
    detections, actions = list(detections), list(actions)
    covered = []
    if read:
        covered += ["What was read:", *(f"  - {line}" for line in read), ""]
    if not_checked is None:
        covered += ["What was NOT checked is not known for this list; pass the result of detect() as it is.", ""]
    elif not_checked:
        covered += ["What was NOT checked:", *(f"  - {line}" for line in not_checked), ""]
    if not detections:
        nothing = ("Nothing suspicious found." if read or not_checked is None
                   else "Nothing suspicious found, but nothing was read.")
        return "\n".join([nothing, "", *covered])
    did = {_key(a.detection): a for a in actions}
    own = [d for d in detections if d.subject_kind != "finding"]
    lines = [f"{len(own)} finding(s).", ""] if own else []
    for d in own:
        tag = f"{d.rule.id}, OWASP {d.rule.owasp}" if d.rule.owasp else d.rule.id
        lines += [
            f"[{d.rule.severity.upper()}] {d.subject_kind} {d.subject} {d.rule.title}  ({tag})",
            f"  Seen: {d.count} event(s), {_clock(d.first_seen)} to {_clock(d.last_seen)}",
        ]
        if d.conversations:
            lines.append(f"  {_spread(d)}")
        if d.environments:
            lines.append(f"  {_where(d)}")
        if d.names:
            lines.append(f"  {'Actions' if d.subject_kind == 'account' else 'Tools'}: {', '.join(d.names)}")
        if d.sources:
            lines.append(f"  From: {', '.join(d.sources)}")
        if d.run_ids:
            lines.append(f"  Runs: {', '.join(d.run_ids)}")
        lines += [
            f"  Why it matters: {d.rule.why}",
            f"  What to do: {d.rule.what_to_do}",
            f"  False alarm if: {d.rule.false_alarm}",
        ]
        action = did.get(_key(d))
        if d.subject_kind == "account":
            lines.append(f"  Not stopped: {d.hold}")
        elif action is None:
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
    environments = sorted({env for d in own for env in d.environments})
    if environments and any(a.status == "contained" for a in actions):
        lines += [
            f"Quarantine was written to {quarantine_path} only. Agents are stopped where their policies open that",
            "file. Marshal cannot tell which environments do: confirm it for each of "
            f"{', '.join(environments)}, and",
            "quarantine the agent in any other store yourself.",
            "",
        ]
    raised = [d for d in detections if d.subject_kind == "finding"]
    shown = [d for d in raised if d.rule.severity in ("high", "critical")]
    if shown:
        lines += [f"{len(shown)} critical or high alert(s) from your cloud's own security tools. The severity and "
                  "text are theirs; Marshal has not checked them.", ""]
        for d in shown:
            lines += [f"[{d.rule.severity.upper()}] {d.vendor}: {d.rule.title}",
                      *(f"  {line}" for line in _vendor_lines(d)), ""]
    elif raised and not own:
        lines += ["Nothing critical or high.", ""]
    rest = Counter((d.vendor, d.vendor_severity or "no severity given")
                   for d in raised if d.rule.severity not in ("high", "critical"))
    if rest:
        lines += ["Open alerts below high, counted and not shown:"]
        lines += [f"  {vendor}: {count} x {severity}" for (vendor, severity), count in sorted(rest.items())]
        lines += [""]
    return "\n".join(lines + covered)
