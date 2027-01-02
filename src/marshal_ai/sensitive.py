"""Deterministic, content-based sensitive-data detection.

This is a different question from the one the other three surfaces answer.
`RetrievalGuard`/`ToolGuard`/`ModelGuard` all decide "is this allowed" —
access control, ACL-driven. None of them ask "does the literal content
contain a secret, regardless of who's allowed to see it." A principal can
be fully entitled to a document and it can still contain a credential that
should never have been embedded in the first place; a model can leak one
in its own completion without any ACL being violated at all. That gap is
what this module closes — it plugs into all three existing surfaces plus
`marshal_ai.integrations`, rather than being a fourth competing guard.

Detection is regex-based, on purpose — see "who governs the governor" in
ideas.md. Using an LLM to judge whether content is sensitive would mean
paying for and trusting another model call on every document, tool
argument, prompt, and completion — and a document engineered to smuggle a
prompt injection could plausibly talk an LLM judge out of flagging itself,
the same way it could talk an LLM judge into approving a malicious tool
call. A regex either matches or it doesn't; no call, no cost, no attack
surface of its own. The tradeoff, stated plainly: regexes are heuristics,
not ground truth — PHONE_US and CREDIT_CARD in particular will both miss
real instances and flag look-alikes. Tune `detectors=` per deployment
rather than trusting the defaults blindly for anything compliance-critical.

Findings are recorded as *detector name and count only* — never the
matched text itself, the same discipline `ToolCallEntry` already applies
to redacted arguments. The audit trail that exists to catch a leaked
secret must never become a second copy of it.
"""

from __future__ import annotations

import copy
import re
import time
import unicodedata
from dataclasses import asdict, dataclass, field, fields, is_dataclass, replace
from typing import TYPE_CHECKING, Any, Iterable, Literal, Mapping, Optional, Union

from marshal_ai._runctx import current_parent_run_id, current_run_id
from marshal_ai.audit import AuditSink, register_entry_type
from marshal_ai.policy import Policy, PolicyWrapper, Principal
from marshal_ai.tools import (
    ToolCallRequest,
    ToolDecision,
    ToolPolicy,
    ToolPolicyWrapper,
    ToolResultBlocked,
)

if TYPE_CHECKING:
    from marshal_ai.retrieval import Document


@dataclass(frozen=True)
class Detector:
    """One named pattern. `pattern` must not use capturing groups —
    `findall`/`subn` are used directly against it, and a capturing group
    would change what they return."""

    name: str
    pattern: "re.Pattern[str]"


def _detector(name: str, pattern: str, flags: int = 0) -> Detector:
    return Detector(name=name, pattern=re.compile(pattern, flags))


# Every pattern below must stay linear-time on adversarial input — this
# code runs over attacker-controlled text (prompts, tool arguments,
# retrieved documents) on the request path, so a catastrophically
# backtracking pattern is a denial-of-service. Possessive quantifiers
# (`++`, `{2,}+`, Python 3.11+) and start-boundary lookbehinds keep each
# match attempt from re-scanning text it already rejected;
# tests/test_sensitive.py times every detector on adversarial input.
DEFAULT_DETECTORS: list[Detector] = [
    # The lookbehind stops a match from starting mid-run, which is what
    # made the pre-v0.13 pattern quadratic on long text with no "@".
    _detector(
        "EMAIL",
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]++@(?:[A-Za-z0-9-]++\.)++[A-Za-z]{2,}+",
    ),
    _detector("PHONE_US", r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
    _detector("SSN_US", r"\b\d{3}-\d{2}-\d{4}\b"),
    _detector(
        "CREDIT_CARD",
        r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[- ]?\d{4}[- ]?\d{4}[- ]?\d{1,4}\b",
    ),
    _detector("AWS_ACCESS_KEY_ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # OpenAI, Anthropic, Slack, GitHub and Google keys. Bodies that may hold
    # "_" or "-" have their own end rule (a minimum length, or "no more key
    # characters follow"): a trailing \b would miss a key ending in "-".
    # New GitHub `ghs_` tokens are long and contain a JWT, hence the dots.
    _detector(
        "GENERIC_API_KEY",
        r"\b(?:(?:sk-ant-[A-Za-z0-9\-_]{20,}|sk-[A-Za-z0-9]{20,}|gh[pour]_[A-Za-z0-9]{36}|"
        r"xox[baprs]-[A-Za-z0-9-]{10,})\b|"
        r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}+|"
        r"ghs_[A-Za-z0-9._-]{36,}+|"
        r"github_pat_[A-Za-z0-9_]{36,}+|"
        r"AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-]))",
    ),
    _detector("JWT", r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    _detector("PRIVATE_KEY_BLOCK", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    # Unicode "tag" characters (U+E0000–U+E007F) render as nothing at all
    # but are read by models — "ASCII smuggling" hides prompt-injection
    # instructions in them. Their only legitimate use is a handful of
    # subdivision flag emoji, so a run of them is worth blocking.
    _detector("UNICODE_TAG_SMUGGLING", "[\U000E0000-\U000E007F]{2,}+"),
]

# Detectors severe enough that finding one is grounds to refuse the call
# outright (tool call, or model prompt before any network call happens),
# not just redact-and-continue. Deliberately narrow: credentials, not PII —
# blocking a document because it contains an email address would make the
# feature useless day one. Widen per deployment via `block_detectors=`.
DEFAULT_BLOCK_DETECTORS: frozenset[str] = frozenset(
    {"PRIVATE_KEY_BLOCK", "AWS_ACCESS_KEY_ID", "GENERIC_API_KEY", "UNICODE_TAG_SMUGGLING"}
)

# Invisible characters that can be spliced into a secret to break a regex
# match without changing how the text looks or how most systems parse it:
# zero-width space/joiners, word joiner, BOM, soft hyphen, bidi controls.
# Unicode tag characters are deliberately *not* stripped — they're
# detected on the raw text by UNICODE_TAG_SMUGGLING above.
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")


def canonicalize(text: str) -> str:
    """The form detectors also run against: invisible characters removed,
    then NFKC-normalized (fullwidth digits/letters become ASCII). Used for
    detection only — never shown to anyone in place of the original."""
    return unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))


@dataclass(frozen=True)
class Finding:
    """How often one detector matched. It never holds the matched text."""

    detector: str
    count: int


class SensitiveDataScanner:
    """Runs a set of detectors over text. `scan` reports what fired without
    touching the text; `redact` replaces every match in place and reports
    the same. Neither ever returns the matched substring itself."""

    def __init__(self, detectors: Optional[Iterable[Detector]] = None) -> None:
        self._detectors = list(detectors) if detectors is not None else list(DEFAULT_DETECTORS)

    def _scan_one(self, text: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for detector in self._detectors:
            matches = detector.pattern.findall(text)
            if matches:
                counts[detector.name] = len(matches)
        return counts

    def scan(self, text: str) -> list[Finding]:
        """Run every detector over both the raw text and its
        `canonicalize()`d form, so a secret split by zero-width characters
        or written in fullwidth digits is still found. Each detector
        reports the higher of its two counts."""
        if not text:
            return []
        counts = self._scan_one(text)
        canonical = canonicalize(text)
        if canonical != text:
            for name, count in self._scan_one(canonical).items():
                counts[name] = max(count, counts.get(name, 0))
        order = [d.name for d in self._detectors]
        return [Finding(name, counts[name]) for name in order if name in counts]

    def _redact_one(self, text: str) -> tuple[str, dict[str, int]]:
        counts: dict[str, int] = {}
        for detector in self._detectors:
            text, count = detector.pattern.subn(f"[REDACTED:{detector.name}]", text)
            if count:
                counts[detector.name] = count
        return text, counts

    def redact(self, text: str) -> tuple[str, list[Finding]]:
        """Replace every match. When the canonical form reveals matches
        the raw text hides, the canonical form is what gets redacted and
        returned — the invisible characters are dropped rather than
        letting an obfuscated secret through unredacted."""
        if not text:
            return text, []
        redacted, counts = self._redact_one(text)
        canonical = canonicalize(text)
        if canonical != text:
            canonical_redacted, canonical_counts = self._redact_one(canonical)
            if any(canonical_counts.get(name, 0) > counts.get(name, 0) for name in canonical_counts):
                redacted, counts = canonical_redacted, {
                    name: max(canonical_counts.get(name, 0), counts.get(name, 0))
                    for name in set(counts) | set(canonical_counts)
                }
        order = [d.name for d in self._detectors]
        return redacted, [Finding(name, counts[name]) for name in order if name in counts]


@dataclass(frozen=True)
class SensitiveDataEntry:
    """A record that content scanning found something — deliberately its
    own entry kind, independent of which surface triggered it, so
    `sink.query(...)` can show every place a credential or PII pattern
    showed up (a retrieved document, a tool argument, a model prompt or
    completion) in one place. `findings` is `["DETECTOR:count", ...]` —
    names and counts only, never matched text."""

    timestamp: float
    principal_id: str
    surface: str  # "retrieval" | "tool_call" | "tool_result" | "model_prompt" | "model_completion"
    location: str  # document id / argument name / resolved model name
    findings: list[str] = field(default_factory=list)
    action: str = "audited_only"  # "redacted" | "blocked" | "audited_only"
    on_behalf_of: list[str] = field(default_factory=list)
    run_id: Optional[str] = field(default_factory=current_run_id)
    parent_run_id: Optional[str] = field(default_factory=current_parent_run_id)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "sensitive_data", **asdict(self)}


register_entry_type("sensitive_data", SensitiveDataEntry)


def write_finding(
    audit_sink: Optional[AuditSink],
    principal: Principal,
    surface: str,
    location: str,
    findings: list[Finding],
    action: str,
) -> None:
    """Shared by every surface's wrapper below, and reusable by
    `marshal_ai.integrations` for the SDK-patch layer, which sees prompt
    and completion text no other surface has access to."""
    if audit_sink is None or not findings:
        return
    audit_sink.write(
        SensitiveDataEntry(
            timestamp=time.time(),
            principal_id=principal.id,
            on_behalf_of=principal.delegation_chain,
            surface=surface,
            location=location,
            findings=[f"{f.detector}:{f.count}" for f in findings],
            action=action,
        )
    )


class SensitiveDataPolicy(PolicyWrapper):
    """Wraps another `Policy`, keeping its allow/deny decision unchanged,
    and additionally scans + redacts document *content* for regex-
    detectable secrets/PII before it's returned — regardless of ACL, since
    "is this principal allowed to see this document" and "should this
    document's literal content have contained this credential" are
    different questions.

    Redact-only, deliberately not block: `Policy.evaluate()` only ever
    sees document metadata, not content (see `Policy` in `policy.py`) —
    there's no clean point in the interface to deny an already-fetched,
    ACL-allowed document just because a substring inside it looks like a
    secret. Use `SensitiveDataToolPolicy` where blocking is meaningful
    (tool arguments are available at decision time, not just metadata).

    Pass the *same* `audit_sink` you give the `RetrievalGuard` so findings
    land in the shared trail rather than nowhere.
    """

    def __init__(
        self,
        base: Policy,
        scanner: Optional[SensitiveDataScanner] = None,
        audit_sink: Optional[AuditSink] = None,
    ) -> None:
        super().__init__(base)
        self._scanner = scanner if scanner is not None else SensitiveDataScanner()
        self._audit_sink = audit_sink

    def redact(self, principal: Principal, document: "Document") -> "Document":
        document = self._base.redact(principal, document)
        redacted_content, findings = self._scanner.redact(document.content)
        if findings:
            write_finding(self._audit_sink, principal, "retrieval", document.id, findings, "redacted")
            document = replace(document, content=redacted_content)
        return document


class SensitiveDataToolPolicy(ToolPolicyWrapper):
    """Wraps another `ToolPolicy`, keeping its allow/deny/require-approval
    decision unchanged *unless* a blocking detector (default:
    `DEFAULT_BLOCK_DETECTORS`) fires in the arguments — that overrides the
    base decision to deny outright, since a raw credential in a tool
    call's arguments is worth stopping for regardless of the tool's
    assigned risk tier. Non-blocking findings (e.g. an email address) are
    redacted from what gets audited/shown to an approver, the same way
    `RedactingToolPolicy` handles named fields — the wrapped tool itself
    always still receives the real, unredacted arguments.

    `scan_results=True` also redacts what the tool returns, before the
    model reads it: every match of any detector (credentials, PII, runs of
    invisible Unicode-tag characters) in strings and UTF-8 bytes nested in
    dicts (keys too), lists, tuples, sets, dataclasses and pydantic models.
    The tool's own object is never mutated; an unchanged result is returned
    as is. A result nested deeper than 64 levels, or containing itself, is
    withheld. In shadow mode the guard returns the original, so the finding
    is recorded as `audited_only`, not `redacted`. Stated limit: any other
    object (a custom class, a generator, a dataframe) is returned unchanged
    and unscanned, as is text encoded inside it (base64, UTF-16, compressed).

    `scan_results="credentials"` redacts only what `block_detectors` names
    (by default credentials and hidden text), for an agent that needs the
    email addresses and phone numbers its tools look up.

    Pass the *same* `audit_sink` you give the `ToolGuard` so findings land
    in the shared trail rather than nowhere.
    """

    def __init__(
        self,
        base: ToolPolicy,
        scanner: Optional[SensitiveDataScanner] = None,
        block_detectors: Iterable[str] = DEFAULT_BLOCK_DETECTORS,
        audit_sink: Optional[AuditSink] = None,
        scan_results: Union[bool, Literal["credentials"]] = False,
    ) -> None:
        if scan_results not in (True, False, "credentials"):
            raise ValueError("scan_results must be True, False or 'credentials'")
        super().__init__(base)
        self._scanner = scanner if scanner is not None else SensitiveDataScanner()
        self._scan_results = scan_results
        self._block_detectors = frozenset(block_detectors)
        self._result_scanner = self._scanner
        if scan_results == "credentials":
            self._result_scanner = SensitiveDataScanner(
                d for d in self._scanner._detectors if d.name in self._block_detectors
            )
        self._audit_sink = audit_sink

    def evaluate(self, request: ToolCallRequest) -> ToolDecision:
        decision = self._base.evaluate(request)
        if decision.outcome == "deny":
            return decision

        blocking: list[Finding] = []
        for value in request.arguments.values():
            if isinstance(value, str):
                blocking.extend(
                    f for f in self._scanner.scan(value) if f.detector in self._block_detectors
                )
        if blocking:
            write_finding(
                self._audit_sink, request.principal, "tool_call", request.tool_name, blocking, "blocked"
            )
            names = ", ".join(sorted({f.detector for f in blocking}))
            return ToolDecision("deny", f"blocked: sensitive data detected ({names})")
        return decision

    def redact_arguments(self, request: ToolCallRequest) -> dict[str, Any]:
        arguments = self._base.redact_arguments(request)
        # Findings from block_detectors already got their own "blocked"
        # entry from evaluate() above (which always runs first — see
        # ToolGuard.call) — excluding them here avoids auditing the same
        # secret twice under two different actions.
        auditable: list[Finding] = []
        for key, value in list(arguments.items()):
            if isinstance(value, str):
                redacted_value, findings = self._scanner.redact(value)
                if findings:
                    arguments[key] = redacted_value
                    auditable.extend(f for f in findings if f.detector not in self._block_detectors)
        if auditable:
            write_finding(
                self._audit_sink, request.principal, "tool_call", request.tool_name, auditable, "redacted"
            )
        return arguments

    def inspect_result(self, request: ToolCallRequest, result: Any) -> Any:
        result = self._base.inspect_result(request, result)
        if not self._scan_results:
            return result
        counts: dict[str, int] = {}
        redacted = _redact_nested(self._result_scanner, request.tool_name, result, counts, {}, 0)
        write_finding(
            self._audit_sink, request.principal, "tool_result", request.tool_name,
            [Finding(name, count) for name, count in counts.items()],
            "audited_only" if request.context.get("shadow") else "redacted",
        )
        return redacted


_MAX_RESULT_DEPTH = 64
_IN_PROGRESS = object()


def _redact_nested(
    scanner: SensitiveDataScanner, tool_name: str, value: Any, counts: dict[str, int], done: dict[int, Any], depth: int
) -> Any:
    """`value` with every match redacted: the very same object when nothing
    matched, a rebuilt copy of only the containers that held a match
    otherwise. `done` maps id -> outcome, so a shared object is walked once
    and a cycle is noticed."""

    def redact_text(text: str) -> str:
        redacted, findings = scanner.redact(text)
        for finding in findings:
            counts[finding.detector] = counts.get(finding.detector, 0) + finding.count
        return redacted if findings else text

    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (bytes, bytearray)):
        # surrogateescape round-trips bytes that aren't UTF-8 unchanged.
        text = bytes(value).decode("utf-8", "surrogateescape")
        redacted = redact_text(text)
        return value if redacted is text else type(value)(redacted.encode("utf-8", "surrogateescape"))

    is_model = hasattr(value, "model_copy") and hasattr(type(value), "model_fields")
    is_record = is_dataclass(value) and not isinstance(value, type)
    if not (is_model or is_record or isinstance(value, (Mapping, list, tuple, set, frozenset))):
        return value
    if id(value) in done:
        if done[id(value)] is _IN_PROGRESS:
            raise ToolResultBlocked(tool_name, "result contains itself and cannot be inspected")
        return done[id(value)]
    if depth >= _MAX_RESULT_DEPTH:
        raise ToolResultBlocked(tool_name, f"result is nested deeper than {_MAX_RESULT_DEPTH} levels")
    done[id(value)] = _IN_PROGRESS

    def walk(item: Any) -> Any:
        return _redact_nested(scanner, tool_name, item, counts, done, depth + 1)

    out: Any = value
    if is_model:
        # Iterating a pydantic model yields its fields and any extras.
        changed = {name: new for name, item in value if (new := walk(item)) is not item}
        if changed:
            out = value.model_copy(update=changed)
    elif is_record:
        items = {f.name: getattr(value, f.name) for f in fields(value) if hasattr(value, f.name)}
        changed = {name: new for name, item in items.items() if (new := walk(item)) is not item}
        if changed:
            out = copy.copy(value)
            for name, new in changed.items():
                object.__setattr__(out, name, new)  # works for frozen dataclasses too
    elif isinstance(value, Mapping):
        pairs = [(key, item, walk(key), walk(item)) for key, item in value.items()]
        if any(new_key is not key or new is not item for key, item, new_key, new in pairs):
            out = {}
            for key, _, new_key, new in pairs:
                # Two secrets used as keys redact to the same text; keep both.
                unique, n = new_key, 1
                while unique in out:
                    n += 1
                    unique = f"{new_key}#{n}"
                out[unique] = new
    else:
        walked = [walk(item) for item in value]
        if any(new is not item for new, item in zip(walked, value)):
            if isinstance(value, tuple):
                out = type(value)(*walked) if hasattr(value, "_make") else tuple(walked)
            elif isinstance(value, (set, frozenset)):
                out = type(value)(walked)
            else:
                out = walked
    done[id(value)] = out
    return out
