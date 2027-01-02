from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Iterable, Literal, Optional

if TYPE_CHECKING:
    from marshal_ai.retrieval import Document


# Shared by RetrievalGuard/ToolGuard/ModelGuard, so it lives here next to
# Principal — the one home all three surfaces already import from without
# depending on one another (see DESIGN_DECISIONS.md's "why policy.py is
# its own file" note). "enforce" (the default) is today's only behavior:
# a denial/redaction/approval-requirement actually happens. "shadow"
# computes and audits the identical decision but never acts on it — the
# low-friction adoption path: watch what governance *would* do in
# production before switching anything on for real.
GuardMode = Literal["enforce", "shadow"]


@dataclass(frozen=True)
class Principal:
    """Whoever is making the call. `attributes` is a flat set of strings —
    roles, departments, clearance levels, whatever your policy matches
    against (e.g. {"role:hr", "dept:finance"}).

    `on_behalf_of` — the principal this one is acting for, when an agent
    acts for a user: `Principal("support-bot", on_behalf_of=Principal("alice"))`.
    `id` is always the *actor* (who is actually making the call); the
    subject (whose authority it's exercising) is the far end of the
    `on_behalf_of` chain. This is RFC 8693's actor/subject split, and
    nests for multi-hop delegation (an agent calling a sub-agent for a
    user). Every audit entry records the chain (`on_behalf_of` ids,
    nearest first) next to `principal_id`, so "what was done for alice"
    is answerable even when alice never called anything herself. Wrap a
    retrieval policy in `DelegatedPolicy` to also *enforce* that the actor
    can never see more than the subject it's acting for.
    """

    id: str
    attributes: frozenset[str] = field(default_factory=frozenset)
    on_behalf_of: Optional["Principal"] = None

    def __post_init__(self) -> None:
        # Accept a plain list/set/tuple and normalize it, since callers
        # shouldn't have to know frozenset is the internal representation.
        object.__setattr__(self, "attributes", frozenset(self.attributes))

    @property
    def delegation_chain(self) -> list[str]:
        """Ids of every principal this one is acting on behalf of, nearest
        first — `[]` when acting as itself."""
        chain: list[str] = []
        current = self.on_behalf_of
        while current is not None:
            chain.append(current.id)
            current = current.on_behalf_of
        return chain

    @property
    def subject(self) -> "Principal":
        """Whose authority this call ultimately exercises — the far end of
        the `on_behalf_of` chain, or this principal itself."""
        current = self
        while current.on_behalf_of is not None:
            current = current.on_behalf_of
        return current

    def acting_for(self, subject: "Principal") -> "Principal":
        """A copy of this principal acting on behalf of `subject`."""
        return replace(self, on_behalf_of=subject)

    def hops(self) -> list["Principal"]:
        """This principal and every principal it acts for, actor first,
        each with its own `on_behalf_of` cleared — what `DelegatedPolicy`
        evaluates one at a time."""
        result: list[Principal] = []
        current: Optional[Principal] = self
        while current is not None:
            result.append(replace(current, on_behalf_of=None))
            current = current.on_behalf_of
        return result


@dataclass(frozen=True)
class PolicyDecision:
    """What a retrieval `Policy` answers about one document."""

    allowed: bool
    reason: str


class Policy(ABC):
    """Decides whether a principal may see a given document. Implement
    this to back access control with your own system (an IAM lookup, a DB
    query, an OPA call) instead of the metadata-matching default."""

    @abstractmethod
    def evaluate(self, principal: Principal, metadata: dict[str, Any]) -> PolicyDecision: ...

    def redact(self, principal: Principal, document: "Document") -> "Document":
        """Called on every document the principal is *allowed* to see,
        before it's returned. Default: return it unchanged. Override (or
        wrap with `RedactingPolicy`) to strip specific fields — e.g. a
        principal can see that a document exists without seeing every
        field in it.
        """
        return document

    def to_filter(self, principal: Principal) -> Optional[dict[str, Any]]:
        """Optionally express this policy's access rule as a native
        filter the underlying store can push down into the query itself
        (e.g. a Chroma/Pinecone/pgvector `where` clause), instead of
        RetrievalGuard fetching everything and filtering after the fact.

        Return None (the default) if this policy has no native
        representation — RetrievalGuard falls back to post-filtering, which
        always works but fetches candidates the principal may not end up
        being allowed to see.
        """
        return None


class PolicyWrapper(Policy):
    """Base class for a policy that adds behaviour on top of another one
    (the decorator pattern every built-in wrapper uses). Every method
    passes through to `base` unchanged; override only what you change,
    and call `self.base` (or `super()`) for the rest:

        class BusinessHoursPolicy(PolicyWrapper):
            def evaluate(self, principal, metadata):
                if not 9 <= datetime.now().hour < 18:
                    return PolicyDecision(False, "outside business hours")
                return super().evaluate(principal, metadata)

    Wrappers stay monotonic by convention: a wrapper may deny what the
    base allows, never allow what the base denies."""

    def __init__(self, base: Policy) -> None:
        if not isinstance(base, Policy):
            raise TypeError(f"base must be a Policy, got {type(base).__name__}")
        self._base = base

    @property
    def base(self) -> Policy:
        return self._base

    def evaluate(self, principal: Principal, metadata: dict[str, Any]) -> PolicyDecision:
        return self._base.evaluate(principal, metadata)

    def redact(self, principal: Principal, document: "Document") -> "Document":
        return self._base.redact(principal, document)

    def to_filter(self, principal: Principal) -> Optional[dict[str, Any]]:
        return self._base.to_filter(principal)


class AttributePolicy(Policy):
    """Default policy: allow or deny based on an ACL list in document
    metadata.

    Convention: ``metadata["acl"]`` is a list of attribute strings. A
    document is visible to a principal if the two sets overlap. Documents
    with no ACL key fall back to `default`:

    - "allow" (the default) — wrapping an existing, unannotated retriever
      doesn't silently break it. Access control only starts biting once you
      annotate documents with an ACL.
    - "deny" — fail closed. Use once your index is actually annotated and
      you want anything unlabeled treated as sensitive by default.
    """

    def __init__(self, default: str = "allow", acl_field: str = "acl") -> None:
        if default not in ("allow", "deny"):
            raise ValueError('default must be "allow" or "deny"')
        self._default_allow = default == "allow"
        self._acl_field = acl_field

    def evaluate(self, principal: Principal, metadata: dict[str, Any]) -> PolicyDecision:
        acl = metadata.get(self._acl_field)
        if acl is None:
            if self._default_allow:
                return PolicyDecision(True, "no ACL on document, default allow")
            return PolicyDecision(False, "no ACL on document, default deny")

        # Guard against the common mistake of passing a bare string (e.g.
        # metadata={"acl": "role:hr"}) — str is Iterable too, and without
        # this check we'd silently treat it as a set of characters.
        if isinstance(acl, (str, bytes)):
            acl_set = frozenset({acl})
        elif isinstance(acl, Iterable):
            acl_set = frozenset(acl)
        else:
            acl_set = frozenset()
        if acl_set & principal.attributes:
            return PolicyDecision(True, "principal attribute matched document ACL")
        return PolicyDecision(
            False,
            f"no overlap between principal attributes and document ACL {sorted(acl_set)}",
        )


class AllowAll(Policy):
    """No enforcement — useful when you only want the audit trail for now
    and plan to turn on real access control once documents are annotated."""

    def evaluate(self, principal: Principal, metadata: dict[str, Any]) -> PolicyDecision:
        return PolicyDecision(True, "AllowAll policy")


class GroupPolicy(Policy):
    """Like AttributePolicy, but backed by a single scalar metadata field
    (e.g. ``metadata["team"] = "hr"``) instead of a list.

    The tradeoff for the narrower model: most vector stores (Chroma,
    pgvector, Pinecone) only support filtering on scalar metadata fields,
    not "does this list field contain any of N values" — so GroupPolicy
    can express itself as a real pushdown filter via `to_filter`, while
    the more flexible list-based AttributePolicy can only ever
    post-filter. Use GroupPolicy when you want the vector store itself to
    do the filtering (fewer wasted fetches, no data leaving the store for
    documents nobody's allowed to see).
    """

    def __init__(self, default: str = "allow", group_field: str = "group") -> None:
        if default not in ("allow", "deny"):
            raise ValueError('default must be "allow" or "deny"')
        self._default_allow = default == "allow"
        self._group_field = group_field

    def evaluate(self, principal: Principal, metadata: dict[str, Any]) -> PolicyDecision:
        group = metadata.get(self._group_field)
        if group is None:
            if self._default_allow:
                return PolicyDecision(True, "no group on document, default allow")
            return PolicyDecision(False, "no group on document, default deny")

        if group in principal.attributes:
            return PolicyDecision(True, f"principal has matching group {group!r}")
        return PolicyDecision(False, f"principal lacks group {group!r}")

    def to_filter(self, principal: Principal) -> Optional[dict[str, Any]]:
        if not principal.attributes:
            # No groups at all: only documents with no group field (which
            # fall back to `default`) could ever match for this principal.
            # There's no clean scalar-filter way to express "field is
            # absent" portably, so let RetrievalGuard fall back to post-filtering.
            return None
        return {self._group_field: {"$in": sorted(principal.attributes)}}


class DelegatedPolicy(PolicyWrapper):
    """Wraps another `Policy` so a principal acting `on_behalf_of` someone
    else only sees a document if *every* hop in the chain is allowed to —
    the actor and each subject it's acting for. Closes the confused-deputy
    gap: a support agent with broad access, acting for a customer, can't
    retrieve a document that customer couldn't retrieve themselves (and a
    user can't borrow an agent's broader access by routing a request
    through it). A principal with no `on_behalf_of` is evaluated exactly
    as the base policy would.

    Redaction composes the same way: every hop's `redact()` is applied in
    turn, so the result is hidden from whichever hop is most restricted.
    Pushdown filtering is skipped (`to_filter` returns None) for a
    delegated principal, since two per-hop filters can't be AND-ed
    portably across stores — `RetrievalGuard` post-filters instead, which
    is always correct.
    """

    def __init__(self, base: Policy) -> None:
        super().__init__(base)

    def evaluate(self, principal: Principal, metadata: dict[str, Any]) -> PolicyDecision:
        if principal.on_behalf_of is None:
            return self._base.evaluate(principal, metadata)
        hops = principal.hops()
        for hop in hops:
            decision = self._base.evaluate(hop, metadata)
            if not decision.allowed:
                return PolicyDecision(
                    False, f"denied for {hop.id!r} in delegation chain: {decision.reason}"
                )
        return PolicyDecision(True, f"allowed for every hop in delegation chain {[h.id for h in hops]}")

    def to_filter(self, principal: Principal) -> Optional[dict[str, Any]]:
        if principal.on_behalf_of is not None:
            return None
        return self._base.to_filter(principal)

    def redact(self, principal: Principal, document: "Document") -> "Document":
        for hop in principal.hops():
            document = self._base.redact(hop, document)
        return document


@dataclass(frozen=True)
class FieldRedaction:
    """A rule for RedactingPolicy: hide `field` unless the principal has
    `requires_attribute`. `field` is either "content" or a metadata key."""

    field: str
    requires_attribute: str
    replacement: str = "[REDACTED]"


class RedactingPolicy(PolicyWrapper):
    """Wraps another policy, keeping its allow/deny decision unchanged,
    and additionally strips specific fields from documents the principal
    doesn't fully clear — e.g. everyone with `role:employee` can see a
    document exists, but only `role:hr` sees its content.
    """

    def __init__(self, base: Policy, rules: Iterable[FieldRedaction]) -> None:
        super().__init__(base)
        self._rules = list(rules)

    def redact(self, principal: Principal, document: "Document") -> "Document":
        document = self._base.redact(principal, document)
        content = document.content
        metadata = dict(document.metadata)

        for rule in self._rules:
            if rule.requires_attribute in principal.attributes:
                continue
            if rule.field == "content":
                content = rule.replacement
            elif rule.field in metadata:
                metadata[rule.field] = rule.replacement

        return replace(document, content=content, metadata=metadata)
