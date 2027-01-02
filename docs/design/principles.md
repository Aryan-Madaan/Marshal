# How the code is organised

The rules the code follows, and where it bends them on purpose.

[← Design overview](README.md)

## SOLID

### Single Responsibility

Each surface's *guard* (the thing you construct and call — `RetrievalGuard`/
`ToolGuard`/`ModelGuard`) has exactly one job: evaluate a policy, log the
outcome, and — only if allowed — do the real thing (call the retriever /
tool / nothing, in `ModelGuard`'s case, since it never makes the LLM call
itself). Policy *decision logic* is factored out into separate `Policy`/
`ToolPolicy`/`ModelPolicy` hierarchies so a guard never has to know *how*
a decision gets made, only that it can ask for one.

**Decision point — why `policy.py` is its own file but `tools.py`/
`models.py` bundle guard + policy together.** `Principal` (the "who is
asking" type) is shared across all three surfaces, so it has to live
somewhere all three can import without any of them depending on each
other. `policy.py` is that shared home — and since the retrieval `Policy`
ABC was the first surface built, it rode along in the same file.
`ToolPolicy`/`ModelPolicy`, by contrast, are only ever used by
`tools.py`/`models.py` respectively, so splitting them into their own
files would add file-count without adding reuse. Not a violation — SRP is
about reasons to change, and `ToolPolicy` and `ToolGuard` change for
exactly the same reasons (tool-governance semantics), so keeping them
together is the more honest boundary, not less.

### Open/Closed

The clearest OCP mechanism in the codebase is the audit "kind" registry
(`register_entry_type` / `_ENTRY_TYPES` in `audit.py`): a brand new event
type — `ToolCallEntry`, `ModelCallEntry`, `ModelUsageEntry`, and now
`SensitiveDataEntry` — can join the shared audit trail by registering
itself at import time. `audit.py` was never modified to learn about any
of them; it was written once, closed for modification, open for exactly
this kind of extension. Same story for `Policy`/`ToolPolicy`/`ModelPolicy`:
a user backs access control with Postgres, OPA, or a hand-rolled rule
table by subclassing, never by editing Marshal's code.

**Audit finding (fixed): the registry's OCP promise had a gap.**
`AuditSink.query(denied_only=True)` and `marshal_ai.cli`'s row-flagging
both used a hand-written duck-typed check for "was this a denial" that
only recognized two shapes (`denied_ids`, or `outcome in
("deny","declined")`). `SensitiveDataEntry` uses neither — it has
`action == "blocked"` instead, since "blocked" isn't quite the same
concept as "denied" for every consumer (a redacted finding is neither
allowed nor denied). Before the fix, a model prompt blocked by
`marshal_ai.integrations`' scanner (which writes *only* a
`SensitiveDataEntry` — `ModelGuard.resolve()` is never reached, so there's
no `ModelCallEntry` either) would silently disappear from
`denied_only=True` and from the CLI's `!` flag column — a real denial,
invisible in the one place built to answer "what got blocked." Fixed by
extending the duck-type check to a third shape (see "Audit findings"
below for the full writeup, including the DRY fix that came with it).

### Liskov Substitution

Every `Policy`/`ToolPolicy`/`ModelPolicy` subclass returns the same
decision shape its base class promises (`PolicyDecision`/`ToolDecision`/
`ModelDecision`), and every guard only ever calls the abstract interface
— never `isinstance`-checks for a specific subclass to special-case
behavior. `SensitiveDataPolicy`/`SensitiveDataToolPolicy` (the wrappers
added for content scanning) both hold this precisely: `evaluate()` still
returns a `PolicyDecision`/`ToolDecision`, `redact()`/`redact_arguments()`
still return the same shapes their base classes return. Any of them can
replace their base class or one another with zero caller-side changes —
that's the entire mechanism `RedactingPolicy`, `BudgetPolicy`, and
`SensitiveDataPolicy` all lean on: wrap a base, preserve its contract
exactly, add one behavior.

### Interface Segregation

`Policy`/`ToolPolicy`/`ModelPolicy` each expose one abstract method
(`evaluate`/`evaluate`/`resolve`) and give every other method a working
default — a policy author who only cares about allow/deny never has to
implement `redact()`, `to_filter()`, `fallback_chain()`, or
`record_usage()` just to satisfy the ABC. This is the main reason adding
a new policy (including the `SensitiveData*` ones) is a small diff instead
of a large one.

**Deliberate tradeoff, not fixed:** `AuditSink` has one interface with
`write()` abstract and `all_entries()`/`tail()`/`query()` given permissive
defaults (`NotImplementedError`) rather than being split into a minimal
write-only ABC and a separate queryable-sink ABC. `OpenTelemetryAuditSink`
is forced to "inherit" three methods it structurally can't support (spans
live in the tracing backend, not in this process). A stricter ISP reading
would split these into two ABCs so a type checker could tell you
up front whether a given sink supports reads. Kept as one ABC on purpose:
the split would ripple through every guard's type hints for a benefit
that's already covered by tests (`test_reads_are_not_supported_since_...`)
and a clear docstring/README callout. Revisit if a second write-only sink
shows up and the asymmetry starts costing more than one paragraph of
documentation.

### Dependency Inversion

Every guard depends on an abstraction (`Policy`/`ToolPolicy`/`ModelPolicy`/
`AuditSink`), never a concrete implementation — concrete policies and
sinks are constructor-injected, which is what makes "swap in your own
Postgres-backed policy" a documented, tested capability rather than a
hypothetical one. `marshal_ai.integrations` depends on the `ModelGuard`
*façade*, not on `ModelPolicy` directly — which is correct, not a
violation, because `ModelGuard` is itself the abstraction boundary the
SDK-patch layer is meant to sit behind; reaching past it to a raw
`ModelPolicy` would mean re-implementing audit-writing and
`ModelCallDenied`-raising in the integration layer too.

## Patterns in use

- **Self-registering discriminator** (`register_entry_type`) for the
  shared audit trail — new event kinds opt in without touching `audit.py`.
  v0.13 adds `flow_label`, `egress`, `mcp_tool_definition` and `incident`
  the same way.
  `marshal_ai.config.register_builder` reuses the same shape for loadable
  policy types.
- **Strategy via constructor injection** — every `*Policy` base class is
  the strategy interface; `RedactingPolicy`/`BudgetPolicy`/
  `SensitiveDataPolicy` are all "wrap a strategy, add one behavior,
  delegate the rest" decorators over it.
- **Duck typing over inheritance for cross-cutting queries** —
  `AuditSink.query(denied_only=True)` and `marshal_ai.cli`'s row flag both
  ask "does this object look like a denial" via `getattr(...)`, not via
  an `isinstance` chain — a new entry type participates by shape, not by
  registration.

## Deliberate tradeoffs

- **Frozen dataclasses with mutable list/dict fields** (`AuditEntry.
  denied_ids`, `SensitiveDataEntry.findings`, etc.) — `frozen=True`
  prevents reassigning a field after construction but doesn't deep-freeze
  its contents; a caller could still mutate the list in place. Pre-existing
  in every entry type, not introduced by that review. A fully immutable
  version would use tuples, at the cost of ergonomics for ordinary list
  operations and for `dataclasses.asdict()`-based JSON serialization.
  Not worth changing four existing types for a theoretical mutation no
  code in the project actually performs.
- **`AuditSink` as one ABC instead of a read/write split** — see
  "Interface Segregation" above.
- **`tools.py`/`models.py` bundle policy + guard + entry type in one
  file each** — see "Single Responsibility" above.

## Extension points

- **Wrapper base classes, not mixins or metaclasses.** A wrapper is the
  decorator pattern: same interface as what it wraps, pass-through by
  default. An explicit base class makes the pass-through a guarantee
  instead of a convention, and type-checks the wrapped object.
- **Registration functions where the library dispatched on a fixed
  table** (config types, entry types, incident signals, trip markers),
  and plain callables or protocols where one function is the whole
  contract (scorers, notifiers, red-team scenarios). No plugin
  framework, entry-point discovery or abstract factory: nothing here
  needed one.
- **Registered classifiers run after the built-ins and can't break
  them.** A classifier that raises is skipped for that entry.
- **Packages split by responsibility, re-exported from the old path.**
  `marshal_ai.tools.base` is what a policy author imports; the guard and
  its audit entries live apart from the policies they enforce.
