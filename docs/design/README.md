# Design overview

How Marshal is built, and why. Each page below records the choices made, what
was rejected, and what it cost.

[← All documentation](../README.md)

## How a decision is made

```
   agent ──► guard ──► policy ──► allow, refuse, or ask a person
               │          │
               │          └─ wrappers: limits, secrets, websites, country, budget
               ▼
          audit trail ──► reports, alerts, attack detection
```

A **guard** stands at one kind of action and is the only thing that runs it:

| Guard | Stands in front of |
|---|---|
| `RetrievalGuard` | Documents an agent reads |
| `ToolGuard` | Tools it uses |
| `ModelGuard` | Models it calls |

A **policy** decides and never acts. Policies wrap one another, and a wrapper
can refuse or ask a person where the one inside allows, never the reverse. All
guards write to one **audit trail**.

Agents reach the guards in three ways: in Python code or through a framework's
own hooks, over HTTP from any language (`serve`), or through a gateway with no
code changes.

## Five choices behind everything

1. **Errors refuse.** A crashed rule, a missing fact or an unreachable store is
   a no.
2. **Rules decide, not another AI.** A model can be talked round by the same
   text that fooled the agent.
3. **No dependencies in the core.** There is less to attack and less to trust.
4. **The trail holds names and counts, never content.** A log full of secrets
   would be worth stealing.
5. **Marshal never holds a cloud key.** It reads files you export.

## In detail

- [How the code is organised](principles.md)
- [Rules and decisions](policies.md)
- [Frameworks, stores and other languages](integrations.md)
- [Audit trail, state and detection](operations.md)
- [What past reviews found](reviews.md)
