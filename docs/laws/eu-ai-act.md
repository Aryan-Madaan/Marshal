# EU AI Act

Checked on 2027-01-02. For people who are not lawyers. It is not legal advice.
Marshal does not classify your system, does not assess conformity, and using it
does not make anything compliant. It records what you declare and holds your
agents to it. See the [index of laws](README.md).

Sources: [Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng)
as amended by [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng),
read in the consolidated text of 27 July 2026.

## Who it applies to

- **Providers**: whoever develops an AI system or model, or has one developed,
  and puts it on the EU market or into service under their own name, wherever
  they are (Art. 2(1), 3(3)). If you build your own agent and run it under your
  name, you are probably one.
- **Deployers**: whoever uses an AI system under their own authority, if they
  are in the EU, or if the system's output is used in the EU (Art. 2(1), 3(4)).
- Also importers, distributors, product makers and authorised representatives.
- Not: military, defence and national security; research only; personal,
  non-professional use by an individual (Art. 2(3), (6), (10)). Open-source
  systems are outside it unless high-risk, prohibited or covered by Art. 50
  (Art. 2(12)). The GDPR applies alongside (Art. 2(7)).

**A deployer can become the provider** of a high-risk system, with all its
duties, by putting their own name on it, changing it substantially, or changing
its purpose so that it becomes high-risk (Art. 25(1)). Giving a general chat
system the job of screening job applicants is an example of the last.

## What applies when

| What | Applies from |
|---|---|
| Definitions, scope, AI literacy (Art. 4), most bans (Art. 5) | 2 February 2025 |
| General-purpose AI models (Arts. 53-55), authorities, most penalties | 2 August 2025 |
| Transparency (Art. 50) and the rest not listed here; fines for model providers (Art. 101) | 2 August 2026 |
| Art. 50(2) marking, for generative systems already on the market before 2 August 2026 | 2 December 2026 (Art. 111(4)) |
| The bans on non-consensual intimate images and child sexual abuse material (Art. 5(1)(ba), (bb)) | 2 December 2026 |
| General-purpose models already on the market before 2 August 2025 | **2 August 2027, not yet** (Art. 111(3)) |
| High-risk duties for Annex III uses (Arts. 6-27) | **2 December 2027, not yet** |
| High-risk duties for products under Annex I | **2 August 2028, not yet** |
| High-risk systems meant for public authorities that were already in use | **2 August 2030, not yet** (Art. 111(2)) |

A high-risk system already on the market before its date is caught only if its
design changes significantly afterwards (Art. 111(2)), apart from the public
authority case.

Registration (Art. 49), monitoring and incident reports (Arts. 72, 73) and the
right to an explanation (Art. 86) have no date of their own, so on the text
they date from 2 August 2026. They concern high-risk systems, whose rules start
later; we read them as biting from then. Ask a lawyer.

## Banned practices (Art. 5)

In short: manipulating or deceiving people into significant harm; exploiting
age, disability or hardship; social scoring; predicting crime from profiling
alone; building face databases by untargeted scraping; reading emotions at work
or school; guessing race, political views, union membership, religion, sex life
or orientation from biometrics; live remote face identification in public for
police; non-consensual intimate images; child sexual abuse material.

Several have narrow exceptions (for example medical or safety reasons for
emotion reading, and authorised police searches for face identification).
**Marshal models none of them.** A use you declare as a banned practice is
always refused.

## Is it high-risk? (Art. 6, Annexes I and III)

Yes if it is a safety component of, or is, a product under the laws in Annex I
that needs third-party assessment, or if its purpose is listed in Annex III:
biometrics (1); critical infrastructure (2); education (3); hiring and managing
workers (4); public benefits, credit scoring, life and health insurance,
emergency calls (5); law enforcement (6); migration and borders (7); courts and
elections (8).

An Annex III system is not high-risk if it poses no significant risk because it
only (a) does a narrow procedural task, (b) improves a finished human activity,
(c) spots deviations from earlier decisions without replacing human review, or
(d) prepares for an assessment. **One that profiles people is always
high-risk** (Art. 6(3)). The provider writes down the assessment and registers
it (Art. 6(4), 49(2)).

The Commission's classification guidelines were still a
[draft](https://digital-strategy.ec.europa.eu/en/library/draft-commission-guidelines-classification-high-risk-ai-systems)
when checked.

## Duties and what Marshal does

"Provider" and "deployer" say who carries the duty. High-risk rows are **not in
force yet**.

| What it asks | Article | Who | What Marshal does | What remains for you |
|---|---|---|---|---|
| Support your staff's AI literacy | 4 | Both | Records your note | Training |
| No banned practices | 5 | Everyone | Refuses every call of a use you declare banned | Knowing whether a use is banned |
| Risk management, data governance, technical documentation | 9-11 | Provider, high-risk | Nothing | All of it |
| The system records events automatically over its life | 12 | Provider, high-risk | Records each guarded tool and model decision | The system's other events; for remote identification also the period of use, database, matched input and who verified (12(3)) |
| Instructions for use | 13 | Provider, high-risk | Nothing | Writing them |
| Humans can oversee, override and stop | 14 | Provider, high-risk | Holds `decision_tools` for a person; a stop switch that is checked on every call, and again after approval | Reviewers who understand it and can disagree |
| Two people confirm a remote biometric identification before acting on it (some police, migration and border uses are excepted by law) | 14(5) | Provider, Annex III 1(a) | `TwoPersonApprovalHandler`: two different named overseers | Their competence. Marshal asks for two even where the exception might apply |
| Accuracy, robustness, cybersecurity | 15 | Provider, high-risk | Access control, checks against injected instructions, tamper-evident trail | Accuracy testing and the rest of security |
| Provider's other duties, including keeping logs six months | 16-21 | Provider, high-risk | Keeps the trail until you delete it | Quality system, conformity assessment, CE marking, registration |
| Importers and distributors check before supplying | 23, 24 | Importer, distributor | Nothing | All of it |
| Use it as instructed | 26(1) | Deployer | Can enforce limits you write as policy | Following the instructions |
| Name competent, trained, authorised overseers | 26(2) | Deployer | Refuses to start without a named one | Choosing and training them; Marshal checks their names only with two-person approval |
| Relevant, representative input data | 26(4) | Deployer | Nothing | All of it |
| Monitor, suspend, tell the provider and authority | 26(5) | Deployer | Stop switch; `record_incident` | Watching, deciding and telling them |
| Keep logs at least six months | 26(6) | Deployer | Requires a durable sink and a stated retention of 184 days or more | Not deleting early. Marshal cannot see a later deletion, except that archives and anchors show gaps |
| Tell workers and their representatives first | 26(7) | Deployer, employer | Records your note | Telling them |
| Public authorities register and use only registered systems | 26(8), 49(3) | Deployer | Records your note | Registering |
| Tell people a high-risk system helps decide about them | 26(11) | Deployer | Records your note | Telling them |
| Fundamental rights impact assessment before first use | 27 | Public bodies, private providers of public services, credit scoring and life/health insurance pricing | Records your reference | The assessment and notifying the authority |
| Impact assessment using the provider's instructions; court or similar authorisation for identifying people in footage after the event | 26(9), (10) | Deployer | Records your assessment reference; nothing for 26(10) | All of it |
| Register the system | 49(1), (2) | Provider | Records your note | Registering |
| Tell people they are talking to an AI, unless obvious | 50(1) | Provider | Refuses the tools you list until the app states the notice was given | Showing it, clearly and accessibly (50(5)) |
| Mark generated content machine-readably | 50(2) | Provider | Same, with `content_marked` | Marking it. Marshal does not mark anything |
| Tell people exposed to emotion recognition or biometric categorisation | 50(3) | Deployer | Same, with `emotion_or_biometric` | Telling them |
| Disclose deep fakes, and AI text published on matters of public interest (unless a person reviews it and takes editorial responsibility) | 50(4) | Deployer | Same, with `deep_fake`, `public_interest_text` | The label |
| Post-market monitoring | 72 | Provider, high-risk | Supplies records | The plan and analysis |
| Report serious incidents: 15 days at most, 10 for a death, 2 for some | 73 | Provider (26(5) for deployers) | Deadlines and a draft report ([audit and compliance](../operations/audit-trail.md)) | Deciding and reporting |
| Explain a significant decision to the person who asks | 86 | Deployer, Annex III except point 2 | The trail shows who approved what | Explaining the system's role |
| Documentation, copyright policy, training data summary; more for systemic risk | 53-55 | General-purpose model provider | Nothing | All of it |

## Fines and authorities

Banned practices: up to EUR 35 million or 7% of worldwide turnover. Breaking
the duties of providers, importers, distributors, deployers or Art. 50: up to
EUR 15 million or 3%. Misleading authorities: EUR 7.5 million or 1% (Art. 99;
the higher figure applies, except that small and medium firms get the lower).
Model providers: 3% or EUR 15 million (Art. 101). Each country names its own
market surveillance authority (Art. 70); the Commission's AI Office oversees
general-purpose models (Art. 88). People may complain to the authority (Art. 85).

## How to use it

[examples/eu_ai_act.yaml](../../examples/eu_ai_act.yaml) declares each AI use.

```python
from marshal_ai.approvals import ApprovalQueue, QueuedApprovalHandler
from marshal_ai import (Quarantine, SQLiteAuditSink,
                        ToolGuard, ai_notices, ai_use_report, load_policies,
                        render_ai_use_report_markdown)

sink, stop = SQLiteAuditSink("audit.db"), Quarantine("quarantine.db")
approvals = QueuedApprovalHandler(ApprovalQueue("approvals.db"), wait_seconds=600)
loaded = load_policies("eu_ai_act.yaml", audit_sink=sink)
loaded.ai_act.start("cv-screener", audit_sink=sink, stop=stop, approvals=approvals)
guard = ToolGuard(tool=reject_candidate, policy=loaded.tool_policy,
                  approval_handler=approvals, audit_sink=sink)

with ai_notices("ai_interaction"):
    ...  # guarded calls that reach a person

report = ai_use_report(loaded.ai_act, sink.all_entries())
print(render_ai_use_report_markdown(report))
```

- Every agent that uses these policies must be declared, or it is refused.
- A high-risk use is refused until `start()` succeeds, in each process. Give the
  guards the same sink and approval handler you gave `start()`; Marshal cannot
  check that.
- `stop.quarantine("agent", "cv-screener", "reason", "you")` stops it.
- `start()` refuses automatic approval, but cannot tell whether your own
  approval handler really asks a person.
- Do not run these guards in shadow mode: nothing is refused there.
- Retrieval is not covered by `{type: ai_act}`; only tool and model calls are.
- For GDPR as well, put both sections in one file and use both wrappers.

## Guidance, not law

Non-binding, and read by us only as far as noted:

- [Banned practices guidelines](https://digital-strategy.ec.europa.eu/en/library/commission-publishes-guidelines-prohibited-artificial-intelligence-ai-practices-defined-ai-act)
  (February 2025); a draft addition on the two new bans is out for comment
  until 8 January 2027.
- [AI system definition guidelines](https://digital-strategy.ec.europa.eu/en/library/commission-publishes-guidelines-ai-system-definition-facilitate-first-ai-acts-rules-application)
  (February 2025).
- [Transparency guidelines](https://digital-strategy.ec.europa.eu/en/policies/guidelines-ai-transparency-obligations)
  and a voluntary [code of practice on AI-generated content](https://digital-strategy.ec.europa.eu/en/policies/code-practice-ai-generated-content)
  (June 2026).
- A draft of September 2025 on serious incidents reads a deployer's
  "immediately" as within 24 hours.

## Questions for a lawyer

These are our readings, not settled points:

- Are you the provider, the deployer or both? (Art. 25)
- Is your software an "AI system" at all (Art. 3(1)), and which risk class?
- Arts. 49, 72, 73 and 86 are read as starting with the high-risk rules.
- Art. 14 is a design duty on the provider; holding particular tool calls for a
  person is how you may meet it, not something the Act lists.
- "At least six months" is taken as 184 days. Data protection law may require
  a different period (Art. 26(6)).
- The Art. 14(5) exception for law enforcement, migration, border and asylum is
  not built.
