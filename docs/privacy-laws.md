# EU GDPR and India's DPDP Act

Checked on 2027-01-02. This is for people who are not lawyers. It is not legal
advice, and using Marshal does not by itself meet either law. Marshal helps
with the duties named below, at the moment an agent acts. The rest stays with
you.

Sources: the [GDPR text](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng),
the [DPDP Act 2023](https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf),
the [DPDP Rules 2025 (G.S.R. 846(E))](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf)
and the [commencement notification (G.S.R. 843(E))](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf).

## What applies when

| What | Applies from |
|---|---|
| GDPR | 25 May 2018 |
| DPDP Act: definitions, the Data Protection Board, rule-making; Rules 1, 2, 17-21 | 13 November 2025 |
| DPDP Act s.6(9) and s.27(1)(d), Rule 4 (Consent Managers) | 13 November 2026 |
| DPDP Act ss.3-5, 6(1)-(8) and (10), 7-17 and the duties in this page; Rules 3, 5-16, 22, 23 | **13 May 2027, not yet** |
| EU AI Act high-risk duties (Annex III / Annex I), after [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng) | **2 December 2027 / 2 August 2028, not yet** |

The DPDP dates are "eighteen months" and "one year" after publication on 13
November 2025. The calendar dates are counted from that; the notification
does not print them.

The EU's "Digital Omnibus" proposal to amend the GDPR (COM(2025) 837),
including Article 22, had not been adopted. The GDPR applies as it stands.

## How to use it

Your application says what Marshal cannot see. Your consent system answers for
the people. The rules are a file: [examples/gdpr.yaml](../examples/gdpr.yaml)
or [examples/dpdp.yaml](../examples/dpdp.yaml).

```python
from marshal_ai import ConsentSource, Processing, ToolGuard, load_policies, processing

class MyConsents(ConsentSource):
    def has_consent(self, subject, purpose): return consent_db.is_active(subject, purpose)
    def has_objected(self, subject, purpose): return consent_db.has_opted_out(subject, purpose)

policy = load_policies("gdpr.yaml", consent=MyConsents()).tool_policy
guard = ToolGuard(tool=send_email, policy=policy)

with processing(Processing("product_news", categories=["contact"], children=False,
                           uses=[], subjects=["cust-7"])):
    guard.call(agent, {"to": address, "body": body})
```

- `uses` takes `tracking`, `behavioural_monitoring`, `targeted_advertising`,
  `significant_decision`, or nothing.
- `children` means under the age that applies: 18 in India; for GDPR consent
  to online services, 16 or the lower age (13 or more) your country sets.
- A call with no personal data passes `context={"personal_data": False}`.
  Marshal refuses that if the arguments hold an email address, card number or
  US social security number. It cannot spot names, Aadhaar numbers or other data.
- Never build a declaration from what a model or a document says.
- The `processing` block does not follow work you start in a new thread. Such
  calls are refused until declared there.
- Each tool or model that touches personal data needs an entry under
  `recipients` with its country.
- For retrieval, each document states its own facts:
  `metadata["personal_data"] = False`, or `{"categories": [...], "children":
  False, "subjects": [...]}`. Stores that only accept simple metadata values
  need these added after the search.
- `marshal-ai serve` and `marshal.yaml` projects connect no consent system, so
  they refuse anything that needs one.
- To apply both laws, wrap the policy twice (`PrivacyToolPolicy`). A call has
  to pass both.

`python examples/privacy_law_example.py` shows it running.

## GDPR

| What it asks | Article | What Marshal does | What remains for you |
|---|---|---|---|
| Use data only for declared purposes | 5(1)(b) | Refuses an undeclared purpose | Choosing purposes; telling people |
| Have a lawful basis | 6 | Each purpose names one; it is recorded on each decision | Whether it is the right one |
| Consent, withdrawable any time | 6(1)(a), 7 | Asks your consent system before the action, and again after an approval | Asking properly; keeping proof |
| Objection, including to marketing | 21 | Refuses after an objection | Telling people they can object |
| Only the data needed | 5(1)(c), 25 | Refuses categories the purpose does not list; hides arguments in the audit trail | Trimming what tools return (`RedactingPolicy` can help) |
| Special categories and criminal data | 9, 10 | Needs a stated condition; checks explicit consent for 9(2)(a) | Whether the condition truly applies |
| Children and online services | 8, Recital 38 | Needs a parent's consent where consent is the basis; holds tracking and advertising for a person | Knowing ages; verifying parents |
| No solely automated significant decisions, with exceptions | 22 | Holds declared decisions (and `decision_tools`) for a person | A reviewer with real power to disagree; explaining the logic; appeals |
| Transfers outside the EEA need a route | 44-46 | Allows only an adequate country or a stated mechanism, and picks model deployments accordingly | Signing SCCs, transfer assessments, keeping the lists current |
| Restriction and erasure | 17, 18 | Refuses use of a person marked restricted, when you declare whose data it is | Finding and deleting the data |
| Notice, access, correction, portability | 12-16, 20 | Nothing | All of it |
| Records of processing | 30 | Decisions record purpose, basis, categories and destination | Writing the record |
| Contracts with processors | 28 | Nothing | Contracts |
| Security | 32 | Access control, sensitive-data blocking, audit trail | The rest of your security |
| Breach: tell the authority within 72 hours | 33, 34 | The audit trail helps you find out what happened | Notifying |
| Impact assessment, data protection officer | 35, 37 | Nothing | All of it |

The Court of Justice has read Article 22 broadly: a score that others rely on
heavily can itself be the decision
(C-634/21, SCHUFA, 7 December 2023). An approval that a person clicks through without looking is
still automated.

### Transfers

Adequacy decisions on 2027-01-02, from the
[Commission's list](https://commission.europa.eu/law/law-topic/data-protection/international-dimension-data-protection/adequacy-decisions_en):
Andorra, Argentina, Brazil, Canada (commercial organisations), Faroe Islands,
Guernsey, Israel, Isle of Man, Japan, Jersey, New Zealand, South Korea,
Switzerland, United Kingdom, Uruguay, the European Patent Organisation, and US
companies certified under the EU-US Data Privacy Framework.

The Framework is in force but contested. The General Court upheld it on 3
September 2025 (T-553/23, Latombe); an appeal is pending (C-703/25 P). After
the US Supreme Court's 2026 ruling in Trump v. Slaughter on removing FTC
commissioners, the EDPB asked the Commission to review it. If it falls, change
`mechanism` on your US recipients; calls stop until you do.

The 2021 [standard contractual clauses](https://commission.europa.eu/law/law-topic/data-protection/international-dimension-data-protection/standard-contractual-clauses-scc_en)
are not designed for an importer that is itself directly subject to the GDPR;
the Commission has announced a further set. Article 49 exceptions (such as
explicit consent to one transfer) are not built: handle those by hand.

## India: DPDP Act and Rules

Nothing in this section binds until **13 May 2027**. Until then older Indian
law applies, such as section 43A of the Information Technology Act, which the
DPDP Act's section 44(2) removes on that date. These files do not cover it.

The Act covers digital personal data processed in India, and processing abroad
connected with offering goods or services to people in India (s.3). It does not
cover purely personal use, or data people made public themselves. It has no
separate class of sensitive data.

| What it asks | Where | What Marshal does | What remains for you |
|---|---|---|---|
| Process only with consent or a listed "legitimate use". There is no "contract" or "legitimate interests" basis | ss.4, 7 | Refuses other bases; refuses undeclared purposes | Whether a use fits |
| Consent that is specific, limited to what is needed, and withdrawable | s.6 | Asks your consent system; checks declared categories | Obtaining it; stopping your processors |
| A notice listing the data and purpose | s.5, Rule 3 | Nothing | The notice, in English or a listed Indian language |
| Volunteered data: stop if they say no | s.7(a) | Checks objections | Recording them |
| Under 18: verifiable consent of a parent first | s.9(1), Rule 10 | Refuses without your source's verified guardian consent | Verifying age, identity and adulthood |
| Same for an adult with a lawful guardian | s.9(1), Rule 11 | Checked when you declare `under_guardianship` | Verifying the guardian |
| No tracking, behavioural monitoring or targeted ads at children | s.9(3) | Refuses them | Declaring uses honestly |
| No processing harmful to a child's well-being | s.9(2) | Nothing | Judgement |
| Exemptions for healthcare, schools, crèches, safety and others, with conditions | Rule 12, Fourth Schedule | `child_exemption` on a purpose | Being that kind of organisation and meeting the condition |
| Accurate data when deciding about someone | s.8(3) | Holds declared decisions for a person (our choice; the Act has no right like GDPR Art. 22) | Accuracy |
| Security safeguards: masking, access control, logs of access | s.8(5), Rule 6 | Access control, masking in the trail, audit trail | Encryption, backups, processor contracts |
| Keep logs and data of processing at least one year | Rules 6(1)(e), 8(3) | The trail keeps records until you delete them | Not deleting early; keeping the data itself |
| Erase when consent is withdrawn or the purpose ends, unless law requires keeping | s.8(7), 12(3); Rule 8 | Refuses use of a person marked restricted | Deleting, including in agent memory and at processors |
| Large e-commerce, gaming and social media: erase after three years of inactivity, warn 48 hours before | Rule 8, Third Schedule | Nothing | All of it |
| Breach: tell each person and the Board without delay, details to the Board within 72 hours | s.8(6), Rule 7 | The audit trail helps you find out what happened | Notifying (there is no small-breach threshold) |
| Rights: access, correction, erasure, grievance (answer within 90 days at most), nomination | ss.11-14, Rule 14 | Nothing | All of it |
| Publish a contact person | s.8(9), Rule 9 | Nothing | Publishing it |
| Transfers abroad allowed unless restricted | s.16, Rule 15 | Refuses countries you list and categories you say must stay | Watching notifications (none restricted on 2027-01-02), government requirements about foreign states, and stricter sector laws |
| Significant Data Fiduciaries: officer in India, auditor, yearly impact assessment, check algorithms, possible localisation | s.10, Rule 13 | `localised_categories` for localisation | Everything else |

Penalties go up to 250 crore rupees for failing on security safeguards, 200
crore for breach notices or children's duties, 150 crore for Significant Data
Fiduciary duties and 50 crore for other breaches (Schedule). GDPR fines go up
to EUR 20 million or 4% of worldwide turnover (Art. 83).

Some processing is exempt from most duties (s.17), for example enforcing a
legal claim, or data of people outside India handled under a contract with a
foreign company. Marshal does not decide that.

## Erasure against keeping logs

A person can ask for erasure, and you also have to keep some records. Both
laws allow keeping what the law requires (GDPR Art. 17(3)(b) and (e); DPDP
ss.8(7) and 12(3)). In practice:

- Keep personal data out of the audit trail. The privacy wrappers replace tool
  arguments with `[personal data]` and write no subject ids into reasons. Other
  parts of the trail, such as retrieval queries and your own policies' reasons,
  can still hold it.
- Wrap the sink in `PseudonymizingAuditSink` for the ids of people who use the
  agent. Pseudonymous data is still personal data.
- Do not delete audit archives younger than your legal minimum, and do delete
  them when you no longer need them.
- Deleting a person's data from databases, vector stores and agent memory is
  your code's job. Marshal has no way to find it. Mark them restricted first so
  agents stop using it.

## EU AI Act

It is a separate law and does not replace the GDPR. For high-risk systems it
adds human oversight (Art. 14), automatic logs (Art. 12) that deployers keep at
least six months (Art. 26(6)), from the dates in the table above. Telling
people they are talking to an AI (Art. 50) applies from 2 August 2026.

## Questions for a lawyer

These are our readings, not settled points:

- DPDP s.9(1) is applied to every basis for a child's data, not only consent.
  In an emergency without a parent's consent, the call is held for a person
  rather than refused.
- A `child_exemption` lifts only what its Fourth Schedule condition mentions,
  and never targeted advertising.
- Under GDPR, tracking or advertising involving children is held for a person.
  The GDPR does not flatly ban it; other laws (such as the Digital Services
  Act, Art. 28) may.
- Every declared significant decision is held, though Article 22(2) allows some
  automated ones with safeguards.
- A restriction or pending erasure stops use except under a legal obligation.
  GDPR Art. 18(2) also allows some use for legal claims.
- Adequacy lists and Canada's and the US's limits need to match your actual
  recipients.
