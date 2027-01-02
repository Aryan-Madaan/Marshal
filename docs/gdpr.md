# EU GDPR

Checked on 2027-01-02. For people who are not lawyers. It is not legal advice,
and using Marshal does not by itself meet the law. Marshal helps with the
duties named below, at the moment an agent acts. The rest stays with you.
See the [index of laws](privacy-laws.md).

Source: the [GDPR text](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng). It
has applied since 25 May 2018. The EU's "Digital Omnibus" proposal to amend it
(COM(2025) 837), including Article 22, had not been adopted.

Setting it up: [how to use it](privacy-laws.md#how-to-use-it) and
[examples/gdpr.yaml](../examples/gdpr.yaml).

## What Marshal helps with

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

## Questions for a lawyer

These are our readings, not settled points:

- Under GDPR, tracking or advertising involving children is held for a person.
  The GDPR does not flatly ban it; other laws (such as the Digital Services
  Act, Art. 28) may.
- Every declared significant decision is held, though Article 22(2) allows some
  automated ones with safeguards.
- A restriction or pending erasure stops use except under a legal obligation.
  GDPR Art. 18(2) also allows some use for legal claims.
- Adequacy lists and Canada's and the US's limits need to match your actual
  recipients.
