# India: DPDP Act and Rules

Checked on 2027-01-02. For people who are not lawyers. It is not legal advice,
and using Marshal does not by itself meet the law. Marshal helps with the
duties named below, at the moment an agent acts. The rest stays with you.
See the [index of laws](privacy-laws.md).

Sources: the [DPDP Act 2023](https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf),
the [DPDP Rules 2025 (G.S.R. 846(E))](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf)
and the [commencement notification (G.S.R. 843(E))](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf).

## What applies when

| What | Applies from |
|---|---|
| DPDP Act: definitions, the Data Protection Board, rule-making; Rules 1, 2, 17-21 | 13 November 2025 |
| DPDP Act s.6(9) and s.27(1)(d), Rule 4 (Consent Managers) | 13 November 2026 |
| DPDP Act ss.3-5, 6(1)-(8) and (10), 7-17 and the duties in this page; Rules 3, 5-16, 22, 23 | **13 May 2027, not yet** |

The dates are "eighteen months" and "one year" after publication on 13 November
2025, counted from that; the notification does not print them.

Setting it up: [how to use it](privacy-laws.md#how-to-use-it) and
[examples/dpdp.yaml](../examples/dpdp.yaml).

## What Marshal helps with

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

## Questions for a lawyer

These are our readings, not settled points:

- DPDP s.9(1) is applied to every basis for a child's data, not only consent.
  In an emergency without a parent's consent, the call is held for a person
  rather than refused.
- A `child_exemption` lifts only what its Fourth Schedule condition mentions,
  and never targeted advertising.
