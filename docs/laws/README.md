# Privacy laws and the EU AI Act

Checked on 2027-01-02. This is for people who are not lawyers. It is not legal
advice, and using Marshal does not by itself meet any of these laws. Marshal
helps with named duties at the moment an agent acts. The rest stays with you.

| Law | Page | Policy file | In force for you |
|---|---|---|---|
| EU GDPR | [gdpr.md](gdpr.md) | [gdpr.yaml](../../examples/gdpr.yaml) | Since 25 May 2018 |
| India's DPDP Act and Rules | [dpdp.md](dpdp.md) | [dpdp.yaml](../../examples/dpdp.yaml) | Main duties from **13 May 2027, not yet** |
| EU AI Act | [eu-ai-act.md](eu-ai-act.md) | [eu_ai_act.yaml](../../examples/eu_ai_act.yaml) | Bans, AI literacy and transparency now; high-risk duties from **2 December 2027 / 2 August 2028, not yet** |

One system can fall under all three. Each law is checked separately and a call
has to pass every one you configure.

## How to use it

This section is for the GDPR and DPDP rules. For the AI Act see
[its page](eu-ai-act.md#how-to-use-it).

Your application says what Marshal cannot see. Your consent system answers for
the people. The rules are a file: [examples/gdpr.yaml](../../examples/gdpr.yaml)
or [examples/dpdp.yaml](../../examples/dpdp.yaml).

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

