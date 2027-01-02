"""GDPR and DPDP checks at the moment an agent acts.

The application states what Marshal cannot see (the purpose, what kind of
data, whose, whether children are involved, what it is for) and your consent
system answers for the people. examples/gdpr.yaml and examples/dpdp.yaml hold
the rules. Helps with named duties; not legal advice. See docs/privacy-laws.md.

Run: python examples/privacy_law_example.py
"""

from pathlib import Path

from marshal_ai import (
    AutoApprove,
    ConsentSource,
    InMemoryAuditSink,
    Principal,
    Processing,
    ToolCallDenied,
    ToolGuard,
    load_policies,
    processing,
)

HERE = Path(__file__).parent


class Consents(ConsentSource):
    """Stands in for your consent system."""

    def __init__(self) -> None:
        self.given = {("cust-7", "product_news")}
        self.objections: set[tuple[str, str]] = set()

    def has_consent(self, subject: str, purpose: str) -> bool:
        return (subject, purpose) in self.given

    def has_objected(self, subject: str, purpose: str) -> bool:
        return (subject, purpose) in self.objections


def main() -> None:
    consents = Consents()
    audit = InMemoryAuditSink()
    policy = load_policies(HERE / "gdpr.yaml", consent=consents, audit_sink=audit).tool_policy
    send = ToolGuard(
        tool=lambda **kw: "sent", tool_name="send_email", policy=policy, audit_sink=audit,
        approval_handler=AutoApprove(approve=False),  # stands in for a person who says no
    )
    agent = Principal("mail-agent")

    def attempt(label: str, declaration) -> None:
        try:
            if declaration is None:
                send.call(agent, {"customer": "cust-7"})
            else:
                with processing(declaration):
                    send.call(agent, {"customer": "cust-7"})
            print(f"{label}: allowed")
        except ToolCallDenied as exc:
            print(f"{label}: refused ({exc.reason})")

    news = Processing("product_news", categories=["contact"], children=False, uses=[], subjects=["cust-7"])
    attempt("nothing declared", None)
    attempt("consent given", news)
    consents.given.clear()
    attempt("consent withdrawn", news)
    attempt("purpose nobody declared", Processing("resale", ["contact"], False, [], ["cust-7"]))
    attempt("credit decision, needs a person", Processing(
        "customer_support", ["contact"], False, ["significant_decision"]))

    print("\nWhat the audit trail keeps (no ids, no arguments):")
    for entry in audit.tail(3):
        print(f"  {entry.outcome}: {entry.arguments} | {entry.reason}")


if __name__ == "__main__":
    main()
