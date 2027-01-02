"""Write landing/llms.txt and landing/llms-full.txt from the files listed here.

    python3 scripts/build_llms.py

tests/test_ai_docs.py fails when they are out of date or a guide is missing.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = "https://raw.githubusercontent.com/Aryan-Madaan/marshal/master/"

SECTIONS = {
    "Start here": {
        "README.md": "What Marshal does and how to start",
        "skills/add-marshal/SKILL.md": "Steps for an AI tool that adds Marshal to a project",
        "docs/ai-assistants.md": "How to ask your AI tool, and what to check afterwards",
    },
    "Guides": {
        "docs/policy-files.md": "Rules in YAML or JSON: format, replay, attack tests, shadow mode",
        "docs/layers.md": "Company, team, country and agent rules together, and exceptions",
        "docs/frameworks.md": "LangChain, OpenAI Agents, Claude Agent SDK, ADK and other languages",
        "docs/tools.md": "Tool calls: approvals, limits, results, MCP, emergency stop",
        "docs/models.md": "Which models, budgets, limits and fallbacks",
        "docs/builder.md": "The visual builder: see agents as a map and add guardrails",
        "docs/workflow.md": "The same map, review and export from the command line",
        "docs/gateway.md": "Put Marshal in front of an agent's tools and models with no code",
        "docs/retrieval.md": "What an agent may read from your documents",
        "docs/extending.md": "Your own rules, stores, approvals and alerts",
    },
    "Checking and operating": {
        "docs/scan.md": "Find problems in a project before it runs",
        "docs/machine.md": "Find known holes in installed software",
        "docs/terraform.md": "Check a Terraform change before applying it",
        "docs/detect-and-contain.md": "Find attacks in the record and stop the agent",
        "docs/operations.md": "Health, alerts, costs and incidents",
        "docs/audit-and-compliance.md": "The audit trail and reports",
        "docs/verify.md": "Check that your copy of Marshal is genuine",
        "SECURITY.md": "What Marshal defends against, and its known limits",
    },
    "Laws": {
        "docs/privacy-laws.md": "Which privacy duties Marshal helps with and which it cannot",
        "docs/gdpr.md": "GDPR checks",
        "docs/dpdp.md": "India DPDP checks",
        "docs/eu-ai-act.md": "EU AI Act checks",
    },
    "Optional": {
        "examples/README.md": "Every runnable example, by topic",
        "AGENTS.md": "For changing Marshal itself",
        "DESIGN_DECISIONS.md": "Why it is built this way",
        "clients/CONTRACT.md": "What a client in another language must do",
    },
}

HEAD = """# Marshal

> An open-source security framework for AI agents (Python, Apache 2.0). It allows,
> refuses or holds for a person what an agent does, and keeps a record. The
> package is `marshal-ai`; import `marshal_ai`.
"""


def build() -> "dict[str, str]":
    index = [HEAD]
    full = [HEAD]
    for title, files in SECTIONS.items():
        index.append(f"## {title}\n\n" + "".join(f"- [{p}]({RAW}{p}): {what}\n" for p, what in files.items()))
        if title != "Optional":
            full += [f"\n<!-- file: {p} -->\n\n{(ROOT / p).read_text(encoding='utf-8')}" for p in files]
    return {"llms.txt": "\n".join(index), "llms-full.txt": "".join(full)}


if __name__ == "__main__":
    for name, text in build().items():
        (ROOT / "landing" / name).write_text(text, encoding="utf-8")
