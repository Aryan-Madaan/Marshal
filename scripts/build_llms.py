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
        "docs/getting-started/ai-assistants.md": "How to ask your AI tool, and what to check afterwards",
    },
    "Guides": {
        "docs/getting-started/policy-files.md": "Rules in YAML or JSON: format, replay, attack tests, shadow mode",
        "docs/guides/layers.md": "Company, team, country and agent rules together, and exceptions",
        "docs/guides/frameworks.md": "LangChain, OpenAI Agents, Claude Agent SDK, ADK and other languages",
        "docs/guides/tools.md": "Tool calls: approvals, limits, results, MCP, emergency stop",
        "docs/guides/models.md": "Which models, budgets, limits and fallbacks",
        "docs/getting-started/visual-builder.md": "The visual builder: see agents as a map and add guardrails",
        "docs/guides/workflow.md": "The same map, review and export from the command line",
        "docs/guides/gateway.md": "Put Marshal in front of an agent's tools and models with no code",
        "docs/guides/retrieval.md": "What an agent may read from your documents",
        "docs/guides/extending.md": "Your own rules, stores, approvals and alerts",
    },
    "Checking and operating": {
        "docs/getting-started/check-a-project.md": "Find problems in a project before it runs",
        "docs/operations/installed-software.md": "Find known holes in installed software",
        "docs/operations/terraform.md": "Check a Terraform change before applying it",
        "docs/operations/detect-and-contain.md": "Find attacks in the record and stop the agent",
        "docs/operations/running-agents.md": "Health, alerts, costs and incidents",
        "docs/operations/audit-trail.md": "The audit trail and reports",
        "docs/getting-started/verify-your-copy.md": "Check that your copy of Marshal is genuine",
        "SECURITY.md": "What Marshal defends against, and its known limits",
    },
    "Laws": {
        "docs/laws/README.md": "Which privacy duties Marshal helps with and which it cannot",
        "docs/laws/gdpr.md": "GDPR checks",
        "docs/laws/dpdp.md": "India DPDP checks",
        "docs/laws/eu-ai-act.md": "EU AI Act checks",
    },
    "Optional": {
        "examples/README.md": "Every runnable example, by topic",
        "AGENTS.md": "For changing Marshal itself",
        "docs/README.md": "Every guide, by what you want to do",
        "docs/design/README.md": "How it is built, and why",
        "docs/project/roadmap.md": "What is next",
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
