# Check a project for security problems

[← Back to the README](../README.md)

```bash
marshal-ai scan .                  # this project
marshal-ai scan . --user-config    # plus your own AI tool settings
marshal-ai scan . --fail-on high   # in CI: exit 1 on anything high or critical
marshal-ai scan . --json           # for other tools
```

`scan` reads files on your own machine and explains each problem in plain
language: where it is, why it matters and how to fix it. It runs nothing it
finds and sends nothing anywhere.

It looks for:

- passwords and keys written into files, including current OpenAI,
  Anthropic, Google, GitHub, AWS and Slack formats;
- risky MCP server settings: unpinned packages, broad file access,
  auto-approval;
- hidden text in the instruction files AI coding tools read;
- code that runs by itself when somebody opens the project;
- agent tools that pass their input to a shell or to `eval`;
- agent and model servers open to anyone in Docker Compose, Kubernetes and
  Terraform files;
- attacks that get through your Marshal policy file.

**A clean result means these checks found nothing, not that you are
secure.** Every report lists what was not checked. In particular, `scan`
doesn't look up known vulnerabilities in your packages (use `pip-audit` or
`osv-scanner`), doesn't log in to your cloud accounts, reads Terraform line
by line rather than evaluating it, and doesn't look through git history. A
finding can be ignored with a `.marshal-scan-ignore` file, which a pull
request can also add, so review changes to it.
