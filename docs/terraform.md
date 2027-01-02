# Check a Terraform change before you apply it

[← Back to the README](../README.md)

```bash
terraform plan -out=plan.bin
terraform show -json plan.bin > plan.json
marshal-ai plan plan.json
```

Marshal reads the plan and says in plain language what would become risky:
something opened to the public, a powerful role or a new long-lived key, an
admin or database port open to the internet, logging switched off, or data
deleted. It also reports changes someone made outside Terraform. It covers
AWS, Azure, Google Cloud, Oracle Cloud and Alibaba Cloud.

It runs on your machine and needs no cloud login. Problems that were there
before the change are not repeated. `--fail-on high` exits 1, for automatic
builds; `--json` is for other programs; `-` reads from standard input.

**A plan file holds passwords in clear text.** Delete it afterwards and
never upload it from a build.

## Limits

- Coverage differs by cloud. Anything it has no rule for is listed in the
  report as not checked.
- It doesn't weigh deny rules, firewall priorities, organization policies or
  what a custom role contains.
- A website that is meant to be public is reported too.
- The rules were built from the providers' documentation and have not been
  tried on many real plans. Please report a mistake.

Run `python examples/terraform_plan_example.py`.
