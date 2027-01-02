# Contributing

Bug reports, rules, integrations and documentation fixes are all welcome.

**Found a security hole?** Please [report it privately](SECURITY.md#reporting-a-vulnerability),
not in an issue.

## Set up

```bash
git clone https://github.com/Aryan-Madaan/marshal && cd marshal
uv sync --locked --extra dev --python 3.13
.venv/bin/python -m pytest
```

## Before you open a pull request

- For anything larger than a fix, open an issue first so we agree on the shape.
- Add a test that fails without your change. For a rule, test that it refuses,
  and that broken input refuses too.
- Keep the core free of dependencies. Optional libraries go in an extra.
- Update the guide, and add a line to [the changelog](CHANGELOG.md) if users
  will notice the change.
- If you changed `README.md` or `docs/`, run `python3 scripts/build_llms.py`.

[`AGENTS.md`](AGENTS.md) has the map of the code, the rules that never break,
and steps for adding a rule, detector, store or framework. It is written for AI
coding tools and works just as well for people. The
[design overview](docs/design/README.md) explains why things are the way they are.

Contributions are accepted under the [Apache 2.0 licence](LICENSE).
