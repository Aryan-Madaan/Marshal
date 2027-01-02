"""A GitHub Actions workflow that reviews the map and attacks the rules."""

from __future__ import annotations

import json
import re

from marshal_ai.starter import _quote, _targets, _normalize
from marshal_ai.workflow.export.base import Export, Exporter

# Names that can't be read as a shell option or a GitHub `${{ }}` expression.
_SAFE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,100}")

_WORKFLOW = """# Written by `marshal-ai export ci`. Keep marshal-workflow.json and policies.yaml
# next to each other at the top of the repository.
name: Agent rules

on:
  pull_request:

permissions:
  contents: read

jobs:
  rules:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951 # v10.4.2
        with:
          enable-cache: false
      - name: Review the map against the rules
        run: >-
          uvx --from "marshal-ai[config]==@VERSION@" marshal-ai review marshal-workflow.json
          --policy policies.yaml --fail-on high
"""


class CIExporter(Exporter):
    target = "ci"

    def export(self, data: Export) -> dict[str, str]:
        from marshal_ai import __version__

        text = _WORKFLOW.replace("@VERSION@", __version__)
        targets = {}
        if data.tools:
            targets = {k: v for k, v in _targets(_normalize(data.tools)).items()
                       if _SAFE_NAME.fullmatch(v.removeprefix("tool:"))}
        if targets:
            env, options = [], []
            for role, value in targets.items():
                variable = f"MARSHAL_{role.upper()}"
                env.append(f"          {variable}: {_quote(value)}")
                options.append(f'--{role.replace("_", "-")}="${{{variable}}}"')
            text += ("      - name: Attack the rules\n        env:\n" + "\n".join(env) + "\n        run: >-\n"
                     f'          uvx --from "marshal-ai[config]=={__version__}" marshal-ai redteam policies.yaml\n'
                     + "".join(f"          {option}\n" for option in options))
        return {".github/workflows/marshal.yml": text,
                "marshal-workflow.json": json.dumps(data.workflow.to_dict(), indent=2) + "\n"}
