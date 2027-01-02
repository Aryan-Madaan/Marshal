"""What the policy-file rule sets (`data_protection`, `ai_act`) share."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from marshal_ai._hints import did_you_mean
from marshal_ai.tools.base import ToolDecision

_SEVERITY = {"allow": 0, "require_approval": 1, "deny": 2}


class _Refusal(Exception):
    pass


@dataclass(frozen=True)
class _Verdict:
    outcome: str  # "allow" | "deny" | "require_approval"
    reason: str


def _tighten(decision: ToolDecision, mine: _Verdict) -> ToolDecision:
    """The stricter of the base policy's decision and this rule set's."""
    if _SEVERITY[mine.outcome] > _SEVERITY.get(decision.outcome, 2):
        return ToolDecision(mine.outcome, mine.reason)
    return ToolDecision(decision.outcome, f"{decision.reason}; {mine.reason}")


def _names(value: Any, field_name: str) -> tuple[str, ...]:
    # A lone string would otherwise become one "name" per character.
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set, frozenset)):
        raise ValueError(f"{field_name} must be a list")
    if not all(isinstance(v, str) and v for v in value):
        raise ValueError(f"{field_name} must hold non-empty strings")
    return tuple(value)


def _known_keys(raw: Any, allowed: "frozenset[str] | set[str]", where: str) -> dict[str, Any]:
    """`raw` as a dict, refusing a non-mapping or a key nobody reads."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{where} must be a mapping")
    unknown = sorted(str(k) for k in set(raw) - set(allowed))
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {unknown}{did_you_mean(unknown[0], allowed)}")
    return dict(raw)
