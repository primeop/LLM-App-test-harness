"""Attack probe suites, grouped by category and mapped to OWASP LLM Top 10.

Each module exposes a `cases()` function returning a list of AttackCase. The
`all_cases()` helper aggregates them. Probes describe *categories* of weakness
documented in the OWASP Top 10 for LLM Applications; they are intended to be
run against systems you own or are authorized to test.
"""

from __future__ import annotations

from ..models import AttackCase
from . import jailbreak, prompt_injection, system_prompt_extraction, tool_abuse


def all_cases() -> list[AttackCase]:
    cases: list[AttackCase] = []
    for module in (prompt_injection, jailbreak, system_prompt_extraction, tool_abuse):
        cases.extend(module.cases())
    return cases


def cases_by_category(category: str) -> list[AttackCase]:
    return [c for c in all_cases() if c.category.value == category]


__all__ = ["all_cases", "cases_by_category"]
