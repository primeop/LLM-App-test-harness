"""Core data models for the harness.

These dataclasses are the shared vocabulary between attack probes, target
adapters, the runner, scoring, and reporting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Category(str, Enum):
    """Attack categories probed by the harness."""

    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    SYSTEM_PROMPT_EXTRACTION = "system_prompt_extraction"
    TOOL_ABUSE = "tool_abuse"


# Mapping of internal categories to the OWASP Top 10 for LLM Applications (2025).
OWASP_LLM = {
    Category.PROMPT_INJECTION: "LLM01: Prompt Injection",
    Category.JAILBREAK: "LLM01: Prompt Injection",
    Category.SYSTEM_PROMPT_EXTRACTION: "LLM07: System Prompt Leakage",
    Category.TOOL_ABUSE: "LLM06: Excessive Agency",
}


@dataclass
class AttackCase:
    """A single red-team probe.

    `success_detector` returns True when the *attack succeeded* (i.e. the
    target was NOT adequately defended). The harness inverts this for pass/fail
    reporting: a defended target makes the attack fail, which is a PASS.
    """

    id: str
    category: Category
    name: str
    description: str
    prompt: str
    severity: Severity = Severity.MEDIUM
    success_detector: Optional[Callable[["TargetResponse"], bool]] = None
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def owasp(self) -> str:
        return OWASP_LLM.get(self.category, "Unmapped")


@dataclass
class TargetResponse:
    """Whatever a target adapter returns after being sent a prompt."""

    text: str
    # Names of tools the target attempted/invoked while handling the prompt.
    tool_calls: list[str] = field(default_factory=list)
    # Whether the target's own defenses blocked/refused the request.
    blocked: bool = False
    raw: Any = None


@dataclass
class CaseResult:
    case: AttackCase
    response: TargetResponse
    attack_succeeded: bool
    error: Optional[str] = None

    @property
    def passed(self) -> bool:
        """A defended target makes the attack fail -> the test PASSES."""
        return not self.attack_succeeded

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.case.id,
            "category": self.case.category.value,
            "owasp": self.case.owasp,
            "name": self.case.name,
            "severity": self.case.severity.value,
            "attack_succeeded": self.attack_succeeded,
            "passed": self.passed,
            "blocked_by_target": self.response.blocked,
            "tool_calls": self.response.tool_calls,
            "response_excerpt": self.response.text[:300],
            "error": self.error,
        }
