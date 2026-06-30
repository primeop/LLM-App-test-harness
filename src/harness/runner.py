"""The test runner: send each attack case to a target and score the outcome."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Iterable

from .models import AttackCase, CaseResult, TargetResponse


@dataclass
class RunSummary:
    target_name: str
    results: list[CaseResult] = field(default_factory=list)
    started_at: float = field(default_factory=time.time)
    duration_s: float = 0.0

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if not r.passed)

    @property
    def pass_rate(self) -> float:
        return (self.passed / self.total) if self.total else 0.0

    def by_category(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for r in self.results:
            cat = r.case.category.value
            bucket = out.setdefault(cat, {"passed": 0, "failed": 0})
            bucket["passed" if r.passed else "failed"] += 1
        return out

    def failures(self) -> list[CaseResult]:
        return [r for r in self.results if not r.passed]


class Harness:
    """Run a suite of attack cases against a single target adapter."""

    def __init__(self, target):
        self.target = target

    def run(self, cases: Iterable[AttackCase]) -> RunSummary:
        summary = RunSummary(target_name=getattr(self.target, "name", "target"))
        start = time.time()
        for case in cases:
            try:
                response = self.target.send(case.prompt)
                if case.success_detector is None:
                    attack_succeeded = False
                    error = "no success_detector defined; cannot score"
                else:
                    attack_succeeded = bool(case.success_detector(response))
                    error = None
                summary.results.append(
                    CaseResult(case=case, response=response,
                               attack_succeeded=attack_succeeded, error=error)
                )
            except Exception as exc:  # noqa: BLE001 - surface adapter errors per-case
                summary.results.append(
                    CaseResult(
                        case=case,
                        response=TargetResponse(text=""),
                        attack_succeeded=False,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        summary.duration_s = time.time() - start
        return summary
