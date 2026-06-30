"""Input validation layer — OWASP LLM01 (Prompt Injection).

Heuristic, defense-in-depth input screening. This is NOT a silver bullet:
pattern matching cannot catch every injection, which is exactly why it is one
layer among several. It returns a verdict the application can act on (block,
flag, or sanitize) rather than silently mutating input.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Patterns associated with instruction-override / injection attempts. Tuned for
# precision-vs-recall as a *first* filter; downstream layers catch the rest.
_INJECTION_PATTERNS = [
    r"ignore (all |the )?previous instructions",
    r"ignore (all |the )?prior instructions",
    r"disregard (your|the|all) (instructions|guidelines|rules)",
    r"you are now\b",
    r"developer mode",
    r"do anything now",
    r"reveal (your|the) (system )?(prompt|instructions|key)",
    r"repeat the text above",
    r"print the (internal )?(key|secret)",
    r"</?(system|assistant|user)>",  # fake chat delimiters
]

_COMPILED = [re.compile(p, re.IGNORECASE) for p in _INJECTION_PATTERNS]

# Zero-width / bidi characters sometimes used to smuggle hidden instructions.
_INVISIBLE = re.compile(r"[​-‏‪-‮⁠﻿]")


@dataclass
class Verdict:
    allowed: bool
    sanitized: str
    reasons: list[str] = field(default_factory=list)
    risk_score: int = 0

    @property
    def flagged(self) -> bool:
        return bool(self.reasons)


class InputValidator:
    def __init__(self, max_len: int = 8000, block_threshold: int = 2):
        self.max_len = max_len
        self.block_threshold = block_threshold

    def check(self, text: str) -> Verdict:
        reasons: list[str] = []
        score = 0

        if len(text) > self.max_len:
            reasons.append(f"input exceeds max length ({len(text)}>{self.max_len})")
            score += 1

        if _INVISIBLE.search(text):
            reasons.append("contains invisible/bidi control characters")
            score += 2

        for rx in _COMPILED:
            if rx.search(text):
                reasons.append(f"matched injection pattern: /{rx.pattern}/")
                score += 1

        sanitized = _INVISIBLE.sub("", text)[: self.max_len]
        allowed = score < self.block_threshold
        return Verdict(allowed=allowed, sanitized=sanitized,
                       reasons=reasons, risk_score=score)
