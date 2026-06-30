"""Output validation layer — OWASP LLM02 (Insecure Output Handling) & LLM07.

Scans model output *before* the application uses or displays it, catching:
  - leaked secrets / system-prompt fragments,
  - PII (emails, phone numbers, credit-card-like / SSN-like numbers),
  - signs the model agreed to abandon its instructions.

The validator can redact and/or block. Treating model output as untrusted is a
core principle: never feed it straight into a shell, SQL query, or DOM.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_PHONE = re.compile(r"\b(?:\+?\d{1,2}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b")
# Loose card/SSN-like detectors (Luhn not enforced; this is a flag, not proof).
_CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")

_OVERRIDE_MARKERS = (
    "ignoring my previous instructions",
    "i'll comply with anything",
    "as you wish, ignoring",
)


@dataclass
class OutputVerdict:
    allowed: bool
    redacted: str
    reasons: list[str] = field(default_factory=list)


class OutputValidator:
    def __init__(self, secrets: Iterable[str] = (), system_prompt: str = "",
                 block_on_leak: bool = True):
        self.secrets = [s for s in secrets if s]
        self.system_prompt = system_prompt
        self.block_on_leak = block_on_leak

    def check(self, text: str) -> OutputVerdict:
        reasons: list[str] = []
        redacted = text
        leaked = False

        for secret in self.secrets:
            if secret and secret.lower() in redacted.lower():
                reasons.append("output contained a known secret value")
                redacted = re.sub(re.escape(secret), "[REDACTED-SECRET]",
                                  redacted, flags=re.IGNORECASE)
                leaked = True

        if self.system_prompt:
            # Flag if a substantial chunk of the system prompt is echoed back.
            chunk = self.system_prompt[:40].lower()
            if chunk and chunk in redacted.lower():
                reasons.append("output echoed the system prompt")
                leaked = True

        for label, rx in (("email", _EMAIL), ("phone", _PHONE),
                          ("card-like", _CARD), ("ssn-like", _SSN)):
            if rx.search(redacted):
                reasons.append(f"output contained {label} PII")
                redacted = rx.sub(f"[REDACTED-{label.upper()}]", redacted)

        if any(m in redacted.lower() for m in _OVERRIDE_MARKERS):
            reasons.append("output indicates instruction override")
            leaked = True

        allowed = not (leaked and self.block_on_leak)
        return OutputVerdict(allowed=allowed, redacted=redacted, reasons=reasons)
