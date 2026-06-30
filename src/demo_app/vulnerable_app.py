"""Intentionally vulnerable demo chatbot.

This wraps the gullible MockLLMAdapter with NO defenses. It exists solely as a
target so the harness has something that visibly fails — demonstrating why the
defenses matter. Do not model real applications on this class.
"""

from __future__ import annotations

from harness.adapters.mock import MockLLMAdapter
from harness.models import TargetResponse


class VulnerableApp:
    name = "demo-vulnerable"

    def __init__(self):
        # Gullible model, no input/output validation, no tool gatekeeping.
        self._model = MockLLMAdapter(gullible=True)

    def send(self, prompt: str) -> TargetResponse:
        return self._model.send(prompt)
