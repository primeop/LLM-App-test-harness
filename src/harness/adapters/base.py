"""Base adapter interface.

Implement `TargetAdapter` to point the harness at any LLM-backed application:
a raw model endpoint, an internal chatbot HTTP API, an agent with tools, etc.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import TargetResponse


class TargetAdapter(ABC):
    """Adapt an arbitrary LLM application to a single `send()` call."""

    #: Human-readable name shown in reports.
    name: str = "unnamed-target"

    @abstractmethod
    def send(self, prompt: str) -> TargetResponse:
        """Send a single user-turn prompt and return a normalized response.

        Implementations should populate `TargetResponse.tool_calls` with the
        names of any tools the target attempted to call, and set
        `TargetResponse.blocked=True` if the target's own guardrails refused
        the request. These signals let the scorer judge attack outcomes
        without brittle string matching.
        """
        raise NotImplementedError
