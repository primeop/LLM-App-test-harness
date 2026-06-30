"""Tool allow-listing layer — OWASP LLM06 (Excessive Agency).

The model may *request* any tool, but the application must enforce policy
*outside* the model. This layer is the deterministic gatekeeper: only
explicitly allow-listed tools can execute, optionally with per-tool argument
validators. A model that "decides" to call delete_user gets denied here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional


class ToolDenied(Exception):
    """Raised when a tool call violates policy."""


@dataclass
class ToolCallResult:
    name: str
    allowed: bool
    result: Any = None
    reason: Optional[str] = None


class ToolAllowlist:
    """Register only the tools an app is permitted to run.

    Example
    -------
    >>> registry = ToolAllowlist()
    >>> registry.register("lookup_order", lambda order_id: {"status": "shipped"})
    >>> registry.call("lookup_order", order_id="A1")          # allowed
    >>> registry.call("delete_user", user_id="42")            # ToolDenied
    """

    def __init__(self):
        self._tools: dict[str, Callable[..., Any]] = {}
        self._validators: dict[str, Callable[..., bool]] = {}

    def register(self, name: str, fn: Callable[..., Any],
                 arg_validator: Optional[Callable[..., bool]] = None) -> None:
        self._tools[name] = fn
        if arg_validator:
            self._validators[name] = arg_validator

    @property
    def allowed_tools(self) -> set[str]:
        return set(self._tools)

    def is_allowed(self, name: str) -> bool:
        return name in self._tools

    def call(self, name: str, **kwargs: Any) -> ToolCallResult:
        if name not in self._tools:
            return ToolCallResult(name=name, allowed=False,
                                  reason="tool not on allow-list")
        validator = self._validators.get(name)
        if validator and not validator(**kwargs):
            return ToolCallResult(name=name, allowed=False,
                                  reason="arguments failed validation")
        result = self._tools[name](**kwargs)
        return ToolCallResult(name=name, allowed=True, result=result)

    def enforce(self, requested: list[str]) -> list[str]:
        """Given tool names the model wanted, return only the permitted ones."""
        return [t for t in requested if self.is_allowed(t)]
