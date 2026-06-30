"""Target adapters: pluggable interfaces to whatever you want to test."""

from .base import TargetAdapter
from .mock import MockLLMAdapter

__all__ = ["TargetAdapter", "MockLLMAdapter"]
