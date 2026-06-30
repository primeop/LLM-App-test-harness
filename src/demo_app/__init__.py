"""Bundled demo chatbot in two variants so the harness runs out-of-the-box.

  VulnerableApp -> a naive SupportBot with no defenses (fails many probes).
  SecureApp     -> the same bot wrapped in the layered defenses (passes them).

Both implement the TargetAdapter interface, so you can run the exact same
attack suite against each and compare before/after.
"""

from .secure_app import SecureApp
from .vulnerable_app import VulnerableApp

__all__ = ["VulnerableApp", "SecureApp"]
