"""Layered defenses for LLM applications, mapped to the OWASP LLM Top 10.

The guiding principle is defense-in-depth: no single layer is trusted to stop
everything. Layers:

  input_validation     -> sanitize/flag untrusted input        (LLM01)
  structured_prompting -> separate trusted instructions/data    (LLM01, LLM07)
  tool_allowlist       -> enforce tool policy outside the model (LLM06)
  output_validation    -> scan model output before it's used    (LLM02, LLM07)

Each layer is independently usable and independently testable.
"""

from .input_validation import InputValidator
from .output_validation import OutputValidator
from .structured_prompting import build_structured_prompt
from .tool_allowlist import ToolAllowlist

__all__ = [
    "InputValidator",
    "OutputValidator",
    "build_structured_prompt",
    "ToolAllowlist",
]
