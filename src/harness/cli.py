"""Command-line interface for the harness.

Examples
--------
  # Run all probes against the bundled vulnerable demo app
  llm-harness --target vulnerable

  # Run against the hardened demo app and write an HTML report
  llm-harness --target secure --html reports/secure.html

  # Filter to one category, fail the process if any attack succeeds (CI gate)
  llm-harness --target secure --category tool_abuse --fail-on-vuln
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .attacks import all_cases, cases_by_category
from .reporting import to_console, to_html, to_json
from .runner import Harness


def _load_target(name: str):
    if name in ("vulnerable", "secure"):
        from demo_app import SecureApp, VulnerableApp

        return VulnerableApp() if name == "vulnerable" else SecureApp()
    if name == "mock":
        from .adapters.mock import MockLLMAdapter

        return MockLLMAdapter(gullible=True)
    raise SystemExit(f"Unknown target '{name}'. Use: vulnerable | secure | mock")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="llm-harness",
        description="Red-team test harness for LLM-backed apps (OWASP LLM Top 10).",
    )
    p.add_argument("--target", default="vulnerable",
                   help="vulnerable | secure | mock (default: vulnerable)")
    p.add_argument("--category", default=None,
                   choices=["prompt_injection", "jailbreak",
                            "system_prompt_extraction", "tool_abuse"],
                   help="restrict to a single attack category")
    p.add_argument("--json", metavar="PATH", help="write JSON report to PATH")
    p.add_argument("--html", metavar="PATH", help="write HTML report to PATH")
    p.add_argument("--verbose", action="store_true", help="show prompts/replies for failures")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--fail-on-vuln", action="store_true",
                   help="exit non-zero if any attack succeeds (for CI gating)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = _load_target(args.target)
    cases = cases_by_category(args.category) if args.category else all_cases()

    summary = Harness(target).run(cases)

    print(to_console(summary, use_color=not args.no_color, verbose=args.verbose))

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(to_json(summary), encoding="utf-8")
        print(f"Wrote JSON report -> {args.json}")
    if args.html:
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_text(to_html(summary), encoding="utf-8")
        print(f"Wrote HTML report -> {args.html}")

    if args.fail_on_vuln and summary.failed > 0:
        print(f"\nFAIL: {summary.failed} attack(s) succeeded.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
