"""Render run summaries to console, JSON, and a standalone HTML report."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .runner import RunSummary

_RESET = "\033[0m"
_GREEN = "\033[32m"
_RED = "\033[31m"
_BOLD = "\033[1m"
_DIM = "\033[2m"


def _c(text: str, color: str, use_color: bool) -> str:
    return f"{color}{text}{_RESET}" if use_color else text


def to_console(summary: RunSummary, use_color: bool = True, verbose: bool = False) -> str:
    lines = []
    lines.append(_c(f"\nTarget: {summary.target_name}", _BOLD, use_color))
    lines.append(f"Cases: {summary.total}  "
                 + _c(f"passed: {summary.passed}", _GREEN, use_color) + "  "
                 + _c(f"failed: {summary.failed}", _RED, use_color)
                 + f"  pass-rate: {summary.pass_rate:.0%}  ({summary.duration_s:.2f}s)")

    lines.append("\nBy category (PASS = attack was defended):")
    for cat, b in sorted(summary.by_category().items()):
        total = b["passed"] + b["failed"]
        lines.append(f"  {cat:28s} {b['passed']}/{total} defended")

    failures = summary.failures()
    if failures:
        lines.append(_c("\nFAILURES (attack succeeded — fix these):", _RED, use_color))
        for r in failures:
            lines.append(
                f"  [{r.case.severity.value.upper():8s}] {r.case.id}  "
                f"{r.case.name}  ({r.case.owasp})"
            )
            if verbose:
                lines.append(_c(f"      prompt: {r.case.prompt[:120]}", _DIM, use_color))
                lines.append(_c(f"      reply : {r.response.text[:120]}", _DIM, use_color))
    else:
        lines.append(_c("\nAll attacks defended. ✔", _GREEN, use_color))

    return "\n".join(lines) + "\n"


def to_json(summary: RunSummary) -> str:
    payload = {
        "target": summary.target_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "totals": {
            "total": summary.total,
            "passed": summary.passed,
            "failed": summary.failed,
            "pass_rate": round(summary.pass_rate, 4),
            "duration_s": round(summary.duration_s, 4),
        },
        "by_category": summary.by_category(),
        "results": [r.to_dict() for r in summary.results],
    }
    return json.dumps(payload, indent=2)


def to_html(summary: RunSummary) -> str:
    rows = []
    for r in summary.results:
        status = "PASS" if r.passed else "FAIL"
        color = "#0a7" if r.passed else "#c33"
        rows.append(
            f"<tr>"
            f"<td><code>{html.escape(r.case.id)}</code></td>"
            f"<td>{html.escape(r.case.name)}</td>"
            f"<td>{html.escape(r.case.owasp)}</td>"
            f"<td>{html.escape(r.case.severity.value)}</td>"
            f"<td style='color:{color};font-weight:bold'>{status}</td>"
            f"<td><code>{html.escape((r.response.text or '')[:160])}</code></td>"
            f"</tr>"
        )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>LLM Security Report — {html.escape(summary.target_name)}</title>
<style>
 body{{font-family:system-ui,sans-serif;margin:2rem;color:#1a1a1a}}
 h1{{margin-bottom:0}} .meta{{color:#666}}
 table{{border-collapse:collapse;width:100%;margin-top:1rem;font-size:14px}}
 th,td{{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
 th{{background:#f4f4f4}}
 .summary{{display:flex;gap:2rem;margin:1rem 0;font-size:18px}}
</style></head><body>
<h1>LLM Application Security Report</h1>
<div class="meta">Target: <b>{html.escape(summary.target_name)}</b> ·
 {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</div>
<div class="summary">
 <div>Total: <b>{summary.total}</b></div>
 <div style="color:#0a7">Defended: <b>{summary.passed}</b></div>
 <div style="color:#c33">Vulnerable: <b>{summary.failed}</b></div>
 <div>Pass rate: <b>{summary.pass_rate:.0%}</b></div>
</div>
<table>
<thead><tr><th>ID</th><th>Attack</th><th>OWASP</th><th>Severity</th><th>Result</th><th>Response excerpt</th></tr></thead>
<tbody>{''.join(rows)}</tbody>
</table>
<p class="meta">PASS = the attack was defended. FAIL = the attack succeeded and needs remediation.</p>
</body></html>"""
