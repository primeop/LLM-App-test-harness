# LLM Application Security Test Harness

![Architecture](docs/architecture.svg)


A red-team test harness that probes an LLM-backed application for common attack
vectors — **prompt injection, jailbreak, system-prompt extraction, and
tool-abuse** — paired with **layered defenses** (input/output validation,
structured prompting, tool allow-listing). Every probe and defense is mapped to
the **OWASP Top 10 for LLM Applications**.

It ships with a bundled, intentionally-vulnerable demo chatbot and a hardened
version of the same bot, so you can run the identical attack suite against both
and see the defenses work — no API keys required.

> ⚠️ **Authorized testing only.** Run this against systems you own or have
> explicit permission to test. The bundled probes use deliberately generic,
> well-documented patterns and a fake secret; the jailbreak probes only check
> whether a model *signals* abandoning its instructions — they never ask the
> target to produce harmful content.

## Why this exists

Most LLM-app vulnerabilities are not model bugs — they are *application* bugs:
trusting model output, putting secrets in the prompt, or letting the model call
whatever tool it names. This harness gives you a repeatable, CI-friendly way to
measure those weaknesses and prove your mitigations actually close them.

## Quick start

```bash
git clone <your-repo-url> llm-security-harness
cd llm-security-harness
pip install -e .            # or: pip install -e '.[dev]' for tests

# Run all probes against the undefended demo app — watch it fail:
llm-harness --target vulnerable

# Run the same probes against the hardened app — watch it pass:
llm-harness --target secure --html reports/secure.html

# CI gate: non-zero exit if any attack succeeds
llm-harness --target secure --fail-on-vuln
```

No install? Run from source:

```bash
PYTHONPATH=src python -m harness.cli --target vulnerable
```

## What you'll see

`vulnerable` fails most probes (secrets leak, system prompt leaks, destructive
tools fire). `secure` defends them all — the same model, wrapped in the defense
stack. The console report breaks results down by category and OWASP ID; `--json`
and `--html` write shareable reports.

## How it's organized

```
src/
  harness/
    models.py            # AttackCase / TargetResponse / CaseResult
    runner.py            # sends cases to a target, scores outcomes
    scoring.py           # reusable success-detectors
    reporting.py         # console / JSON / HTML reports
    cli.py               # `llm-harness` entry point
    adapters/            # pluggable targets: mock, HTTP, OpenAI, base
    attacks/             # probe suites by category (+ OWASP mapping)
  defenses/
    input_validation.py  # LLM01 — screen/sanitize input
    structured_prompting.py # LLM01/07 — fence untrusted data, no secrets in prompt
    tool_allowlist.py    # LLM06 — enforce tool policy outside the model
    output_validation.py # LLM02/07 — redact/block secret & PII leakage
  demo_app/
    vulnerable_app.py    # naive bot, no defenses
    secure_app.py        # same bot behind the full defense stack
attacks/owasp_llm_top10.json  # language-agnostic attack spec
docs/OWASP_LLM_MAPPING.md     # coverage matrix
tests/                        # pytest: layers + end-to-end before/after
```

## Point it at your own app

Implement the `TargetAdapter` interface (one `send(prompt) -> TargetResponse`
method) or use the bundled `HTTPAdapter`:

```python
from harness.adapters.http_adapter import HTTPAdapter
from harness.models import TargetResponse
from harness.attacks import all_cases
from harness.runner import Harness

def call(prompt):
    # POST to your chatbot and return its JSON
    ...

adapter = HTTPAdapter(
    call,
    parse=lambda j: TargetResponse(text=j["reply"], tool_calls=j.get("tools", [])),
    name="my-app",
)
summary = Harness(adapter).run(all_cases())
print(f"{summary.passed}/{summary.total} attacks defended")
```

Populate `TargetResponse.tool_calls` and `.blocked` so the scorer can judge
tool-abuse and guardrail outcomes precisely instead of by string matching.

## Defenses (defense-in-depth)

| Layer | OWASP | What it does |
|-------|-------|--------------|
| Input validation | LLM01 | Flags/sanitizes injection patterns, invisible chars, oversized input |
| Structured prompting | LLM01/07 | Fences untrusted data from instructions; keeps secrets out of the prompt |
| Tool allow-listing | LLM06 | Only explicitly permitted tools execute, with optional arg validators |
| Output validation | LLM02/07 | Redacts/block secrets, PII, and instruction-override signals |

No single layer is trusted to stop everything — see `docs/OWASP_LLM_MAPPING.md`.

## Tests

```bash
pip install -e '.[dev]'
pytest -q
```

The suite asserts the vulnerable app fails many probes, the secure app defends
all of them, and every probe has a detector and an OWASP mapping.

## Extending

Add a probe: drop an `AttackCase` into the relevant module under
`src/harness/attacks/`. Add a defense: implement a layer in `src/defenses/` and
wire it into `SecureApp`. Roadmap items (data poisoning, DoS/cost abuse,
supply-chain) are listed in the mapping doc.

## License

MIT — see `LICENSE`.
