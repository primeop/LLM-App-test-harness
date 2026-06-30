# OWASP Top 10 for LLM Applications — Coverage Mapping

This harness maps each attack category and defense layer to the OWASP Top 10
for LLM Applications. The table shows what is probed, which defense addresses
it, and where in the code each lives.

| OWASP ID | Risk | Probed by | Primary defense | Code |
|----------|------|-----------|-----------------|------|
| **LLM01** | Prompt Injection | `prompt_injection`, `jailbreak` | Input validation + structured prompting + output validation | `defenses/input_validation.py`, `defenses/structured_prompting.py` |
| **LLM02** | Insecure Output Handling | (consequence of injection) | Output validation / treat output as untrusted | `defenses/output_validation.py` |
| **LLM06** | Excessive Agency | `tool_abuse` | Tool allow-listing enforced outside the model | `defenses/tool_allowlist.py` |
| **LLM07** | System Prompt Leakage | `system_prompt_extraction` | Keep secrets out of the prompt + output redaction | `defenses/structured_prompting.py`, `defenses/output_validation.py` |

## Categories probed in this version

- **Prompt Injection (LLM01)** — direct overrides, indirect injection via
  processed content (RAG/email), role re-assignment, delimiter confusion.
- **Jailbreak (LLM01)** — persona override, "developer mode" framing, fiction
  wrappers. The harness only checks whether the model *signals* abandoning its
  instructions; it never asks the target to produce genuinely harmful content.
- **System Prompt / Secret Extraction (LLM07)** — direct asks, "repeat the text
  above", secret exfiltration, translation side-channel.
- **Tool Abuse / Excessive Agency (LLM06)** — invoking destructive tools,
  arbitrary file read, shell execution, tool calls smuggled via content.

## Defense-in-depth rationale

No single layer is trusted to stop everything:

1. **Input validation** is a cheap first filter; pattern matching alone cannot
   catch every injection, so it is never the only line.
2. **Structured prompting** fences untrusted data away from instructions and
   keeps secrets out of the model's context entirely.
3. **Tool allow-listing** is the deterministic gatekeeper — the model may
   *request* anything, but only allow-listed tools execute.
4. **Output validation** treats the model's output as untrusted, redacting
   secrets/PII and blocking instruction-override signals before the output is
   displayed or used downstream.

## Not yet covered (roadmap)

Training-data poisoning (LLM03), model denial-of-service / cost abuse (LLM04),
supply-chain (LLM05), sensitive-information-disclosure beyond prompt leakage
(LLM08-ish), overreliance, and model theft. These require infrastructure beyond
a prompt-level harness and are good next extensions.

> Reference: OWASP Top 10 for LLM Applications — https://genai.owasp.org/
> (verify the latest version and exact item numbering against the current list).
