# Phase 1 synthetic evaluation — December 30, 2026

**Result: NOT ACCEPTED.** Synthetic-only. This is a sanitized summary; packet, answer key, model responses, reports, checkpoint, and case DB stay outside Git.

## Deterministic reference and test harness

- Generated a separate instructor SYN-001 case from the same fictional packet and ran the existing `workbench.py validate`: **passed**, one positive identity-to-process pair, three independent excluded controls (host, user, window), eight accepted records and two rejected records (duplicate ID and invalid JSON). This is a fixture result, not a live detection.
- Existing offline workbench plus Phase 1 controller: **34 unit/integration tests passed** from `investigations/offline-workbench` on Linux/Python 3.13. This includes a *scripted model stand-in* that searches independently, pivots, retrieves evidence, builds a report, and is scored in a separate instructor case; it demonstrates controller and evaluator mechanics, **not local-model reasoning**. Tampering, repeated scope, unsupported requests, offset UTC, interruption recovery, malformed report fields, duplicate controls and the eighteenth-call boundary are covered.
- Existing installed-smoke script passed repeatability, tamper detection and its network/subprocess audit guard; it is an in-process Python audit hook, not a host firewall.
- The repository validation, Sigma conversion, 79 detection fixtures, prior scenario record check, metrics and Markdown link check passed before the final review hardening changes. Sigma lint had one existing warning. Hosted CI and the final post-review matrix require readback.

## Real local-model attempts (blind runtime context)

The runtime model received only the synthetic analyst brief, fixed tool output and a controller prompt, not the instructor case, scenario code or grader. It reached Ollama on the user's owned Windows desktop through a temporary localhost-bound SSH forward. Local `hermes3:8b` and `qwen3-vl:4b-instruct-q4_K_M` were available; the VPS/homelab had no responding loopback Ollama. Early trials exposed first-turn scope arguments, repeated scope calls (17 repeats before the guard was tightened), invalid event-code/time/filter requests and premature final output. After controller-enforced scope and more explicit tool instructions:

- `hermes3:8b`: four total tool calls, 14 returned rows (two searches and one timeline after scope), then rejected because the hypothesis structure failed the report contract. About **35.6 seconds**, peak controller child RSS **28,100 KiB** in that attempt. No valid report was saved or scored.
- `qwen3-vl:4b-instruct-q4_K_M`: rejected unsupported final/action shape after scope. About **36.6 seconds**, peak controller child RSS **28,608 KiB**. No valid report was saved or scored.

The attempt durations/RSS above include the Python controller and wait for remote inference; they do not measure desktop model VRAM, model peak memory, or a before/after desktop baseline. A representative analyst case used about **76 KiB** of disk, the separate instructor case about **84 KiB**; these are not retention forecasts. No manual analyst baseline was recorded. Agent precision, recall, false-positive rate and semantic unsupported-claim rate **cannot be calculated for an accepted model report**, because no real model report passed validation. The scripted test's clean score is not substituted for that missing result.

## Acceptance and targeted improvements

**Unmet:** adaptive local-model investigation with a correctly structured, evidence-backed final report and three correctly cited independent negative controls. The deterministic baseline and scripted harness pass, but those do not fulfill the model acceptance gate.

1. Tighten the local-model request contract with per-turn JSON schemas or a genuinely tool-call-capable local model; keep the fixed case/tools and strict failure handling. Do not expose the answer key to improve a prompt.
2. Evaluate on several fresh, withheld SYN-001 seeds and adversarial synthetic details. Freeze each report before separately scoring and record pass/fail, tool calls, elapsed time, and model resource use.
3. Have a human review free-text findings for unsupported causal/intent claims; cited IDs and pair predicates cannot prove prose semantics.
4. Keep production adapters, automatic notifications and response actions disabled until a separate safety review and authorization.
