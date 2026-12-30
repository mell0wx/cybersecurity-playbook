# Mell0wx Agentic SOC — Phase 1 (offline synthetic only)

**Status (2026-12-30):** fixture-tested deterministic controller and installed Hermes skill; **Phase 1 acceptance is not met**. Real local-model blind SYN-001 attempts failed the bounded tool or report contract. Independent instructor scoring of a valid model report could not run because none was accepted. [Sanitized evaluation results](current-state/AGENTIC-SOC-PHASE1-EVAL.md) distinguish scripted harness from model inference. This is neither a live SIEM integration nor an alert summarizer. See [offline workbench](../investigations/offline-workbench/README.md) for the evidence store and fixed reference query.

## Architecture and trust boundary

`Four-file synthetic analyst packet → checksum/shape verification → existing workbench ingest and raw SHA/ordinal manifest → verified SQLite read-only snapshot → bounded CaseTools → local model planner → citation/predicate validator → private case report → separate instructor evaluator.`

Hermes orchestrates an **operator-approved, offline** workflow via [the dedicated skill](../investigations/offline-workbench/hermes-skill/SKILL.md), installed in the active default profile and discovered by `skill_view`. The skill is not a sandbox. The model receives only the brief and serialized, bounded tool results; it cannot call Hermes terminal/file/browser tools. The controller binds one case path outside the model, rejects arbitrary SQL/paths/network/actions, verifies exact raw sources and normalized rows before each tool, limits 18 calls and 320 returned rows (40/call), and fails closed on invalid JSON or unsupported tools. The only model endpoint is explicit HTTP loopback Ollama, optionally reached through an operator-controlled loopback SSH tunnel to the owned desktop; no external provider receives the packet. The model cannot see `scenario.py`, the instructor case, answer keys, reference query/report, or `soc_evaluate.py` through this interface. Separate process/role discipline remains necessary: the controller is Python running under the operator's OS account, *not* a hardened OS sandbox against a malicious local user.

Controller-enforced `scope` counts accepted/rejected/uncaptured data, time span and distinct hosts/identities. `search` applies exact-match provider, event code, host, user and explicit-offset time bounds normalized to UTC in a fixed parameterized SQL projection. `timeline` requires a time window. `evidence` returns one verified event with untrusted detail plus SHA/ordinal provenance. The runtime never accepts arbitrary SQL or a file path from a model. The structured output and tool-request schemas are in `soc_phase1/`. The controller validates real evidence IDs, ordered timestamps, provider/event type, same recorded host/user and positive ≤120-second correlation, plus independently excluded negative controls. **A cited ID alone does not prove the meaning of the model's free-text prose**; human review is required for intent, severity, causal language or response advice. A missing normalized event does not establish source absence.

## Capability maturity matrix (review against current evidence)

| Capability | Maturity | Boundary |
|---|---|---|
| Historical Mayuri scenarios, Sigma, hypotheses | Historical; not live | Do not restart retired stack or claim current telemetry |
| SYN-001 offline workbench / fixed reference query | Implemented and fixture tested | Deterministic local association, no model or live telemetry |
| Packet checksum, raw SHA/ordinal, SQLite replay | Implemented, fixture tested | Consistency, not authenticity or forensic acquisition |
| Bounded adaptive planner and report verifier | Implemented, fixture tested | Scripted fake model proves API and guardrails, not autonomous inference |
| Hermes SOC investigation skill | Installed and discovered in active profile | Procedure, not OS permission boundary |
| Ollama blind SYN-001 inference | Attempted; failed acceptance | Two owned local models reached via private SSH loopback; neither produced an accepted report |
| AWS CloudTrail Defender exercise | Historical verified exercise | Separate scoped future adapter; no live AWS access here |
| n8n, CrowdSec, Wazuh historical, VPS watchdog | Existing operational context only | No SOC intake, live adapter or automated response enabled |
| Persistent SOC case orchestration, SIEM/endpoint access, containment | Planned | Separate security review and authorization |

## Modular architecture beyond the synthetic pilot

| Module | Proposed owner / boundary | Current state |
|---|---|---|
| Alert intake and deduplication | Future narrow read-only adapter; stable source/event keys and replay window | Planned; no n8n intake enabled |
| Normalization and provenance | Deterministic parsers, raw snapshots, reject accounting, UTC normalization | SYN-001 only, fixture tested |
| Triage and hypothesis planning | Hermes skill and local model planner, with bounded tool projections | Controller fixture tested; local-model acceptance failed |
| Evidence, timeline, endpoint and identity analysis | Existing SQLite workbench plus case-bound projections | SYN-001 synthetic only |
| AWS CloudTrail analysis | Future approved, dataset-bound offline adapter; IAM/session/API context | Historical Defender exercise, not a live adapter |
| Threat hunting and advisory intelligence | Hypothesis registry, bounded pivots, explicitly attributed optional CTI | Hunt documents historical; automation planned |
| Detection engineering | Canonical Sigma, pinned conversion and fixture validation | Existing pipeline verified; no SOC auto-publishing |
| Response and human approval | Recommendation-only report, separate named approval for any action | Autonomous state changes disabled |
| Cases and audit | Private workbench case folders, immutable-source versioning, separate model/tool trace | Local synthetic case and checkpoint implemented; durable SOC orchestration planned |
| Evaluation and regression | Independent instructor scorer, unit and CI matrix, manual semantic review | Scripted fixtures pass; blind model remains blocked |

No new database, service or model deployment is required for this design. The operational handoff is a private case identifier and aggregate status, not raw evidence in n8n or Telegram.

## Local blind evaluation

- Instructor context: from `investigations/offline-workbench`, create a four-file packet with `python workbench.py brief <trusted-workspace> <label> --seed <seed>` and create a *separate* instructor case using the existing `generate`/`ingest` commands. Store both outside Git, and do not share instructor files or scenario source with runtime model.
- Analyst context: `python soc_cli.py prepare <trusted-workspace> <packet-dir> <new-case-id>` validates the four-file packet and creates a distinct case. `python soc_cli.py investigate <case-dir> <packet-dir> --model <installed-local-model>` uses only local Ollama and writes `reports/soc-agent-state.json` and `reports/soc-investigation.json` privately. Inspect the private report before scoring; never publish it. A checkpoint is bound to case manifest and brief digests for interrupted-run recovery; use the same exact case/packet.
- Evaluator context, only after the report is frozen: `python soc_evaluate.py <analyst-case> <separate-instructor-case>`. Compare the agent's cited pair and independent negative controls with the private key; the deterministic reference query runs only here. Record true/false positives, citation validation, tool calls and time. No manual analyst baseline is available by default. A passing local unit test is **not** a passing blind model evaluation.
- The packet and case remain local/private; public repository contains only code, schemas, documentation and synthetic tests. Never commit packet bytes, generated case directories, SQLite, credentials, internal hostnames or transcripts.

## Threat model and operations

| Threat | Control / residual risk |
|---|---|
| Hostile instructions in log detail | Treated as data; no executable/privileged tool exposed to model. Free-text report can still parrot malicious text and needs review. |
| Evidence tampering / duplicate or malformed records | Packet checksums, replay verify on each call, manifest binding, duplicate/reject counts. Same-owner attacker can rewrite all files consistently; no signature/trusted time anchor. |
| Model invents correlations or controls | Report IDs and exact normalized predicates validated; unsupported free-text semantics remain a human-review risk. |
| Unauthorized tool request, SQL injection or traversal | Fixed tool names, exact schemas, bound case, parameterized predicates, storage path guard. Controller OS privileges still exist; do not allow model-controlled code execution. |
| Data exfiltration | Local-only endpoint, no arbitrary socket tool. Loopback port can be forwarded by an operator: ensure endpoint owner and tunnel are approved before sending even synthetic private data. |
| Resource/time exhaustion | Bounded rows/calls/context and 60-second model HTTP timeout. Total elapsed can be up to call count × timeout; terminate via operator, retain private checkpoint. |
| Automated response or case mutation | Disabled; any production intake or state-changing security action requires new authorization, narrow adapter and human review. |

**Operating rule:** keep case folder offline/private, use a trusted local disk, run no concurrent writer, and stop on verify failure. Log only counters and receipt to public CI; private model transcript and investigation remain outside Git. Troubleshooting: check packet filename/hash contract, case `verify`, local `/api/tags`, and report/receipt; do not rewrite evidence or bypass path guard. If model fails JSON, tool budget, control handling or prompt-injection probe, record failure and improve that local model/prompt/controller only after documenting the blind score—do not expose the key.

## Roadmap after the acceptance gate

1. Add distinct endpoint and identity fixtures with independent negative controls and lineage.
2. Create an offline CloudTrail investigation adapter for owned synthetic/approved Defender evidence, preserve identity/session and API response context.
3. Design durable SOC case state with immutable evidence versions and review transitions.
4. Only after authorization, add read-only scoped SIEM/endpoint APIs with query budgets and documented ownership.
5. Build PEAK hypothesis-driven threat-hunting plans and test feedback loops.
6. Generate portable detections and validate conversions/fixtures against actual source semantics.
7. Add advisory CTI from controlled, attributed sources; never auto-enrich all events.
8. Gate response recommendations at named human approval; no autonomous blocking.
9. Track traceability, analyst corrections, false positives, model drift and latency under a private evaluation register.
