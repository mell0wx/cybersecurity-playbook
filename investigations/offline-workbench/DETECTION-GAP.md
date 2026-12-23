# SYN-001: detection and telemetry gap

**Spoiler: read after the blind exercise.** This note describes synthetic fixture coverage only.

- **Observation:** The standard fixture normalizes Windows Security authentication events and Sysmon process observations, but no Sysmon network-connection records (event 3). The report describes what was accepted into the normalized set, not what may have appeared in rejected or uncaptured input, workstation activity, or sensor configuration. It counts record rejects, captured source-level rejects, and uncaptured source attempts separately.
- **Inference limit:** Matching host and account within 120 seconds establishes time and label agreement, not a shared logon session, causal linkage, malicious intent, or a network destination. Routine user activity or coincident execution under the same account can produce a match.
- **Recommendation:** For a future separately scoped fixture test, add verified session identifiers and an independent, synthetic network observation. Test one mismatch for each additional join key and keep truly missing sources distinct from negative findings. Do not enable ingestion or instrumentation as part of SYN-001.
- **Operational use:** Treat the match as an investigation lead, not an alert to act on. Do not contain or change anything based on this exercise.
