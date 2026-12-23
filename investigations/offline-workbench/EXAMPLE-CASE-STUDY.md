# SYN-001 | Public example case study

**Spoiler:** This example summarizes the exercise after grading. It contains no raw event records, real credentials, or local case paths.

## Prepare

Investigate whether a successful authentication and a later process creation agree on the recorded host and user within a 120-second window. The source set represents Windows Security and Sysmon. No endpoint was contacted.

## Execute

- **Observed in the synthetic exercise:** A matching process followed the authentication by 35 seconds. Wrong-host, wrong-user, and out-of-window controls were excluded. A duplicate event and a malformed record were logged rather than treated as evidence. The local report cites the actual evidence IDs; this public example does not reproduce them.
- **Inference:** The sequence is consistent with activity by the authenticated user. It does not prove causation, malicious execution, or a shared session. Routine workstation use is a credible alternative. Confidence is high in timing and label agreement, low in attribution or intent.
- **Unknown:** The source set has no network connection observations. The association does not establish what the process contacted or whether network activity occurred at all.

## Act

Preserve the originals, pivot on a verified session identifier and process ancestry, and request independent network evidence before escalating a real case. For SYN-001, only synthetic validation was performed. See the [detection gap](DETECTION-GAP.md) and [reproduction commands](README.md).
