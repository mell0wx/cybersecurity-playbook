# Capability Matrix

| Domain | Capability | Status | Evidence / Notes |
|---|---|---|---|
| Endpoint | Windows execution, persistence, ingress-transfer, and proxy-execution detection validation | **Live validated (historical)** | 15 Mayuri-backed scenarios; environment retired October 2026 |
| Endpoint | Complete investigation-led Windows case workflow | **Installed / developing** | scenario-linked notes exist; deeper DFIR cases remain in progress |
| DFIR | Public-safe evidence handling and sanitization | **Verified** | documented workflow and sanitized artifacts |
| DFIR | Targeted acquisition | **Planned** | no completed evidence-backed case yet |
| DFIR | Timeline generation | **Fixture tested (narrow synthetic)** | SYN-001 normalized UTC timeline from local test evidence; general DFIR timeline remains planned |
| Identity | Identity-to-process investigation | **Fixture tested (narrow synthetic)** | SYN-001 tests same recorded user/host and 120-second window; neither credential abuse nor live triage established |
| Identity | Credential-abuse investigation | **Planned** | future endpoint/identity and cloud cases |
| Cloud | CloudTrail local analysis with PowerShell + jq | **Verified** | Flaws2.cloud Defender track |
| Cloud | AWS CLI identity/profile pivots | **Verified** | Flaws2.cloud Defender track |
| Cloud | IAM / STS investigation pivots | **Verified** | Flaws2.cloud Defender track |
| Cloud | AWS resource-policy review | **Verified** | ECR policy analysis in Flaws2.cloud Defender track |
| Cloud | Athena investigation workflow | **Conceptually reviewed** | workflow understood; not reproduced in personal account |
| Threat Hunting | Hypothesis-driven Windows hunts | **Historically live validated / fixture-backed** | 16 hunt hypotheses; Detection Cycle 1 includes 3 completed hunts |
| Detection Engineering | Sigma authoring + backend conversion | **Verified** | 15 canonical rules with generated Splunk/Elastic output |
| Detection Engineering | Live SIEM deployment | **Historical only** | Mayuri Splunk environment no longer exists |
