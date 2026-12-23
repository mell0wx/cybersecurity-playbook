# Offline investigation workbench

A dependency-free Python 3.11+ CLI for one reproducible synthetic investigation: **SYN-001, Suspicious Identity-to-Process Correlation**. It creates local evidence manifests, an SQLite working copy, a UTC timeline, and a PEAK report. No collection agent, dashboard, SIEM, AWS, or model is involved. The project is a fixture-tested training workflow, not a forensic acquisition product or live detection.

## Investigate blind on Windows

In PowerShell, open the workbench source directory and pick unused case and packet names. A trainer can generate and share **only** the four files in the packet, or you can generate it without ever writing an answer key. Use a workspace outside Git and do not rely on it as a backup.

```powershell
Set-Location 'D:\Security-Workbench\app'
$w = 'D:\Security-Workbench'
$packet = Join-Path $w 'analyst-packet-01'
py -3.13 -B workbench.py brief $w 'analyst-packet-01' --seed 510
Get-Content (Join-Path $packet 'analyst-brief.md')

# Verify the handoff before ingesting it.
(Get-Content (Join-Path $packet 'source-checksums.json') -Raw | ConvertFrom-Json).files | ForEach-Object {
    $src = Join-Path $packet $_.name
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $src).Hash.ToLowerInvariant() -ne $_.sha256) {
        throw "Handoff mismatch: $($_.name)"
    }
}

$c = (py -3.13 -B workbench.py init $w 'CASE-2026-101' | ConvertFrom-Json).case
py -3.13 -B workbench.py ingest $c (Join-Path $packet 'security.json')
py -3.13 -B workbench.py ingest $c (Join-Path $packet 'sysmon.jsonl')
py -3.13 -B workbench.py verify $c
py -3.13 -B workbench.py timeline $c
Get-Content (Join-Path $c 'timelines\timeline.json')
```

Write your own conclusion first. Then run `query` and `report` to compare your result with the reference query/report; these commands don't use an answer key. Read `reports\investigation.md`. Run `export` to produce the allowlisted portfolio summary. Never publish the case folder.

```powershell
py -3.13 -B workbench.py query $c
py -3.13 -B workbench.py report $c
py -3.13 -B workbench.py export $c
```

## Instructor validation (after the blind exercise)

Generate a **separate** case with the same seed. `generate` writes the source files and key into different directories; `validate` is the only investigation command that reads the key. For a truly blind exercise, don't inspect the scenario implementation, reference outputs, or instructor directory until you have recorded your finding. The workbench does not provide a security barrier between two files readable by the same operator.

```powershell
$grade = (py -3.13 -B workbench.py init $w 'CASE-2026-102' | ConvertFrom-Json).case
py -3.13 -B workbench.py generate $grade --seed 510
py -3.13 -B workbench.py ingest $grade (Join-Path $grade 'inputs\security.json')
py -3.13 -B workbench.py ingest $grade (Join-Path $grade 'inputs\sysmon.jsonl')
py -3.13 -B workbench.py verify $grade
py -3.13 -B workbench.py validate $grade
```

If `verify` fails, stop: do not replace checksums or write a report to make the case pass. For this synthetic exercise, regenerate the original bytes in a new case and compare. SQLite and checksum manifests are local files, not signed chain-of-custody records. Protect the case directory and don't run simultaneous writers or treat it as an adversarial forensic environment.

## Tests and files

```powershell
py -3.13 -B -m unittest discover -s tests -v
py -3.13 -I -B tests/installed_smoke.py $w CASE-2026-103 CASE-2026-104
```

The smoke test launches the CLI in-process under a Python audit hook that forbids outbound sockets and subprocess creation. It does not modify the host firewall or network connection. It checks repeatability, exercises reporting while the answer key is withheld, and tests deliberate modification of one disposable raw copy before restoring and verifying it.

- `raw/` contains exact-byte snapshots; `manifests/evidence.json` records hashes and ingestion outcomes.
- `normalized/events.sqlite3` is the local analysis database. A normalized row can be traced to its raw snapshot and ordinal, with source time preserved and UTC available for sorting.
- `queries/auth_then_process.sql` in source control is the fixed, read-only correlation. No operator SQL is executed by the workbench. `timelines/` and `reports/` hold derived case output.
- `inputs/` comes from the deterministic instructor generator; `answer_keys/` is for scoring only. Never distribute either case directory wholesale.

This project follows the [repository's evidence handling principles](../../docs/workflows/evidence-handling.md), but the local case manifest is its own versioned format and is not a drop-in replacement for the wider repository schemas. See [scenario authoring](SCENARIO-AUTHORING.md).
