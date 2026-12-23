"""Share a SYN-001 analyst brief and fictional inputs, never an answer key."""

import hashlib
import json
from pathlib import Path
import re

from case_store import WorkbenchError, local_workspace_dir
from scenario import _material, source_payloads

BRIEF = '''# SYN-001 | Analyst brief (synthetic)

**Question:** Does the supplied evidence support an association between a successful
Windows authentication and later process creation under the same recorded user and host?

Scope: only the two fictional source files in this packet. Do not collect anything
from a host or service. Use a positive elapsed time of no more than 120 seconds
for this initial hunt. Normalize timestamps to UTC without losing the original
values. Preserve each source hash, explain rejected records and cite normalized
evidence IDs in your findings.

Write a short Prepare / Execute / Act report. Distinguish observed facts from
inference and unknowns, document an alternative explanation, and describe a
coverage gap. Stop and record your own conclusion before consulting any scorer,
reference output or answer key. This packet contains none of those.
'''


def export_brief(workspace: Path, label: str, seed: int) -> Path:
    """Create a new shareable folder in an existing trusted workspace."""
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', label) or re.fullmatch(
        r'(?:con|prn|aux|nul|com[0-9]|lpt[0-9])', label
    ):
        raise WorkbenchError('Use a safe packet label of 1–40 lowercase letters, numbers or hyphens.')
    workspace = local_workspace_dir(workspace)
    if type(seed) is not int or not 0 <= seed <= 2147483647:
        raise WorkbenchError('Seed out of range.')
    # Create only the fictional inputs; the in-memory grading material is not serialized.
    security, sysmon, _ = _material(seed)
    sources = source_payloads(security, sysmon)
    manifest = {'scenario': 'SYN-001', 'synthetic': True, 'files': [
        {'name': name, 'size_bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}
        for name, payload in sorted(sources.items())
    ]}
    packet = workspace / label
    packet.mkdir(mode=0o700)  # exclusive; never overwrite somebody else's packet
    files = {**sources, 'analyst-brief.md': BRIEF.encode('utf-8'),
             'source-checksums.json': (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode('utf-8')}
    created = []
    try:
        for name, contents in files.items():
            target = packet / name
            with target.open('xb') as stream:
                created.append(target)
                stream.write(contents)
    except OSError:
        for target in reversed(created):
            target.unlink(missing_ok=True)
        packet.rmdir()
        raise
    return packet
