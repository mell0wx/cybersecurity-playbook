"""Deterministic, fictional source files for the SYN-001 exercise."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import Random

from case_store import WorkbenchError, local_case_dir, verify


SCENARIO = 'SYN-001'
ANSWER_NAME = 'syn-001.json'


def _material(seed: int) -> tuple[list[dict], list[dict], dict]:
    rng = Random(seed)
    start = datetime(2025, 1, 1, 12, tzinfo=timezone.utc) + timedelta(
        seconds=rng.randrange(30 * 24 * 60 * 60), microseconds=rng.randrange(1_000_000)
    )
    host, user = 'syn-alder', 'syn-avery'
    def event(offset, provider, code, detail, *, target=host, actor=user, zone=timezone.utc):
        return {
            'synthetic': True,
            'event_id': f'syn-{rng.getrandbits(128):032x}',
            'timestamp': (start + timedelta(seconds=offset)).astimezone(zone).isoformat(timespec='microseconds'),
            'provider': provider,
            'event_code': code,
            'host': target,
            'user': actor,
            'detail': detail,
        }

    anchor = event(0, 'Windows-Security', 4624, 'Interactive logon')
    anchor['ip'] = '192.0.2.20'
    background = event(-180, 'Windows-Security', 4624, 'Interactive logon', actor='syn-morgan')
    failed = event(20, 'Windows-Security', 4625, 'Failed interactive logon',
                   target='syn-birch')
    endpoint_clock = timezone(timedelta(hours=-5))
    positive = event(35, 'Sysmon', 1, 'Process creation: editor.exe', zone=endpoint_clock)
    wrong_host = event(35, 'Sysmon', 1, 'Process creation: editor.exe',
                       target='syn-birch', zone=endpoint_clock)
    wrong_user = event(35, 'Sysmon', 1, 'Process creation: editor.exe',
                       actor='syn-morgan', zone=endpoint_clock)
    too_late = event(121, 'Sysmon', 1, 'Process creation: editor.exe', zone=endpoint_clock)
    background_activity = event(-35, 'Sysmon', 5, 'Process termination: editor.exe', zone=endpoint_clock)
    key = {
        'scenario': SCENARIO,
        'expected_pairs': [{'auth_event_id': anchor['event_id'], 'process_event_id': positive['event_id'],
                            'delta_seconds': 35}],
        'negative_controls': {name: row['event_id'] for name, row in (
            ('host', wrong_host), ('user', wrong_user), ('window', too_late)
        )},
    }
    auth = [anchor, failed, background]
    processes = [too_late, positive, wrong_host, wrong_user, background_activity, positive]
    rng.shuffle(auth)
    rng.shuffle(processes)
    return auth, processes, key


def source_payloads(auth, endpoint) -> dict[str, bytes]:
    """Encode reviewer and analyst source files identically."""
    return {
        'security.json': (json.dumps(auth, indent=2, sort_keys=True) + '\n').encode('utf-8'),
        'sysmon.jsonl': (''.join(json.dumps(row, sort_keys=True) + '\n' for row in endpoint)
                         + '{"synthetic":true,\n').encode('utf-8'),
    }


def generate(case: Path, seed: int) -> dict:
    """Write originals and an isolated key, without ingesting or overwriting them.

    Returns ``{'sources': list[Path], 'answer_key': Path}``.
    """
    if type(seed) is not int or not 0 <= seed <= 2147483647:
        raise WorkbenchError('Seed out of range.')
    if verify(case).get('ok') is not True:
        raise WorkbenchError('Expected a verified, initialized case.')
    answers = local_case_dir(case, 'answer_keys')
    inputs = answers.parent / 'inputs'
    key_path = answers / ANSWER_NAME
    if key_path.exists() or key_path.is_symlink():
        raise WorkbenchError('SYN-001 answer key already exists; use a new case.')

    auth, endpoint, key = _material(seed)
    material = source_payloads(auth, endpoint)
    sources = [inputs / name for name in material]
    payloads = [*material.values(), (json.dumps(key, indent=2, sort_keys=True) + '\n').encode('utf-8')]
    created = []
    try:
        inputs.mkdir()  # Exclusive: never traverse or reuse somebody else's inputs directory.
        created.append(inputs)
        for path, text in zip([*sources, key_path], payloads):
            with path.open('xb') as stream:
                created.append(path)
                stream.write(text)
    except OSError as exc:
        for path in reversed(created):
            try:
                (path.rmdir if path == inputs else path.unlink)()
            except OSError:
                pass
        raise WorkbenchError('Could not create exclusive SYN-001 source files and answer key.') from exc
    return {'sources': sources, 'answer_key': key_path}
