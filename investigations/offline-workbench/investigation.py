"""Local, predefined correlation and evidence-backed SYN-001 artifacts."""

import json
import os
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile

from case_store import WorkbenchError, connect_read, ingestion_coverage, local_case_dir, read_answer_json, verify
from scenario import ANSWER_NAME, SCENARIO


RULE_PATH = Path(__file__).resolve().parent / 'queries' / 'auth_then_process.sql'
COUNT_PATH = RULE_PATH.with_name('auth_then_process_count.sql')
WINDOW_SECONDS = 120
MAX_MATCHES = 1_000
AUTH_PROVIDER, AUTH_CODE = 'Windows-Security', 4624
PROCESS_PROVIDER, PROCESS_CODE = 'Sysmon', 1
PAIR_FIELDS = ('auth_event_id', 'process_event_id', 'delta_seconds')
METHOD = (
    f'{AUTH_PROVIDER} {AUTH_CODE} (successful logon) followed by '
    f'{PROCESS_PROVIDER} {PROCESS_CODE} (process creation) on the same recorded host and user, '
    f'more than 0 and at most {WINDOW_SECONDS} seconds later.'
)


def _assert_integrity(case: Path) -> None:
    if verify(case).get('ok') is not True:
        raise WorkbenchError('Case verification failed; no investigation artifact was generated.')


@contextmanager
def _snapshot(case: Path, *, verify_first: bool = False):
    if verify_first:
        _assert_integrity(case)
    try:
        with closing(connect_read(case)) as connection:
            if not connection.in_transaction:
                connection.execute('BEGIN')
            yield connection
    except (sqlite3.Error, OSError) as exc:
        raise WorkbenchError('Could not read the local investigation data.') from exc


class _MatchLimitError(WorkbenchError):
    """The complete set of pair details exceeds the investigation limit."""


def _rule_params() -> dict:
    return {
        'auth_provider': AUTH_PROVIDER, 'auth_code': AUTH_CODE,
        'process_provider': PROCESS_PROVIDER, 'process_code': PROCESS_CODE,
        'window_us': WINDOW_SECONDS * 1_000_000,
    }


def _query(connection: sqlite3.Connection) -> list[dict]:
    sql = RULE_PATH.read_text(encoding='utf-8')
    params = dict(_rule_params(), limit_with_sentinel=MAX_MATCHES + 1)
    matches = []
    for row in connection.execute(sql, params):
        if len(matches) == MAX_MATCHES:
            raise _MatchLimitError(f'Matching pairs exceed the limit of {MAX_MATCHES}; no partial results were reported.')
        match = dict(row)
        whole, fraction = divmod(match.pop('delta_us'), 1_000_000)
        match['delta_seconds'] = whole + fraction / 1_000_000 if fraction else whole
        matches.append(match)
    return matches


def _match_count(connection: sqlite3.Connection) -> int:
    sql = COUNT_PATH.read_text(encoding='utf-8')
    return connection.execute(sql, _rule_params()).fetchone()[0]


def query(case: Path) -> list:
    """Return matching auth/process pairs with timestamps, evidence IDs and elapsed seconds."""
    with _snapshot(case, verify_first=True) as connection:
        matches = _query(connection)
        _check_references(connection, matches)
        return matches


def _artifact(case: Path, folder: str, name: str, text: str) -> Path:
    directory = local_case_dir(case, folder)
    target = directory / name
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise WorkbenchError('Investigation artifact path must be a regular local file.')
    temp = None
    try:
        with NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n', dir=directory,
                                prefix=f'.{name}.', delete=False) as stream:
            temp = Path(stream.name)
            stream.write(text)
        os.replace(temp, target)
        temp = None
    except OSError as exc:
        raise WorkbenchError('Could not write the investigation artifact.') from exc
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return target


def _json(data: dict) -> str:
    return json.dumps(data, indent=2, sort_keys=True) + '\n'


def timeline(case: Path) -> Path:
    """Write a private, UTC-ordered projection of all normalized observations."""
    with _snapshot(case, verify_first=True) as connection:
        entries = [dict(row) for row in connection.execute('''
            SELECT evidence_id, event_id, timestamp_utc, source_timestamp, provider,
                   event_code, host, user, source_sha256, ordinal, ip
            FROM events ORDER BY timestamp_utc, event_id
        ''')]
    return _artifact(case, 'timelines', 'timeline.json', _json({'events': entries}))


def _check_references(connection: sqlite3.Connection, matches: list[dict]) -> None:
    for match in matches:
        for prefix, provider, code in (
            ('auth', AUTH_PROVIDER, AUTH_CODE), ('process', PROCESS_PROVIDER, PROCESS_CODE),
        ):
            parameters = (match[f'{prefix}_event_id'], match[f'{prefix}_evidence_id'],
                          match[f'{prefix}_timestamp_utc'], provider, code)
            if not all(parameters[:3]) or connection.execute('''
                SELECT 1 FROM events
                 WHERE event_id = ? AND evidence_id = ? AND timestamp_utc = ?
                   AND provider = ? AND event_code = ?
            ''', parameters).fetchone() is None:
                raise WorkbenchError('A finding does not resolve to its cited normalized evidence.')


def _code(value) -> str:
    # Keep even unusual stored identifiers inert on the Markdown surface.
    quoted = json.dumps(value, ensure_ascii=True).replace('`', r'\u0060')
    return f'`{quoted}`'


def report(case: Path) -> Path:
    """Prepare, execute and recommend actions; do not consult the answer key."""
    with _snapshot(case, verify_first=True) as connection:
        matches = _query(connection)
        _check_references(connection, matches)
        row_count, network_rows = connection.execute('''
            SELECT COUNT(*), COUNT(CASE WHEN provider = ? AND event_code = ? THEN 1 END)
            FROM events
        ''', (PROCESS_PROVIDER, 3)).fetchone()
        rejected_records, rejected_files, uncaptured = ingestion_coverage(case, connection)

    lines = [
        '# SYN-001 | Offline synthetic investigation', '',
        '## Prepare', '',
        'Scope: verified local, synthetic observations only. Question: did process creation follow a successful logon under the same recorded host and user?',
        '', f'Detection: {METHOD}', '',
        '## Execute', '', '### Facts', '',
        f'- Examined {row_count} normalized observations and found {len(matches)} matching pairs.',
    ]
    for row in matches:
        lines.append(
            f"- Process creation followed a successful logon by {row['delta_seconds']} seconds. "
            f"Logon evidence {_code(row['auth_evidence_id'])}, event {_code(row['auth_event_id'])} at "
            f"{_code(row['auth_timestamp_utc'])}; process evidence {_code(row['process_evidence_id'])}, "
            f"event {_code(row['process_event_id'])} at {_code(row['process_timestamp_utc'])}."
        )
    if network_rows:
        lines.append('- Sysmon network connection observations were accepted into the normalized set but not correlated by this rule.')
    else:
        lines.append('- No Sysmon network connection observations (event 3) were accepted into the normalized set; this is not proof that no network activity occurred.')
    lines.extend([
        f'- Rejected records in captured sources: {rejected_records}.',
        f'- Captured source-level rejects: {rejected_files}.',
        f'- Uncaptured source attempts: {uncaptured}.',
    ])
    inference = (
        'High confidence in the recorded sequence; low confidence that the logon caused the process. '
        'Routine activity by the signed-in user or another session recorded under the same identity could explain it.'
        if matches else
        'No normalized pair satisfies this rule. This does not rule out similar activity outside the window or in uncollected telemetry.'
    )
    lines.extend([
        '', '### Inferences', '', f'- {inference}',
        '', '### Unknowns', '',
        '- The sequence does not establish process intent, session linkage, network activity, or completeness of collection.',
        '', '## Act', '',
        '- Human review: check logon/session identifiers and process ancestry, then seek independent network or endpoint telemetry before escalating. No response actions were taken.',
        '', '## Knowledge', '',
        '- Preserve source evidence and record telemetry coverage separately from rule results. Re-test known positives and independent negatives after changing the rule.',
    ])
    return _artifact(case, 'reports', 'investigation.md', '\n'.join(lines) + '\n')


def _key(case: Path) -> tuple[list[dict], dict]:
    path = local_case_dir(case, 'answer_keys') / ANSWER_NAME
    key = read_answer_json(path)
    if not isinstance(key, dict) or key.get('scenario') != SCENARIO:
        raise WorkbenchError('Invalid SYN-001 answer key.')
    pairs = key.get('expected_pairs')
    controls = key.get('negative_controls')
    if (not isinstance(pairs, list) or len(pairs) != 1 or not isinstance(pairs[0], dict)
            or set(pairs[0]) != set(PAIR_FIELDS) or type(pairs[0]['delta_seconds']) is not int
            or not isinstance(controls, dict) or set(controls) != {'host', 'user', 'window'}):
        raise WorkbenchError('Invalid SYN-001 answer key.')
    ids = [pairs[0]['auth_event_id'], pairs[0]['process_event_id'], *controls.values()]
    if not all(isinstance(value, str) and value.strip() for value in ids) or len(set(ids)) != len(ids):
        raise WorkbenchError('Invalid SYN-001 answer key event identifiers.')
    return pairs, controls


def _check_controls(connection: sqlite3.Connection, match: dict, controls: dict) -> bool:
    auth_host, auth_user = connection.execute(
        'SELECT host, user FROM events WHERE event_id = ?', (match['auth_event_id'],)
    ).fetchone()
    auth_time = datetime.strptime(match['auth_timestamp_utc'], '%Y-%m-%dT%H:%M:%S.%fZ')
    for dimension, event_id in controls.items():
        row = connection.execute('''
            SELECT host, user, timestamp_utc FROM events
             WHERE event_id = ? AND provider = ? AND event_code = ?
        ''', (event_id, PROCESS_PROVIDER, PROCESS_CODE)).fetchone()
        if row is None:
            return False
        host, user, timestamp = row
        elapsed = datetime.strptime(timestamp, '%Y-%m-%dT%H:%M:%S.%fZ') - auth_time
        within = timedelta(0) < elapsed <= timedelta(seconds=WINDOW_SECONDS)
        excluded_by = {name for name, differs in (
            ('host', host != auth_host), ('user', user != auth_user), ('window', not within),
        ) if differs}
        if excluded_by != {dimension}:
            return False
    return True


def validate(case: Path) -> dict:
    """Compare the computed findings with the separate exercise key, failing closed."""
    try:
        with _snapshot(case, verify_first=True) as connection:
            expected, controls = _key(case)
            matches = _query(connection)
            _check_references(connection, matches)
            actual = [{name: match[name] for name in PAIR_FIELDS} for match in matches]
            if actual != expected:
                return {'passed': False, 'reason': 'Computed pairs do not match the answer key.'}
            if not _check_controls(connection, matches[0], controls):
                return {'passed': False, 'reason': 'Negative controls are missing or fail the wrong predicates.'}
    except _MatchLimitError as exc:
        return {'passed': False, 'reason': str(exc)}
    except (WorkbenchError, OSError, UnicodeError, json.JSONDecodeError):
        return {'passed': False, 'reason': 'Could not verify the case or read a valid answer key.'}
    return {'passed': True, 'positive_matches': len(matches),
            'negative_controls_excluded': sorted(controls), 'delta_seconds': actual[0]['delta_seconds']}


def export(case: Path) -> Path:
    """Write only allowlisted aggregate and static fields, never private report content."""
    with _snapshot(case, verify_first=True) as connection:
        match_count = _match_count(connection)
    payload = {
        'scenario': SCENARIO,
        'synthetic': True,
        'method': METHOD,
        'match_count': match_count,
        'limitations': 'Only accepted normalized observations were examined. A correlation does not establish causation or intent.',
    }
    markdown = f'''# SYN-001 | Offline identity-to-process investigation

**Scope:** Synthetic Windows Security and Sysmon evidence only. No live validation.

## Method

{METHOD}

## Observation and inference

The rule counted {match_count} matching pair(s). A match establishes temporal
agreement of the recorded host and identity, not causation or process intent.
Routine workstation activity could produce the same association.

## Limitations and follow-up

Only accepted normalized observations were examined. Validate session identifiers, process
ancestry and independent network evidence before assigning incident severity.
The public export omits raw events, identities, timestamps and case paths.
'''
    _artifact(case, 'reports', 'portfolio.md', markdown)
    return _artifact(case, 'reports', 'portfolio.json', _json(payload))
