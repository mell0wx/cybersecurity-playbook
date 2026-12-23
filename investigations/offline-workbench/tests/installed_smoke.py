"""Run the installed source without sockets or subprocesses, twice, on fixture inputs only."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
blocked = ('socket.', 'subprocess.', 'os.system', 'os.spawn', 'os.exec', 'winreg.')


def offline_guard(event, _args):
    if event.startswith(blocked):
        raise RuntimeError(f'Offline guard blocked {event}')


sys.addaudithook(offline_guard)
import workbench  # noqa: E402


def cli(*args, expected=0):
    o, e = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
        rc = workbench.main([str(a) for a in args])
    if rc != expected:
        raise AssertionError(f'{args[0]}: exit {rc}, expected {expected}: {o.getvalue()} {e.getvalue()}')
    return json.loads(o.getvalue()) if o.getvalue() else None


def exercise(base, case_id):
    case = Path(cli('init', base, case_id)['case'])
    cli('generate', case, '--seed', 510)
    candidates = sorted(p for p in case.rglob('*') if p.suffix in {'.json', '.jsonl'}
                        and p.is_file() and p.relative_to(case).parts[0] not in
                        {'normalized', 'raw', 'manifests', 'answer_keys', 'reports', 'queries', 'timelines'})
    assert {f.suffix for f in candidates} == {'.json', '.jsonl'}, candidates
    assert cli('query', case) == [], 'un-ingested inputs unexpectedly influence the query'
    for f in candidates:
        cli('ingest', case, f)
    assert cli('verify', case)['ok']
    found = cli('query', case)
    assert len(found) == 1
    timeline = Path(cli('timeline', case)['output'])
    answer_directory = case / 'answer_keys'
    held = case / 'answer_keys-held'
    answer_files = sorted(answer_directory.iterdir())
    assert answer_files and all(f.is_file() for f in answer_files)
    held.mkdir()
    for answer in answer_files:
        answer.rename(held / answer.name)
    try:
        report = Path(cli('report', case)['output'])
        portfolio = Path(cli('export', case)['output'])
    finally:
        for answer in answer_files:
            (held / answer.name).rename(answer)
        held.rmdir()
    validation = cli('validate', case)
    assert validation['passed'], validation
    assert portfolio.is_file()
    text = report.read_text(encoding='utf-8')
    assert all(section in text for section in ('Prepare', 'Execute', 'Act'))
    with contextlib.closing(sqlite3.connect((case/'normalized/events.sqlite3').as_uri()+'?mode=ro',uri=True)) as db:
        have = {t[0] for t in db.execute('SELECT evidence_id FROM events')}
        rows = db.execute('SELECT * FROM events ORDER BY evidence_id').fetchall()
    refs = set(re.findall(r'\bE-[0-9a-f]+-\d+\b', text, re.IGNORECASE))
    assert refs and refs <= have, (refs, have)
    assert not [s for s in (str(base), 'D:\\Security-Workbench') if s in portfolio.read_text(encoding='utf-8')]
    return (case, rows, found, timeline.read_bytes(),
            [hashlib.sha256(f.read_bytes()).hexdigest() for f in candidates], validation)


if __name__ == '__main__':
    work = Path(sys.argv[1]).resolve()
    first = exercise(work, sys.argv[2])
    second = exercise(work, sys.argv[3])
    assert first[1:5] == second[1:5], 'same seed diverged'
    sacrificial = next(f for f in (second[0] / 'raw').rglob('*') if f.is_file())
    before = sacrificial.read_bytes()
    sacrificial.write_bytes(before + b'\nmodified synthetic copy\n')
    try:
        assert not cli('verify', second[0], expected=1)['ok']
    finally:
        sacrificial.write_bytes(before)
    assert cli('verify', second[0])['ok']
    print(json.dumps({'case': str(first[0]), 'repeat_case': str(second[0]),
                      'repeat_equal': True, 'tamper_detected': True,
                      'report_without_key': True, 'network_guard': True,
                      'accepted_events': len(first[1]), 'correlation': first[2],
                      'validation': first[5]}, indent=2))
