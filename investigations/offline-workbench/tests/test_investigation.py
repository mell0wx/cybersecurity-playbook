import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import investigation
import scenario
from case_store import WorkbenchError, connect_read, ingest, init_case


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name).resolve()
        self.case = init_case(self.workspace, 'exercise')

    def generate(self, seed=42):
        return scenario.generate(self.case, seed)

    def populate(self):
        artifacts = self.generate()
        auth, endpoint = [ingest(self.case, path) for path in artifacts['sources']]
        self.assertEqual((auth['accepted'], endpoint['accepted']), (3, 5))
        lines = artifacts['sources'][1].read_text().splitlines()
        seen = set()
        duplicates = []
        for ordinal, line in enumerate(lines[:-1], 1):
            event_id = json.loads(line)['event_id']
            if event_id in seen:
                duplicates.append(ordinal)
            seen.add(event_id)
        self.assertEqual(len(duplicates), 1)
        self.assertEqual(endpoint['rejections'], [
            {'ordinal': duplicates[0], 'reason': 'duplicate_event_id'},
            {'ordinal': len(lines), 'reason': 'invalid_json'},
        ])
        return artifacts

    def test_generation_is_deterministic_case_local_and_exclusive(self):
        first = self.generate()
        other = init_case(self.workspace, 'other')
        second = scenario.generate(other, 42)
        third = scenario.generate(init_case(self.workspace, 'third'), 43)
        self.assertEqual({p.suffix for p in first['sources']}, {'.json', '.jsonl'})
        self.assertTrue(all(p.parent == self.case / 'inputs' for p in first['sources']))
        self.assertEqual(first['answer_key'].parent, self.case / 'answer_keys')
        for a, b, c in zip(first['sources'], second['sources'], third['sources']):
            self.assertEqual(a.read_bytes(), b.read_bytes())
            self.assertNotEqual(a.read_bytes(), c.read_bytes())
        self.assertEqual(first['answer_key'].read_bytes(), second['answer_key'].read_bytes())
        self.assertEqual(investigation.query(self.case), [])
        with self.assertRaises(WorkbenchError):
            self.generate()

    def test_generation_refuses_symlinked_inputs_without_writing(self):
        outside = self.workspace / 'outside'
        outside.mkdir()
        try:
            (self.case / 'inputs').symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            self.skipTest(str(exc))
        with self.assertRaises(WorkbenchError):
            self.generate()
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(list((self.case / 'answer_keys').iterdir()), [])

    def test_detection_and_validation_exercise_independent_negative_controls(self):
        artifacts = self.populate()
        key = json.loads(artifacts['answer_key'].read_text())
        received = investigation.query(self.case)
        self.assertEqual(len(received), 1)
        finding = received[0]
        self.assertEqual(finding['delta_seconds'], 35)
        self.assertEqual(
            {name: finding[name] for name in ('auth_event_id', 'process_event_id', 'delta_seconds')},
            key['expected_pairs'][0],
        )
        self.assertTrue(investigation.validate(self.case)['passed'])
        connection = connect_read(self.case)
        self.addCleanup(connection.close)
        events = {r['event_id']: dict(r) for r in connection.execute('SELECT * FROM events')}
        self.assertNotEqual(finding['auth_evidence_id'], finding['process_evidence_id'])
        auth = events[finding['auth_event_id']]
        for dimension, event_id in key['negative_controls'].items():
            event = events[event_id]
            self.assertEqual(event['host'] != auth['host'], dimension == 'host')
            self.assertEqual(event['user'] != auth['user'], dimension == 'user')
            if dimension != 'window':
                self.assertEqual(event['timestamp_utc'], events[finding['process_event_id']]['timestamp_utc'])
        self.assertEqual(len(key['negative_controls']), 3)
        self.assertFalse(any(r['provider'] == 'Sysmon' and r['event_code'] == 3 for r in events.values()))
        controls = key['negative_controls']
        controls['host'], controls['user'] = controls['user'], controls['host']
        artifacts['answer_key'].write_text(json.dumps(key))
        self.assertFalse(investigation.validate(self.case)['passed'])
        controls['host'], controls['user'] = controls['user'], controls['host']
        # A different, internally valid expected delay must not validate.
        key['expected_pairs'][0]['delta_seconds'] = 36
        artifacts['answer_key'].write_text(json.dumps(key))
        self.assertFalse(investigation.validate(self.case)['passed'])

    def test_query_inclusive_upper_exclusive_lower_and_exact_subsecond_boundaries(self):
        template = dict(synthetic=True, host='syn-boundary', user='syn-user', detail='Synthetic only')
        auth = dict(template, provider='Windows-Security', event_code=4624, event_id='boundary-auth',
                    timestamp='2025-01-01T23:59:00.000004Z')
        events = [auth]
        for event_id, ts in (
            ('boundary-same', '2025-01-01T23:59:00.000004Z'),
            ('boundary-inside', '2025-01-01T23:59:00.000005Z'),
            ('boundary-end', '2025-01-02T00:01:00.000004Z'),
            ('boundary-outside', '2025-01-02T00:01:00.000005Z'),
        ):
            events.append(dict(template, provider='Sysmon', event_code=1, event_id=event_id, timestamp=ts))
        source = self.workspace / 'boundary.jsonl'
        source.write_text(''.join(json.dumps(row) + '\n' for row in events))
        ingest(self.case, source)
        self.assertEqual(
            [(row['process_event_id'], row['delta_seconds']) for row in investigation.query(self.case)],
            [('boundary-inside', 0.000001), ('boundary-end', 120)],
        )

    def test_timeline_report_and_portfolio_do_not_require_answer_key(self):
        artifacts = self.populate()
        artifacts['answer_key'].unlink()
        event_path = investigation.timeline(self.case)
        entries = json.loads(event_path.read_text())['events']
        self.assertGreater(len(entries), 5)
        self.assertEqual(entries, sorted(entries, key=lambda e: (e['timestamp_utc'], e['event_id'])))
        finding = investigation.query(self.case)[0]
        path = investigation.report(self.case)
        text = path.read_text()
        for section in ('Prepare', 'Execute', 'Act', 'Facts', 'Inferences', 'Unknowns'):
            self.assertIn(section, text)
        for ref in ('auth_evidence_id', 'process_evidence_id'):
            self.assertIn(finding[ref], text)
        self.assertIn('35 seconds', text)
        self.assertIn('not proof', text)
        path.write_text('Private report content that must never appear in an export')
        portfolio_path = investigation.export(self.case)
        portfolio = json.loads(portfolio_path.read_text())
        self.assertEqual(set(portfolio), {'scenario', 'synthetic', 'method', 'match_count', 'limitations'})
        self.assertEqual(portfolio['match_count'], 1)
        for value in (finding['auth_evidence_id'], finding['process_evidence_id'],
                      str(self.case), 'Private report content'):
            self.assertNotIn(value, portfolio_path.read_text())
        self.assertFalse(investigation.validate(self.case)['passed'])

    def test_integrity_failure_refuses_output_and_validation(self):
        self.populate()
        with patch.object(investigation, 'verify', side_effect=WorkbenchError('bad case')):
            for operation in (investigation.timeline, investigation.report, investigation.export):
                with self.assertRaises(WorkbenchError):
                    operation(self.case)
            self.assertFalse(investigation.validate(self.case)['passed'])
        with patch.object(investigation, 'verify', return_value={'ok': False}):
            with self.assertRaises(WorkbenchError):
                investigation.report(self.case)
            self.assertFalse(investigation.validate(self.case)['passed'])

    def test_report_refuses_unresolved_evidence_references(self):
        self.populate()
        finding = dict(investigation.query(self.case)[0], auth_evidence_id='unknown')
        with patch.object(investigation, '_query', return_value=[finding]):
            with self.assertRaises(WorkbenchError):
                investigation.report(self.case)
        self.assertEqual(list((self.case / 'reports').iterdir()), [])

    def test_raw_tampering_blocks_report_and_validation(self):
        self.populate()
        raw = next(p for p in (self.case / 'raw').rglob('*') if p.is_file())
        raw.write_bytes(raw.read_bytes() + b'\n')
        with self.assertRaises(WorkbenchError):
            investigation.report(self.case)
        self.assertFalse(investigation.validate(self.case)['passed'])
        self.assertEqual(list((self.case / 'reports').iterdir()), [])


if __name__ == '__main__':
    unittest.main()
