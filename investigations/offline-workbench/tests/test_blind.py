from pathlib import Path, PureWindowsPath
import hashlib
import json
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import blind
import case_store
from case_store import WorkbenchError, init_case, ingest
import investigation
import scenario


class BlindPacketTests(unittest.TestCase):
    def test_windows_unsafe_workspace_rejected_before_filesystem_probe(self):
        for value in (r'\\server\share\workspace', '//server/share/workspace',
                      r'\\?\UNC\server\share\workspace', 'D:relative'):
            with (
                self.subTest(value=value),
                patch.object(case_store, 'Path', PureWindowsPath),
                patch.object(PureWindowsPath, 'cwd', create=True) as cwd,
                patch.object(PureWindowsPath, 'absolute', create=True) as absolute,
                patch.object(PureWindowsPath, 'is_dir', create=True) as is_dir,
                patch.object(PureWindowsPath, 'lstat', create=True) as lstat,
                patch.object(PureWindowsPath, 'stat', create=True) as stat,
            ):
                with self.assertRaises(WorkbenchError):
                    blind.export_brief(PureWindowsPath(value), 'pack', 86)
                for probe in (cwd, absolute, is_dir, lstat, stat):
                    probe.assert_not_called()

    def test_packet_has_no_solution_and_matches_instructor_inputs(self):
        with TemporaryDirectory() as root:
            workspace = Path(root).resolve()
            first = blind.export_brief(workspace, 'packet-one', 86)
            second = blind.export_brief(workspace, 'packet-two', 86)
            allowed = {'analyst-brief.md', 'source-checksums.json', 'security.json', 'sysmon.jsonl'}
            self.assertEqual({p.name for p in first.iterdir()}, allowed)
            for filename in allowed:
                payload = (first / filename).read_bytes()
                self.assertEqual(payload, (second / filename).read_bytes())
                for label in (b'expected_pairs', b'negative_controls', b'outside the window', b'35 seconds'):
                    self.assertNotIn(label, payload)
            for item in json.loads((first / 'source-checksums.json').read_bytes())['files']:
                payload = (first / item['name']).read_bytes()
                self.assertEqual(hashlib.sha256(payload).hexdigest(), item['sha256'])
                self.assertEqual(len(payload), item['size_bytes'])
            analyst = init_case(workspace, 'CASE-2026-901')
            ingest(analyst, first / 'security.json')
            ingest(analyst, first / 'sysmon.jsonl')
            self.assertFalse(list((analyst / 'answer_keys').iterdir()))
            self.assertEqual(len(investigation.query(analyst)), 1)
            self.assertTrue(investigation.report(analyst).is_file())
            self.assertFalse(investigation.validate(analyst)['passed'])
            instructor = init_case(workspace, 'CASE-2026-902')
            generated = scenario.generate(instructor, 86)
            for item in generated['sources']:
                self.assertEqual(item.read_bytes(), (first / item.name).read_bytes())

    def test_packet_is_exclusive_and_rejects_unsafe_labels(self):
        with TemporaryDirectory() as root:
            base = Path(root).resolve()
            for invalid in ('../escape', 'a/b', 'a\\b', 'nul', 'C:', 'Ünicode'):
                with self.subTest(invalid=invalid), self.assertRaises(WorkbenchError):
                    blind.export_brief(base, invalid, 86)
            destination = blind.export_brief(base, 'review', 86)
            before = (destination / 'analyst-brief.md').read_bytes()
            with self.assertRaises(FileExistsError):
                blind.export_brief(base, 'review', 87)
            self.assertEqual(before, (destination / 'analyst-brief.md').read_bytes())
