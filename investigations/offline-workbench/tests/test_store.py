import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from case_store import WorkbenchError, connect_read, ingest, init_case, verify, write_json


def event(event_id="test-1", **overrides):
    row = dict(synthetic=True, event_id=event_id, timestamp="2025-01-03T01:02:03.4+01:00",
               provider="Windows-Security", event_code=4624, host="host-1",
               user="demo.user", detail="Synthetic sign-in", ip="192.0.2.42")
    row.update(overrides)
    return row


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        # macOS temporary directories can be reached by a system symlink.
        self.root = self.root.resolve()
        self.case = init_case(self.root / "cases", "demo")

    def source(self, name, payload):
        path = self.root / name
        path.write_bytes(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
        return path

    def manifest(self):
        return json.loads((self.case / "manifests/evidence.json").read_bytes())

    def rows(self):
        with closing(connect_read(self.case)) as conn:
            return [dict(row) for row in conn.execute("SELECT * FROM events ORDER BY event_id")]

    def test_init_and_read_only(self):
        self.assertEqual({p.name for p in self.case.iterdir()}, {
            "raw", "normalized", "queries", "timelines", "reports", "manifests", "answer_keys"})
        self.assertTrue(verify(self.case)["ok"])
        with closing(connect_read(self.case)) as conn:
            self.assertIs(conn.row_factory, sqlite3.Row)
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM events")
        for bad in (None, "../escape", "a/b", "a\\b", "C:drive", "CON", "foo."):
            with self.subTest(bad=bad), self.assertRaises(WorkbenchError):
                init_case(self.root / "cases", bad)
        with self.assertRaises(WorkbenchError):
            init_case(self.root / "cases", "demo")

    def test_exact_snapshot_stable_projection_and_repeat(self):
        payload = (json.dumps([event()], indent=2) + "\n").encode()
        source = self.source("sample.json", payload)
        record = ingest(self.case, source)
        self.assertEqual((record["accepted"], record["rejected"]), (1, 0))
        self.assertEqual(record["filename"], "sample.json")
        self.assertEqual(record["size"], len(payload))
        self.assertEqual((self.case / record["source_locator"]).read_bytes(), payload)
        row, = self.rows()
        self.assertEqual(row["timestamp_utc"], "2025-01-03T00:02:03.400000Z")
        self.assertEqual(row["source_timestamp"], event()["timestamp"])
        self.assertEqual(row["source_sha256"], record["sha256"])
        self.assertRegex(row["evidence_id"], r"^E-[0-9a-f]+-0+1$")
        self.assertEqual(row["ordinal"], 1)
        self.assertEqual(ingest(self.case, source)["rejections"],
                         [{"ordinal": 1, "reason": "duplicate_event_id"}])
        self.assertEqual(len(list((self.case / "raw").iterdir())), 1)
        source.unlink()
        self.assertTrue(verify(self.case)["ok"])
        self.assertEqual(self.rows(), [row])

    def test_jsonl_rejections_and_first_valid_wins(self):
        rows = [event(synthetic=1), event(timestamp="2025-01-03T01:02:03"), event(),
                event(event_code=True), event(ip="8.8.8.8"), event(),
                event("test-2", ip="2001:db8::1"), {k: v for k, v in event("test-3").items() if k != "ip"},
                event("é"), event("test-4", ip=None), None]
        data = "\n".join(map(json.dumps, rows)) + '\n{"a":1,"a":2}\n{broken}\n'
        recorded = ingest(self.case, self.source("events.jsonl", data.encode()))
        self.assertEqual((recorded["accepted"], recorded["rejected"]), (3, 10))
        reasons = {r["ordinal"]: r["reason"] for r in recorded["rejections"]}
        self.assertEqual(reasons[6], "duplicate_event_id")
        self.assertEqual(reasons[12], "duplicate_json_key")
        self.assertEqual(reasons[13], "invalid_json")
        self.assertIsNone(self.rows()[2]["ip"])
        self.assertTrue(verify(self.case)["ok"])

    def test_whole_file_rejection_and_bounds(self):
        for payload, reason in [(b"broken", "invalid_json"), (b"{}", "expected_array"),
                                (b'[{"a":1,"a":2}]', "duplicate_json_key")]:
            result = ingest(self.case, self.source("bad.json", payload))
            self.assertEqual(result["rejections"], [{"ordinal": None, "reason": reason}])
            self.assertIsNotNone(result["source_locator"])
        with patch("case_store.MAX_FILE_BYTES", 10):
            result = ingest(self.case, self.source("large.json", b"x" * 11))
            self.assertEqual(result["rejections"], [{"ordinal": None, "reason": "file_too_large"}])
            self.assertIsNone(result["sha256"])
            self.assertIsNone(result["source_locator"])
        with patch("case_store.MAX_LINE_BYTES", 3):
            result = ingest(self.case, self.source("lines.jsonl", b"null\n"))
            self.assertEqual(result["rejections"], [{"ordinal": 1, "reason": "line_too_long"}])
            self.assertTrue(verify(self.case)["ok"])
        # Bounds are part of the versioned parsing policy; replay uses the same policy.
        with patch("case_store.MAX_LINE_BYTES", 3):
            self.assertTrue(verify(self.case)["ok"])

    def test_unsafe_sources_are_recorded_without_reading(self):
        source = self.source("data.json", [event()])
        (self.root / "folder").mkdir()
        for path in (None, self.root / "folder" / ".." / source.name,
                     self.root / "bad\\name.json", self.root / "data.json:stream"):
            with self.subTest(path=path):
                result = ingest(self.case, path)
                self.assertEqual((result["accepted"], result["rejected"]), (0, 1))
                self.assertIsNone(result["source_locator"])
        self.assertFalse(list((self.case / "raw").iterdir()))
        self.assertTrue(verify(self.case)["ok"])

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink unavailable")
    def test_symlink_leaf_ancestor_and_case_folder(self):
        source = self.source("data.json", [event()])
        alias = self.root / "alias.json"
        parent_alias = self.root / "parent_alias"
        try:
            alias.symlink_to(source)
            parent_alias.symlink_to(self.root, target_is_directory=True)
        except OSError as exc:
            self.skipTest(str(exc))
        for path in (alias, parent_alias / source.name):
            self.assertIsNone(ingest(self.case, path)["source_locator"])
        raw = self.case / "raw"
        raw.rmdir()
        raw.symlink_to(self.root, target_is_directory=True)
        self.assertFalse(verify(self.case)["ok"])
        with self.assertRaises(WorkbenchError):
            ingest(self.case, source)

    def test_generated_inputs_are_outside_the_evidence_boundary(self):
        inputs = self.case / "inputs"
        inputs.mkdir()
        source = inputs / "fixture.json"
        source.write_text(json.dumps([event()]), encoding="utf-8")
        self.assertEqual(ingest(self.case, source)["accepted"], 1)
        self.assertTrue(verify(self.case)["ok"])
        source.write_text("changed original", encoding="utf-8")
        self.assertTrue(verify(self.case)["ok"])
        (self.case / "surprise").mkdir()
        self.assertTrue(verify(self.case)["ok"])
        (self.case / "manifests/surprise").mkdir()
        self.assertFalse(verify(self.case)["ok"])

    def test_record_cap_and_oversized_line_keep_ordinals_bounded(self):
        with patch("case_store.MAX_RECORDS", 1):
            for name, data in [("a.json", [event(), event("second")]), ("b.jsonl", b"\n\n")]:
                result = ingest(self.case, self.source(name, data))
                self.assertEqual(result["rejections"], [{"ordinal": None, "reason": "too_many_records"}])
            self.assertTrue(verify(self.case)["ok"])

    def test_failed_manifest_write_rolls_back_raw_and_rows(self):
        import case_store

        def fail_manifest(path, data):
            if path.name == "evidence.json":
                raise OSError("simulated write failure")
            return real_atomic(path, data)

        real_atomic = case_store._atomic_bytes
        source = self.source("fixture.json", [event()])
        with patch("case_store._atomic_bytes", side_effect=fail_manifest), self.assertRaises(WorkbenchError):
            ingest(self.case, source)
        self.assertFalse(list((self.case / "raw").iterdir()))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.manifest()["sources"], [])
        self.assertTrue(verify(self.case)["ok"])

    def test_windows_reparse_attribute_is_rejected(self):
        from stat import S_IFREG
        from types import SimpleNamespace
        from case_store import _Reject, _check_stat

        with self.assertRaisesRegex(_Reject, "unsafe_source_path"):
            _check_stat(SimpleNamespace(st_mode=S_IFREG, st_file_attributes=0x400, st_nlink=1), False)

    def test_integrity_detects_tampering(self):
        record = ingest(self.case, self.source("data.json", [event()]))
        raw = self.case / record["source_locator"]
        original = raw.read_bytes()
        raw.write_bytes(original + b" ")
        self.assertFalse(verify(self.case)["ok"])
        raw.write_bytes(original)
        extra = self.case / "raw/unexpected.json"
        extra.touch()
        self.assertFalse(verify(self.case)["ok"])
        extra.unlink()
        manifest = self.manifest()
        manifest["sources"][0]["accepted"] = 3
        path = self.case / "manifests/evidence.json"
        previous = path.read_bytes()
        write_json(path, manifest)
        self.assertFalse(verify(self.case)["ok"])
        path.write_bytes(previous)
        self.assertTrue(verify(self.case)["ok"])
        with closing(sqlite3.connect(self.case / "normalized/events.sqlite3")) as conn, conn:
            conn.execute("UPDATE events SET detail='changed'")
        self.assertFalse(verify(self.case)["ok"])

    def test_deterministic_json_and_atomic_on_encoding_failure(self):
        path = self.case / "reports/result.json"
        write_json(path, {"z": "é", "a": 5})
        before = path.read_bytes()
        write_json(path, {"a": 5, "z": "é"})
        self.assertEqual(path.read_bytes(), before)
        self.assertTrue(before.endswith(b"\n"))
        with self.assertRaises(WorkbenchError):
            write_json(path, {"bad": float("nan")})
        self.assertEqual(path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
