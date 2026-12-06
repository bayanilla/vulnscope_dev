"""The case record behind SOC and IR features: phase times, key times, typed pins, evidence hashes."""
import os
import shutil
import tempfile
import unittest
from datetime import datetime

from vulnflow import cases


class CaseRecordTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)
        self.case = cases.create(self.data, cases.clean({"report_name": "Record"}), datetime(2026, 10, 16, 9, 0))
        self.cid = self.case["id"]

    def test_phase_times_follow_the_case(self):
        self.assertEqual(self.case["phase_times"], {"intake": "2026-10-16T09:00:00"})
        cases.start_analysis(self.data, self.cid, {"kind": "folder", "path": "/x"}, "start")
        cases.finish_analysis(self.data, self.cid, ["run-1"])
        cases.set_phase(self.data, self.cid, "remediation")
        cases.close(self.data, self.cid, "benign", "")
        c = cases.load(self.data, self.cid)
        self.assertEqual(set(c["phase_times"]), {"intake", "analysis", "triage", "remediation", "closed"})
        self.assertEqual(c["phase_times"]["closed"], c["closed"])
        cases.reopen(self.data, self.cid)
        self.assertNotIn("closed", cases.load(self.data, self.cid)["phase_times"])
        self.assertIn("to_triage", cases.durations(cases.load(self.data, self.cid)))

    def test_key_times_and_durations(self):
        cases.set_times(self.data, self.cid, {"first_activity": "2026-10-16T03:12", "detected": "2026-10-16T09:40"}, by="R. Diaz")
        c = cases.load(self.data, self.cid)
        self.assertEqual(cases.durations(c)["dwell"], 6 * 3600 + 28 * 60)
        with self.assertRaises(cases.CaseError):
            cases.set_times(self.data, self.cid, {"contained": "yesterday"})
        cases.set_times(self.data, self.cid, {"detected": ""})
        self.assertNotIn("detected", cases.load(self.data, self.cid)["times"])
        log = cases.timeline(self.data, self.cid)
        self.assertTrue(any(e.get("by") == "R. Diaz" and "First malicious activity" in e["text"] for e in log))

    def test_typed_pins_keep_old_host_shape(self):
        cases.pin(self.data, self.cid, "10.0.0.5", "P1")
        cases.pin(self.data, self.cid, "203.0.113.45", "callback", kind="ip")
        cases.pin(self.data, self.cid, "IPS alert", kind="alert", when="2026-10-16T03:12:00Z", source="run-1")
        cases.pin(self.data, self.cid, "203.0.113.45", kind="ip")            # already there
        pins = cases.load(self.data, self.cid)["pins"]
        self.assertEqual(len(pins), 3)
        self.assertEqual(pins[0]["host"], "10.0.0.5")
        self.assertEqual(cases.pin_key({"host": "old"}), ("host", "old"))
        with self.assertRaises(cases.CaseError):
            cases.pin(self.data, self.cid, "x", kind="nonsense")
        with self.assertRaises(cases.CaseError):
            cases.pin(self.data, self.cid, "x", kind="event", when="soon")
        cases.unpin(self.data, self.cid, "203.0.113.45", kind="ip")
        self.assertEqual(len(cases.load(self.data, self.cid)["pins"]), 2)

    def test_evidence_is_hashed_and_changes_are_flagged(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        f = os.path.join(folder, "conn.log")
        with open(f, "w") as fh:
            fh.write("one\n")
        m = cases.record_evidence(self.data, self.cid, "run-1", [f, os.path.join(folder, "gone.log")])
        self.assertEqual(m["files"][0]["sha256"], "2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806")
        self.assertIn("error", m["files"][1])
        with open(f, "w") as fh:
            fh.write("two\n")
        m2 = cases.record_evidence(self.data, self.cid, "run-2", [f])
        self.assertTrue(m2["files"][0]["changed"])
        self.assertEqual(len(cases.manifests(self.data, self.cid)), 2)
        latest = {e["path"]: e for e in cases.evidence(self.data, self.cid)}
        self.assertEqual(latest[os.path.abspath(f)]["run"], "run-2")
        self.assertTrue(any("changed since an earlier analysis" in e["text"] for e in cases.timeline(self.data, self.cid)))


if __name__ == "__main__":
    unittest.main()
