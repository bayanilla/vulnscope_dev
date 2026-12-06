"""Case page cards for key times and evidence hashes (vulnflow/web/case_record_cards.py)."""
import json
import os
import re
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

from vulnflow import cases
from vulnflow.correlate import Config
from vulnflow.web.case_record_cards import human


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class KeyTimesAndEvidenceTests(unittest.TestCase):
    def setUp(self):
        from vulnflow.web import make_handler
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = os.path.join(self.tmp, "data")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.data, Config()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}"
        self.opener = urllib.request.build_opener(_NoRedirect)
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', self.get("/cases/new")[1])[1]
        self.cid = cases.create(self.data, {"title": "Times"})["id"]

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as resp:
                return resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(), dict(exc.headers)

    def post(self, path, fields, csrf=True):
        body = urllib.parse.urlencode({**({"csrf": self.csrf} if csrf else {}), **fields}).encode()
        try:
            with self.opener.open(urllib.request.Request(self.base + path, data=body)) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def evidence_file(self, text="one\n"):
        folder = os.path.join(self.tmp, "logs")
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, "conn.log")
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_human_durations(self):
        self.assertEqual(human(28 * 60), "28m")
        self.assertEqual(human(6 * 3600 + 28 * 60), "6h 28m")
        self.assertEqual(human(2.1 * 86400), "2.1 days")

    def test_page_shows_both_cards(self):
        cases.record_evidence(self.data, self.cid, "run-1", [self.evidence_file()])
        cases.set_times(self.data, self.cid, {"first_activity": "2026-10-16T03:12", "detected": "2026-10-16T09:40",
                                              "contained": "2026-10-16T11:00"})
        status, page, _ = self.get(f"/cases/{self.cid}/")
        self.assertEqual(status, 200)
        self.assertIn("<h2>Key times</h2>", page)
        self.assertIn("6h 28m", page)
        self.assertIn("Detected to contained: 1h 20m", page)
        self.assertIn('type="datetime-local"', page)
        self.assertIn("<h2>Evidence</h2>", page)
        self.assertIn("2c8b08da5ce6…4806", page)
        self.assertIn("2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806", page)
        self.assertIn(f'/cases/{self.cid}/evidence.json', page)
        self.assertLess(page.index("<h2>Key times</h2>"), page.index('class="cols"'))

    def test_post_times_validates_and_logs(self):
        self.assertEqual(self.post(f"/cases/{self.cid}/times", {"detected": "2026-10-16T09:40"}, csrf=False)[0], 403)
        status, page = self.post(f"/cases/{self.cid}/times", {"detected": "yesterday"})
        self.assertEqual(status, 200)
        self.assertIn("Detected: use a date and time", page)
        status, _ = self.post(f"/cases/{self.cid}/times", {"first_activity": "", "detected": "2026-10-16T09:40",
                                                           "contained": "", "eradicated": ""})
        self.assertEqual(status, 303)
        self.assertEqual(cases.load(self.data, self.cid)["times"], {"detected": "2026-10-16T09:40"})
        texts = [e["text"] for e in cases.timeline(self.data, self.cid)]
        self.assertEqual(sum("time set" in t for t in texts), 1)
        self.post(f"/cases/{self.cid}/times", {"detected": "2026-10-16T09:40"})     # unchanged: no new line
        self.assertEqual(sum("time set" in e["text"] for e in cases.timeline(self.data, self.cid)), 1)
        cases.close(self.data, self.cid, "benign", "")
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertNotIn('type="datetime-local"', page)
        self.assertIn("This case is closed", self.post(f"/cases/{self.cid}/times", {"detected": ""})[1])

    def test_earliest_pinned_event_is_suggested(self):
        cases.pin(self.data, self.cid, "Beacon", kind="event", when="2026-10-16T05:00:00")
        cases.pin(self.data, self.cid, "IPS alert", kind="alert", when="2026-10-16T03:12:00")
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertIn("Earliest pinned event", page)
        self.assertIn('name="first_activity" value="2026-10-16T03:12"', page)
        self.post(f"/cases/{self.cid}/times", {"first_activity": "2026-10-16T03:12"})
        self.assertNotIn("Earliest pinned event", self.get(f"/cases/{self.cid}/")[1])

    def test_evidence_json_returns_the_manifests(self):
        path = self.evidence_file()
        cases.record_evidence(self.data, self.cid, "run-1", [path])
        cases.record_evidence(self.data, self.cid, "run-2", [path])
        status, body, headers = self.get(f"/cases/{self.cid}/evidence.json")
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        got = json.loads(body)
        self.assertEqual(got["case"], self.cid)
        self.assertEqual([m["run"] for m in got["manifests"]], ["run-1", "run-2"])
        self.assertEqual(self.get("/cases/VS-2026-999/evidence.json")[0], 404)

    def test_changed_and_unreadable_files_are_flagged(self):
        path = self.evidence_file("one\n")
        cases.record_evidence(self.data, self.cid, "run-1", [path, os.path.join(self.tmp, "gone.log")])
        self.evidence_file("two\n")
        cases.record_evidence(self.data, self.cid, "run-2", [path])
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertIn("Changed since an earlier analysis", page)
        self.assertIn("Could not be read when hashed", page)
        self.assertIn("2 files changed or could not be read", page)

    def test_long_lists_fold_after_fifty(self):
        folder = os.path.join(self.tmp, "many")
        os.makedirs(folder)
        paths = []
        for n in range(53):
            paths.append(os.path.join(folder, f"f{n:02d}.log"))
            with open(paths[-1], "w") as fh:
                fh.write(str(n))
        cases.record_evidence(self.data, self.cid, "run-1", paths)
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertIn("53 files", page)
        self.assertIn("Show 3 more files", page)


    def test_sites_and_saved_report_folders_are_hashed(self):
        from tests.test_sites import OFFLINE, two_sites
        from vulnflow.web import jobs
        folder = two_sites(os.path.join(self.tmp, "sites"))
        with OFFLINE:
            status, _ = self.post("/analyze-folder", {"case": self.cid, "path": folder})
        self.assertEqual(status, 303)
        self.assertTrue(jobs.wait_idle(120))
        case = cases.load(self.data, self.cid)
        found = cases.manifests(self.data, self.cid)
        self.assertEqual(sorted(m["run"] for m in found), sorted(case["analyses"]))
        self.assertTrue(all(f.get("sha256") for m in found for f in m["files"]))
        out = os.path.join(self.data, case["analyses"][0], "out")
        status, _ = self.post("/analyze-folder", {"case": self.cid, "path": out})
        self.assertEqual(status, 303)
        latest = cases.manifests(self.data, self.cid)[-1]
        self.assertIn(os.path.join(out, "results.json"), [f["path"] for f in latest["files"]])


if __name__ == "__main__":
    unittest.main()
