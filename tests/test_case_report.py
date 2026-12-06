"""The incident report of a case and its exports (CSV, STIX 2.1, evidence manifest)."""
import csv
import io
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
from datetime import datetime
from http.server import ThreadingHTTPServer

from vulnflow import case_report, cases
from vulnflow.correlate import Config

RUN = "2026-10-16_09-30-00"
RESULTS = {
    "hosts": [{"host": "10.0.0.5", "hostname": "ws-05", "priority": "P1", "max_score": 9.1, "indicators": 2},
              {"host": "10.0.0.9", "priority": "P4", "max_score": 1}],
    "ioc_matches": [
        {"type": "ip", "value": "203.0.113.45", "hosts": ["10.0.0.5"], "observed": {}, "articles": []},
        {"type": "ip", "value": "2001:db8::1", "hosts": [], "observed": {}, "articles": []},
        {"type": "domain", "value": "bad.example", "hosts": ["10.0.0.5"], "observed": {}, "articles": []},
        {"type": "url", "value": "http://bad.example/a'b", "hosts": [], "observed": {}, "articles": []},
        {"type": "hash", "value": "d41d8cd98f00b204e9800998ecf8427e", "hosts": [], "observed": {}, "articles": []},
        {"type": "hash", "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
         "hosts": [], "observed": {}, "articles": []},
        {"type": "cve", "value": "CVE-2024-3400", "hosts": ["10.0.0.5"], "observed": {}, "articles": []},
    ],
    "attack": {"T1071": {"name": "Application layer protocol", "hosts": ["10.0.0.5"], "count": 3}},
}


def _make_case(data: str) -> str:
    case = cases.create(data, cases.clean({"report_name": "Plant 3 beaconing", "report_description": "Beaconing from ws-05.",
                                           "case_owner": "R. Diaz"}), datetime(2026, 10, 16, 9, 0))
    cid = case["id"]
    out = os.path.join(data, RUN, "out")
    os.makedirs(out)
    with open(os.path.join(out, "results.json"), "w") as fh:
        json.dump(RESULTS, fh)
    cases.start_analysis(data, cid, {"kind": "folder", "path": "/x"}, "start")
    cases.finish_analysis(data, cid, [RUN, RUN + "-2"])          # a second run that is gone: skipped
    cases.set_phase(data, cid, "remediation")
    cases.set_times(data, cid, {"first_activity": "2026-10-16T03:12", "detected": "2026-10-16T09:40"}, by="R. Diaz")
    cases.pin(data, cid, "10.0.0.5", "P1 with IOC")
    cases.pin(data, cid, "Beacon to 203.0.113.45", kind="event", when="2026-10-16T05:00:00", source=RUN)
    cases.update(data, cid, lambda c: c.update(tasks=[{"text": "Reimage ws-05", "owner": "IT", "due": "2026-10-20",
                                                       "status": "done"}]))
    ev = os.path.join(data, "conn.log")
    with open(ev, "w") as fh:
        fh.write("one\n")
    cases.record_evidence(data, cid, RUN, [ev])
    return cid


class CaseReportTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)
        self.cid = _make_case(self.data)

    def case(self):
        return cases.load(self.data, self.cid)

    def test_markdown_has_every_section(self):
        md = case_report.build_markdown(self.data, self.case())
        for n, title in enumerate(["Summary", "Scope and affected hosts", "Incident timeline", "Indicators",
                                   "Actions and tasks", "Evidence", "Analyses", "Case activity log"], 1):
            self.assertIn(f"## {n}. {title}", md)
        self.assertIn("**Draft.**", md)
        self.assertIn("| Dwell time | 6 h 28 min |", md)
        self.assertIn("ws-05", md)                                  # top leads
        self.assertIn("T1071", md)
        self.assertIn("Reimage ws-05", md)
        self.assertIn("2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806", md)
        self.assertIn("R. Diaz", md)                                # activity log, by
        timeline = md.split("## 3.")[1].split("## 4.")[0]
        self.assertLess(timeline.index("First malicious activity"), timeline.index("Beacon to"))
        self.assertLess(timeline.index("Beacon to"), timeline.index("Detected"))
        self.assertEqual(md.count("203.0.113.45 | ip"), 1)          # deduped

    def test_sections_say_when_empty(self):
        case = cases.create(self.data, cases.clean({"report_name": "Empty"}))
        md = case_report.build_markdown(self.data, case)
        self.assertIn("No tasks recorded.", md)
        self.assertIn("No indicator matches", md)
        self.assertIn("No evidence hashes recorded.", md)

    def test_stix_bundle(self):
        bundle = json.loads(case_report.build(self.data, self.case(), "iocs.stix.json"))
        self.assertEqual(bundle["type"], "bundle")
        self.assertRegex(bundle["id"], r"^bundle--[0-9a-f-]{36}$")
        types = [o["type"] for o in bundle["objects"]]
        self.assertEqual(types[0], "identity")
        self.assertEqual(types.count("indicator"), 6)                # the CVE has no pattern here
        patterns = {o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
        self.assertEqual(patterns, {
            "[ipv4-addr:value = '203.0.113.45']", "[ipv6-addr:value = '2001:db8::1']",
            "[domain-name:value = 'bad.example']", "[url:value = 'http://bad.example/a\\'b']",
            "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
            "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']"})
        for o in bundle["objects"]:
            self.assertEqual(o["spec_version"], "2.1")
            self.assertRegex(o["id"], rf"^{o['type']}--[0-9a-f]{{8}}-[0-9a-f]{{4}}-4[0-9a-f]{{3}}-[89ab][0-9a-f]{{3}}-[0-9a-f]{{12}}$")
            self.assertRegex(o["created"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
            if o["type"] == "indicator":
                self.assertEqual((o["pattern_type"], o["created_by_ref"]), ("stix", bundle["objects"][0]["id"]))
                self.assertTrue(o["valid_from"] and o["modified"])

    def test_csv_exports(self):
        rows = list(csv.reader(io.StringIO(case_report.iocs_csv(self.data, self.case()))))
        self.assertEqual(rows[0], ["type", "indicator", "source run"])
        self.assertIn(["domain", "bad.example", RUN], rows)
        ev = list(csv.DictReader(io.StringIO(case_report.evidence_csv(self.data, self.case()))))
        self.assertEqual(ev[0]["analysis"], RUN)
        self.assertEqual(len(ev[0]["sha256"]), 64)

    def test_final_report_saved_on_close(self):
        self.assertIsNone(case_report.save_final(self.data, self.cid))       # not closed yet
        cases.close(self.data, self.cid, "remediated", "Reimaged ws-05.")
        folder = case_report.save_final(self.data, self.cid)
        self.assertEqual(sorted(os.listdir(folder)), sorted(case_report.OUTPUTS))
        with open(os.path.join(folder, "report.md")) as fh:
            md = fh.read()
        self.assertNotIn("**Draft.**", md)
        self.assertIn("Confirmed, remediated", md)
        self.assertIn("Reimaged ws-05.", md)
        with open(os.path.join(folder, "report.html")) as fh:
            self.assertIn("<h2>1. Summary</h2>", fh.read())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class CaseReportRouteTests(unittest.TestCase):
    def setUp(self):
        from vulnflow.web import make_handler
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.data)
        self.cid = _make_case(self.data)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.data, Config()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}"

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as resp:
                return resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(), dict(exc.headers)

    def test_outputs_and_card_draft_then_final(self):
        types = {"report.html": "text/html", "report.md": "text/markdown", "iocs.csv": "text/csv",
                 "iocs.stix.json": "application/json", "evidence-manifest.csv": "text/csv"}
        for name, ctype in types.items():
            status, body, headers = self.get(f"/cases/{self.cid}/{name}")
            self.assertEqual(status, 200, name)
            self.assertTrue(headers["Content-Type"].startswith(ctype), name)
            if name == "report.html":
                self.assertNotIn("Content-Disposition", headers)
                self.assertIn("Draft.", body)
            else:
                self.assertEqual(headers["Content-Disposition"], f'attachment; filename="{self.cid}-{name}"')
        self.assertEqual(self.get(f"/cases/{self.cid}/other.csv")[0], 404)
        self.assertEqual(self.get("/cases/VS-2026-999/report.md")[0], 404)
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertIn("<h2>Incident report</h2>", page)
        self.assertIn(f'href="/cases/{self.cid}/iocs.stix.json"', page)

        csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
        body = urllib.parse.urlencode({"csrf": csrf, "outcome": "remediated", "summary": "Done."}).encode()
        try:
            urllib.request.build_opener(_NoRedirect).open(urllib.request.Request(f"{self.base}/cases/{self.cid}/close", data=body))
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 303)
        self.assertTrue(os.path.isfile(case_report.saved_path(self.data, self.cid, "report.html")))
        status, html_body, _ = self.get(f"/cases/{self.cid}/report.html")
        self.assertEqual(status, 200)
        self.assertNotIn("Draft.", html_body)
        self.assertIn("<h2>Incident report (final)</h2>", self.get(f"/cases/{self.cid}/")[1])

    def test_card_hidden_before_remediation(self):
        case = cases.create(self.data, cases.clean({"report_name": "New"}))
        self.assertNotIn("Incident report", self.get(f"/cases/{case['id']}/")[1])


if __name__ == "__main__":
    unittest.main()
