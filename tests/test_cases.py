"""Investigations: case files (vulnflow/cases.py) and the pages that create, show and update them."""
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

from vulnflow import cases
from vulnflow.web import jobs
from vulnflow.correlate import Config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "samples", "scan_and_telemetry")


class CaseFileTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)

    def test_ids_count_up_per_year(self):
        a = cases.create(self.data, cases.clean({"report_name": "First"}), datetime(2026, 3, 1))
        b = cases.create(self.data, cases.clean({"report_name": "Second"}), datetime(2026, 3, 2))
        c = cases.create(self.data, cases.clean({"report_name": "Next year"}), datetime(2027, 1, 1))
        self.assertEqual([a["id"], b["id"], c["id"]], ["VS-2026-001", "VS-2026-002", "VS-2027-001"])
        self.assertEqual(a["phase"], "intake")
        self.assertEqual(a["status"], "open")

    def test_title_is_required_and_details_are_trimmed(self):
        with self.assertRaises(cases.CaseError):
            cases.create(self.data, cases.clean({"report_name": "   "}))
        d = cases.clean({"report_name": " Plant  3 ", "case_severity": "critical", "case_owner": "x" * 99,
                         "report_description": "a\n\n\n\nb"})
        self.assertEqual(d["title"], "Plant 3")
        self.assertEqual(d["severity"], "Critical")
        self.assertEqual(len(d["owner"]), cases.SHORT_MAX)
        self.assertEqual(d["description"], "a\n\nb")
        self.assertEqual(cases.clean({"report_name": "t", "case_severity": "bogus"})["severity"], "Medium")

    def test_analysis_moves_the_case_and_fills_the_timeline(self):
        cid = cases.create(self.data, {"title": "T"})["id"]
        cases.start_analysis(self.data, cid, {"kind": "folder", "path": "/x"}, "Analysis started on /x")
        self.assertEqual((cases.load(self.data, cid)["phase"], cases.load(self.data, cid)["status"]),
                         ("analysis", "processing"))
        cases.finish_analysis(self.data, cid, ["run_a"])
        case = cases.load(self.data, cid)
        self.assertEqual((case["phase"], case["status"], case["analyses"]), ("triage", "open", ["run_a"]))
        cases.set_phase(self.data, cid, "remediation")
        cases.start_analysis(self.data, cid, {"kind": "folder", "path": "/x"}, "Again")
        cases.fail_analysis(self.data, cid, "bad file")
        case = cases.load(self.data, cid)
        self.assertEqual((case["phase"], case["status"]), ("remediation", "attention"))
        self.assertEqual(case["sources"], [{"kind": "folder", "path": "/x"}])      # not listed twice
        texts = [e["text"] for e in cases.timeline(self.data, cid)]
        self.assertEqual(texts[0], "Analysis failed: bad file")
        self.assertEqual(texts[-1], "Case created")
        self.assertIn("Moved to Remediation", texts)
        self.assertEqual(cases.case_of_run(self.data, "run_a")["id"], cid)
        self.assertEqual(cases.unfiled_runs(self.data, ["run_a", "run_b"]), ["run_b"])

    def test_phase_moves_are_limited(self):
        cid = cases.create(self.data, {"title": "T"})["id"]
        for bad in ("closed", "intake", "nonsense"):
            with self.assertRaises(cases.CaseError):
                cases.set_phase(self.data, cid, bad)

    def test_pin_close_and_reopen(self):
        cid = cases.create(self.data, {"title": "Leads"})["id"]
        cases.pin(self.data, cid, "10.0.1.10", "2 indicator matches")
        cases.pin(self.data, cid, "10.0.1.10", "again")                 # once only
        self.assertEqual([p["host"] for p in cases.load(self.data, cid)["pins"]], ["10.0.1.10"])
        cases.unpin(self.data, cid, "10.0.1.10")
        self.assertEqual(cases.load(self.data, cid)["pins"], [])
        with self.assertRaises(cases.CaseError):
            cases.close(self.data, cid, "maybe", "")
        cases.update(self.data, cid, lambda c: c.update(status="processing"))
        with self.assertRaises(cases.CaseError):
            cases.close(self.data, cid, "benign", "")
        cases.update(self.data, cid, lambda c: c.update(status="open", analyses=["r1"]))
        cases.close(self.data, cid, "benign", "Backup traffic.")
        c = cases.load(self.data, cid)
        self.assertEqual((c["phase"], c["status"], c["outcome"], c["summary"]), ("closed", "closed", "benign", "Backup traffic."))
        self.assertIsNotNone(c["closed"])
        with self.assertRaises(cases.CaseError):
            cases.start_analysis(self.data, cid, {}, "x")
        cases.reopen(self.data, cid)
        c = cases.load(self.data, cid)
        self.assertEqual((c["phase"], c["status"], c["closed"]), ("remediation", "open", None))
        with self.assertRaises(cases.CaseError):
            cases.reopen(self.data, cid)
        texts = [e["text"] for e in cases.timeline(self.data, cid)]
        self.assertIn("Closed: Benign or expected activity. Backup traffic.", texts)
        self.assertEqual(texts[0], "Reopened")

    def test_bad_ids_and_damaged_files(self):
        self.assertIsNone(cases.load(self.data, "../etc"))
        self.assertIsNone(cases.load(self.data, "VS-2026-999"))
        cid = cases.create(self.data, {"title": "T"})["id"]
        with open(os.path.join(cases.case_dir(self.data, cid), "timeline.jsonl"), "a") as fh:
            fh.write("not json\n")
        self.assertEqual(len(cases.timeline(self.data, cid)), 1)
        with open(os.path.join(cases.case_dir(self.data, cid), "case.json"), "w") as fh:
            fh.write("{")
        self.assertIsNone(cases.load(self.data, cid))
        self.assertEqual(cases.all_cases(self.data), [])

    def test_earlier_evidence_keeps_uploads_inside_the_data_folder(self):
        inside = os.path.join(self.data, "run", "in", "a.log")
        os.makedirs(os.path.dirname(inside))
        open(inside, "w").close()
        outside = tempfile.NamedTemporaryFile(delete=False)
        self.addCleanup(os.remove, outside.name)
        case = {"sources": [{"kind": "upload", "files": [inside, outside.name]},
                            {"kind": "folder", "path": self.data}, {"kind": "folder", "path": "/gone/away"}]}
        self.assertEqual(cases.earlier_evidence(self.data, case), [inside, self.data])


class ProgressTests(unittest.TestCase):
    def test_pipeline_reports_its_stages(self):
        from vulnflow.pipeline import input_files, run
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        events = []
        run(input_files([SAMPLE], out), os.path.join(out, "out"), Config(), workdir=out, progress=events.append)
        stages = [e["stage"] for e in events]
        self.assertEqual(stages[0], "read")
        self.assertEqual(stages[-2:], ["correlate", "report"])
        files = [e for e in events if e["stage"] == "file"]
        self.assertTrue(any(e["format"] == "nessus" and e["kept"] > 0 for e in files))

    def test_sources_group_by_format(self):
        groups = jobs.sources([os.path.join(SAMPLE, n) for n in sorted(os.listdir(SAMPLE))])
        by = {g["format"]: g for g in groups}
        self.assertIn("nessus", by)
        self.assertIn("ioc", by)
        self.assertNotIn("README", str(groups))

    def test_interrupted_job_is_recorded(self):
        from vulnflow.web.cases_page import _job_running
        data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, data, True)
        cid = cases.create(data, {"title": "T"})["id"]
        cases.update(data, cid, lambda c: c.update(job={"state": "queued", "stage": "read"}, status="processing"))
        self.assertFalse(_job_running(data, cases.load(data, cid)))      # no such job in this process
        case = cases.load(data, cid)
        self.assertEqual((case["status"], case["job"]["state"]), ("attention", "failed"))
        self.assertIn("interrupted", cases.timeline(data, cid)[0]["text"])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class CasePageTests(unittest.TestCase):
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

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def post(self, path, fields, csrf=True):
        body = urllib.parse.urlencode({**({"csrf": self.csrf} if csrf else {}), **fields}).encode()
        try:
            with self.opener.open(urllib.request.Request(self.base + path, data=body)) as resp:
                return resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(), dict(exc.headers)

    def new_case(self, title="Plant 3 beaconing", path=SAMPLE, **extra):
        got = self.post("/analyze-folder", {"case": "new", "report_name": title, "path": path, **extra})
        self.assertTrue(jobs.wait_idle(120))        # case analyses run in the background
        return got

    def test_home_starts_empty_and_links_the_form(self):
        status, page = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("No investigations yet", page)
        self.assertIn('href="/cases/new"', page)
        self.assertIn('href="/analyze"', page)
        _, form = self.get("/cases/new")
        self.assertIn("<h1>New investigation</h1>", form)
        self.assertEqual(form.count('<input type="hidden" name="case" value="new">'), 2)   # folder and upload forms
        self.assertIn('name="case_severity"', form)
        self.assertIn("Create case and analyze folder", form)
        _, plain = self.get("/analyze")
        self.assertNotIn('<input type="hidden" name="case"', plain)
        self.assertIn("Analyze folder", plain)

    def test_title_is_required(self):
        status, page, _ = self.new_case(title=" ")
        self.assertEqual(status, 200)
        self.assertIn("Give the investigation a title.", page)
        self.assertIn("<h1>New investigation</h1>", page)          # the same form again
        self.assertEqual(cases.all_cases(self.data), [])

    def test_missing_folder_creates_no_case(self):
        status, page, _ = self.new_case(path=os.path.join(self.tmp, "nope"))
        self.assertIn("Folder not found", page)
        self.assertEqual(cases.all_cases(self.data), [])

    def test_create_analyze_note_move_and_add_data(self):
        status, _, headers = self.new_case(case_severity="High", case_ticket="INC-4821", report_network="Plant 3")
        self.assertEqual(status, 303)
        cid = re.fullmatch(r"/cases/(VS-\d{4}-\d{3})/", headers["Location"])[1]
        case = cases.load(self.data, cid)
        self.assertEqual((case["phase"], case["status"], case["severity"], case["ticket"]),
                         ("triage", "open", "High", "INC-4821"))
        self.assertEqual(len(case["analyses"]), 1)
        run_id = case["analyses"][0]
        job = case["job"]
        self.assertEqual((job["state"], job["run"]), ("done", run_id))
        names = {g["name"] for g in job["sources"]}
        self.assertIn("Nessus scan", names)
        self.assertTrue(all(g["done"] == g["files"] for g in job["sources"]))
        self.assertGreater(sum(g["kept"] for g in job["sources"]), 0)
        status_json = json.loads(self.get(f"/cases/{cid}/status")[1])
        self.assertEqual((status_json["running"], status_json["phase"]), (False, "triage"))
        self.assertTrue(run_id.startswith("Plant-3-beaconing_"))

        _, page = self.get(f"/cases/{cid}/")
        self.assertIn("Plant 3 beaconing", page)
        self.assertIn(f'href="/runs/{run_id}/"', page)
        self.assertIn('aria-current=step>Triage', page)
        self.assertIn("Move to Remediation", page)
        _, run_page = self.get(f"/runs/{run_id}/")
        self.assertIn(f'href="/cases/{cid}/"', run_page)
        _, home = self.get("/")
        self.assertIn(cid, home)
        self.assertNotIn(cid, self.get("/?q=nothing-like-it")[1])
        self.assertIn(cid, self.get("/?q=inc-4821")[1])

        self.assertEqual(self.post(f"/cases/{cid}/notes", {"note": "Reported by OT lead"}, csrf=False)[0], 403)
        self.assertEqual(self.post(f"/cases/{cid}/notes", {"note": "Reported by <OT> lead"})[0], 303)
        page = self.get(f"/cases/{cid}/")[1]
        self.assertIn("Reported by &lt;OT&gt; lead", page)
        self.assertIn("Not a phase you can move to here.", self.post(f"/cases/{cid}/phase", {"phase": "closed"})[1])
        self.assertEqual(self.post(f"/cases/{cid}/phase", {"phase": "remediation"})[0], 303)
        self.assertEqual(cases.load(self.data, cid)["phase"], "remediation")

        _, add = self.get(f"/cases/{cid}/add")
        self.assertIn(f'<input type="hidden" name="case" value="{cid}">', add)
        self.assertIn("Already in this case", add)
        status, _, headers = self.post("/analyze-folder", {"case": cid, "report_name": "Plant 3 beaconing",
                                                            "path": SAMPLE})
        self.assertEqual(headers["Location"], f"/cases/{cid}/")
        self.assertTrue(jobs.wait_idle(120))
        case = cases.load(self.data, cid)
        self.assertEqual((len(case["analyses"]), case["phase"]), (2, "remediation"))
        self.assertEqual(len(case["sources"]), 1)

        # leads from the latest analysis, pinned to the case; then close and reopen
        from vulnflow.web.cases_page import leads
        top = leads(os.path.join(self.data, case["analyses"][-1], "out"))
        self.assertTrue(top)
        host = top[0]["host"]
        page = self.get(f"/cases/{cid}/")[1]
        self.assertIn("Start here: top leads", page)
        self.assertIn(f'explorer.html#investigate={host}', page)
        self.assertIn('<h2>Close the case</h2>', page)
        self.assertEqual(self.post(f"/cases/{cid}/pin", {"host": host, "why": "beacons out"}, csrf=False)[0], 403)
        self.assertEqual(self.post(f"/cases/{cid}/pin", {"host": host, "why": "beacons out"})[0], 303)
        page = self.get(f"/cases/{cid}/")[1]
        self.assertIn("Pinned</span>", page)
        self.assertIn("beacons out", page)
        self.assertIn("Choose the outcome.", self.post(f"/cases/{cid}/close", {"outcome": ""})[1])
        self.assertEqual(self.post(f"/cases/{cid}/close", {"outcome": "remediated", "summary": "Patched <host>"})[0], 303)
        page = self.get(f"/cases/{cid}/")[1]
        self.assertIn("Closed: Confirmed, remediated", page)
        self.assertIn("Patched &lt;host&gt;", page)
        self.assertNotIn(f'href="/cases/{cid}/add"', page)
        self.assertNotIn(cid, self.get("/")[1])                         # not closed is the default list
        self.assertIn(cid, self.get("/?show=closed")[1])
        self.assertEqual(self.post(f"/cases/{cid}/reopen", {})[0], 303)
        self.assertEqual(cases.load(self.data, cid)["phase"], "remediation")

    def test_failed_analysis_keeps_the_case(self):
        empty = os.path.join(self.tmp, "junk")
        os.makedirs(empty)
        with open(os.path.join(empty, "notes.txt"), "w") as fh:
            fh.write("nothing to read here\n")
        status, _, headers = self.new_case(title="Junk", path=empty)
        self.assertEqual(status, 303)
        cid = headers["Location"].split("/")[2]
        case = cases.load(self.data, cid)
        self.assertEqual((case["status"], case["analyses"]), ("attention", []))
        self.assertIn("Analysis failed", self.get(f"/cases/{cid}/")[1])

    def test_unknown_or_closed_cases(self):
        self.assertEqual(self.get("/cases/VS-2026-999/")[0], 404)
        self.assertEqual(self.get("/cases/VS-2026-999/add")[0], 404)
        self.assertEqual(self.post("/cases/VS-2026-999/notes", {"note": "x"})[0], 404)
        self.assertIn("no longer exists", self.post("/analyze-folder", {"case": "VS-2026-999", "path": SAMPLE})[1])
        cid = cases.create(self.data, {"title": "Done"})["id"]
        cases.update(self.data, cid, lambda c: c.update(status="closed", phase="closed"))
        self.assertIn("is closed", self.post("/analyze-folder", {"case": cid, "path": SAMPLE})[1])


if __name__ == "__main__":
    unittest.main()
