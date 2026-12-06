"""Remediation tasks: the case functions (vulnflow/cases.py) and the Tasks card's posts."""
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
from vulnflow.web import tasks_card


class TaskFunctionTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)
        self.cid = cases.create(self.data, {"title": "Fix it"})["id"]

    def test_add_mark_and_edit(self):
        a = cases.add_task(self.data, self.cid, "  Patch   web01 ", "R. Diaz", "2026-11-30", by="Ana")
        b = cases.add_task(self.data, self.cid, "Rotate keys")
        self.assertEqual((a["id"], b["id"]), ("T1", "T2"))
        self.assertEqual((a["text"], a["status"], a["by"], a["done_at"]), ("Patch web01", "open", "Ana", None))
        with self.assertRaises(cases.CaseError):
            cases.add_task(self.data, self.cid, "  ")
        with self.assertRaises(cases.CaseError):
            cases.add_task(self.data, self.cid, "x", due="next week")
        cases.set_task_status(self.data, self.cid, "T1", "done", by="Ana")
        case = cases.load(self.data, self.cid)
        self.assertEqual([t["id"] for t in cases.open_tasks(case)], ["T2"])
        self.assertIsNotNone(cases.tasks(case)[0]["done_at"])
        cases.set_task_status(self.data, self.cid, "T1", "open")
        self.assertIsNone(cases.tasks(cases.load(self.data, self.cid))[0]["done_at"])
        cases.edit_task(self.data, self.cid, "T2", owner="Ops", due="2026-12-01")
        t2 = cases.tasks(cases.load(self.data, self.cid))[1]
        self.assertEqual((t2["text"], t2["owner"], t2["due"]), ("Rotate keys", "Ops", "2026-12-01"))
        for bad in (lambda: cases.set_task_status(self.data, self.cid, "T9", "done"),
                    lambda: cases.set_task_status(self.data, self.cid, "T1", "finished"),
                    lambda: cases.edit_task(self.data, self.cid, "T1", text=" ")):
            with self.assertRaises(cases.CaseError):
                bad()
        cases.set_task_status(self.data, self.cid, "T2", "dropped")
        cases.add_task(self.data, self.cid, "Third")
        self.assertEqual(cases.tasks(cases.load(self.data, self.cid))[-1]["id"], "T3")
        log = cases.timeline(self.data, self.cid)
        texts = [e["text"] for e in log]
        self.assertIn("Task T1 added: Patch web01, owner R. Diaz, due 2026-11-30", texts)
        self.assertIn("Task T1 done: Patch web01", texts)
        self.assertIn("Task T2 dropped: Rotate keys", texts)
        self.assertIn("Task T2 edited (owner, due): Rotate keys", texts)
        self.assertTrue(any(e.get("by") == "Ana" and e["text"].startswith("Task T1 done") for e in log))

    def test_overdue_and_closed(self):
        self.assertTrue(cases.task_overdue({"status": "open", "due": "2026-01-01"}, "2026-01-02"))
        self.assertFalse(cases.task_overdue({"status": "open", "due": "2026-01-02"}, "2026-01-02"))
        self.assertFalse(cases.task_overdue({"status": "done", "due": "2026-01-01"}, "2026-01-02"))
        self.assertFalse(cases.task_overdue({"status": "open", "due": ""}))
        cases.add_task(self.data, self.cid, "Patch")
        cases.update(self.data, self.cid, lambda c: c.update(status="open", phase="remediation"))
        cases.close(self.data, self.cid, "remediated", "")          # open tasks warn, never block
        with self.assertRaises(cases.CaseError):
            cases.add_task(self.data, self.cid, "Late")
        with self.assertRaises(cases.CaseError):
            cases.set_task_status(self.data, self.cid, "T1", "done")
        self.assertEqual(cases.open_tasks({}), [])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class TaskPageTests(unittest.TestCase):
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
        # a case in Triage with one analysis whose results.json has fixes
        run = "Fix_20261016-090000"
        out = os.path.join(self.data, run, "out")
        os.makedirs(out)
        findings = [{"host": "10.0.0.5", "score": 90, "solution": "Upgrade Apache to 2.4.51."},
                    {"host": "10.0.0.5", "score": 50, "solution": "Upgrade Apache to 2.4.51."},
                    {"host": "10.0.0.9", "score": 80, "solution": "Disable <SMBv1>."},
                    {"host": "10.0.0.7", "score": 99, "solution": "Not a lead."}]
        hosts = [{"host": "10.0.0.9", "priority": "P1", "max_score": 80, "indicators": 1}]
        with open(os.path.join(out, "results.json"), "w") as fh:
            json.dump({"hosts": hosts, "findings": findings}, fh)
        self.cid = cases.create(self.data, {"title": "Fix"})["id"]
        cases.update(self.data, self.cid, lambda c: c.update(phase="triage", analyses=[run]))
        cases.pin(self.data, self.cid, "10.0.0.5")
        self.out = out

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
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def test_suggestions_pinned_first_deduped(self):
        case = cases.load(self.data, self.cid)
        self.assertEqual(tasks_card.suggestions(self.out, case),
                         [("10.0.0.5", "Upgrade Apache to 2.4.51."), ("10.0.0.9", "Disable <SMBv1>.")])

    def test_card_add_done_and_close_warning(self):
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertIn("<h2>Tasks</h2>", page)
        self.assertIn("No open tasks.", page)
        self.assertIn("Suggested (2)", page)
        self.assertIn("Disable &lt;SMBv1&gt;.", page)
        self.assertNotIn("Not a lead.", page)
        self.assertEqual(self.post(f"/cases/{self.cid}/tasks", {"text": "Isolate"}, csrf=False)[0], 403)
        self.assertEqual(self.post(f"/cases/{self.cid}/tasks", {"text": "Upgrade Apache to 2.4.51."})[0], 303)
        self.assertEqual(self.post(f"/cases/{self.cid}/tasks", {"text": "Isolate", "owner": "OT", "due": "2020-01-01"})[0], 303)
        self.assertIn("Due date", self.post(f"/cases/{self.cid}/tasks", {"text": "x", "due": "soon"})[1])
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertIn("Suggested (1)", page)
        self.assertIn("Overdue, due 2020-01-01", page)
        self.assertLess(page.index("Isolate"), page.index("Upgrade Apache"))   # overdue first
        self.assertIn("Task T1 added", page)
        self.assertEqual(self.post(f"/cases/{self.cid}/tasks/status", {"task": "T1", "status": "done"})[0], 303)
        self.assertEqual(self.post(f"/cases/{self.cid}/tasks/edit", {"task": "T2", "owner": "IT"})[0], 303)
        self.assertEqual(cases.tasks(cases.load(self.data, self.cid))[1]["owner"], "IT")
        self.assertIn("No such task.", self.post(f"/cases/{self.cid}/tasks/status", {"task": "T7", "status": "done"})[1])
        cases.set_phase(self.data, self.cid, "remediation")
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertIn("<summary>1 done</summary>", page)
        self.assertIn("1 task still open", page)
        self.assertEqual(self.post(f"/cases/{self.cid}/close", {"outcome": "remediated"})[0], 303)
        page = self.get(f"/cases/{self.cid}/")[1]
        self.assertIn("<h2>Tasks</h2>", page)
        self.assertNotIn(f'action="/cases/{self.cid}/tasks', page)

    def test_hidden_before_triage(self):
        cases.update(self.data, self.cid, lambda c: c.update(phase="intake"))
        self.assertNotIn("<h2>Tasks</h2>", self.get(f"/cases/{self.cid}/")[1])


if __name__ == "__main__":
    unittest.main()
