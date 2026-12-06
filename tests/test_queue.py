"""The queue: analysts, assignment, SLA clocks (vulnflow/sla.py, vulnflow/team.py) and their pages."""
import http.client
import os
import re
import shutil
import tempfile
import threading
import unittest
import urllib.parse
from datetime import datetime, timedelta
from http.server import ThreadingHTTPServer

from vulnflow import cases, sla, team
from vulnflow.correlate import Config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "samples", "scan_and_telemetry")
NOW = datetime(2026, 10, 16, 12, 0, 0)


def case(severity="High", opened="2026-10-16T09:00:00", **extra):
    c = {"id": "VS-2026-001", "severity": severity, "status": "open", "opened": opened,
         "phase_times": {"intake": opened}, "times": {}, "closed": None}
    c.update(extra)
    return c


class SlaMathTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)
        self.goals = sla.targets(self.data)

    def test_defaults(self):
        self.assertEqual(self.goals["Critical"], {"triage": 3600, "contain": 86400})
        self.assertEqual(self.goals["Low"], {"triage": 72 * 3600, "contain": 720 * 3600})

    def test_running_clock(self):
        st = sla.status(case(), self.goals, NOW)                  # High: 4h triage, opened 3h ago
        self.assertEqual(st["current"], "triage")
        self.assertEqual(st["triage"]["state"], "running")
        self.assertEqual((st["triage"]["target"], st["triage"]["elapsed"], st["triage"]["remaining"]),
                         (14400, 10800, 3600))
        self.assertFalse(st["over"])
        self.assertEqual(sla.summary(st), ("1h left", "running"))

    def test_breached_while_running(self):
        st = sla.status(case("Critical", opened="2026-10-16T10:20:00"), self.goals, NOW)
        self.assertEqual(st["triage"]["state"], "breached")
        self.assertTrue(st["over"])
        self.assertEqual(sla.summary(st), ("over by 40m", "over"))

    def test_met_then_contain_runs_from_detected(self):
        c = case(phase_times={"intake": "2026-10-16T09:00:00", "triage": "2026-10-16T10:00:00"},
                 times={"detected": "2026-10-16T08:00:00"})
        st = sla.status(c, self.goals, NOW)
        self.assertEqual((st["triage"]["state"], st["triage"]["elapsed"]), ("met", 3600))
        self.assertEqual(st["current"], "contain")
        self.assertEqual((st["contain"]["elapsed"], st["contain"]["remaining"]), (4 * 3600, 68 * 3600))
        self.assertEqual(sla.summary(st)[0], "2d 20h left")
        c["times"]["contained"] = "2026-10-20T09:00:00"                  # 97h after detection
        st = sla.status(c, self.goals, NOW)
        self.assertEqual(st["contain"]["state"], "breached")
        self.assertIsNone(st["current"])
        self.assertFalse(st["over"])
        self.assertEqual(sla.summary(st), ("missed", "missed"))

    def test_closed_without_end_time_is_stopped(self):
        c = case(status="closed", closed="2026-10-16T09:30:00")
        st = sla.status(c, self.goals, NOW)
        self.assertEqual((st["triage"]["state"], st["contain"]["state"]), ("stopped", "stopped"))
        self.assertEqual(st["triage"]["elapsed"], 1800)
        self.assertIsNone(st["current"])
        self.assertEqual(sla.summary(st), ("", ""))

    def test_saved_targets_and_bad_values(self):
        sla.save_targets(self.data, {**sla.DEFAULTS, "Low": {"triage": 7200, "contain": 9000}})
        self.assertEqual(sla.targets(self.data)["Low"], {"triage": 7200, "contain": 9000})
        with self.assertRaises(cases.CaseError):
            sla.save_targets(self.data, {**sla.DEFAULTS, "Low": {"triage": 0, "contain": 9000}})
        st = sla.status(case("Bogus"), sla.targets(self.data), NOW)
        self.assertEqual(st["severity"], "Medium")


class TeamTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)

    def test_add_remove_assign(self):
        team.add(self.data, "  Ana   Ruiz ")
        with self.assertRaises(cases.CaseError):
            team.add(self.data, "ana ruiz")
        self.assertEqual(team.analysts(self.data), ["Ana Ruiz"])
        cid = cases.create(self.data, {"title": "T"})["id"]
        with self.assertRaises(cases.CaseError):
            team.assign(self.data, cid, "Mallory")
        team.assign(self.data, cid, "Ana Ruiz", by="Lead")
        team.assign(self.data, cid, "Ana Ruiz", by="Lead")               # no change, logged once
        self.assertEqual(cases.load(self.data, cid)["assignee"], "Ana Ruiz")
        events = [e for e in cases.timeline(self.data, cid) if e["text"].startswith("Assigned")]
        self.assertEqual([(e["text"], e["by"]) for e in events], [("Assigned to Ana Ruiz", "Lead")])
        team.remove(self.data, "Ana Ruiz")
        self.assertEqual(team.analysts(self.data), [])


class QueuePageTests(unittest.TestCase):
    def setUp(self):
        from vulnflow.web import make_handler
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.data)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.data, Config()))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.cookie = ""
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', self.get("/team")[1])[1]

    def request(self, method, path, fields=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        headers = {"Host": f"127.0.0.1:{self.srv.server_port}"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        body = None
        if fields is not None:
            body = urllib.parse.urlencode(fields)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode()
        conn.close()
        return resp.status, data, resp

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, fields, csrf=True):
        return self.request("POST", path, {**({"csrf": self.csrf} if csrf else {}), **fields})

    def test_analyst_cookie_assign_and_filters(self):
        from vulnflow.web import cases_page
        self.assertEqual(self.post("/team/analysts", {"name": "Ana"}, csrf=False)[0], 403)
        self.assertEqual(self.post("/team/analysts", {"name": "Ana"})[0], 303)
        self.assertEqual(self.post("/team/analysts", {"name": "Bo <b>"})[0], 303)
        page = self.get("/team")[1]
        self.assertIn("honor system, not a sign-in", page)
        self.assertIn("Bo &lt;b&gt;", page)

        self.assertEqual(self.post("/team/me", {"name": "Mallory"})[0], 400)
        status, _, resp = self.post("/team/me", {"name": "Ana"})
        self.assertEqual(status, 303)
        set_cookie = resp.getheader("Set-Cookie")
        for part in ("vs_analyst=Ana", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(part, set_cookie)
        self.cookie = "vs_analyst=Ana"

        class Req:                                    # the hook reads the cookie and the team list
            def __init__(self, value):
                self.app = type("A", (), {"data_dir": self.data_dir})()
                self.value = value

            def cookie(self, name):
                return self.value if name == "vs_analyst" else None
        Req.data_dir = self.data
        self.assertEqual(cases_page.analyst(Req("Ana")), "Ana")
        self.assertEqual(cases_page.analyst(Req("Mallory")), "")

        mine = cases.create(self.data, {"title": "Mine", "severity": "Critical"})["id"]
        other = cases.create(self.data, {"title": "Other", "severity": "Low"})["id"]
        self.assertEqual(self.post(f"/cases/{mine}/assign", {"assignee": "Ana"}, csrf=False)[0], 403)
        self.assertEqual(self.post(f"/cases/{mine}/assign", {"assignee": "Ana"})[0], 303)
        self.assertIn("Choose an analyst from the team.", self.post(f"/cases/{other}/assign", {"assignee": "Eve"})[1])
        events = cases.timeline(self.data, mine)
        self.assertEqual((events[0]["text"], events[0]["by"]), ("Assigned to Ana", "Ana"))

        page = self.get(f"/cases/{mine}/")[1]
        self.assertIn("Assigned: Ana", page)
        self.assertIn("Triage SLA: ", page)
        self.assertIn(f'action="/cases/{mine}/assign"', page)

        home = self.get("/")[1]
        self.assertIn("<th>Assignee</th>", home)
        self.assertIn("Over SLA", home)
        self.assertIn("left", home)
        mine_only = self.get("/?view=mine")[1]
        self.assertIn(mine, mine_only)
        self.assertNotIn(other, mine_only)
        unassigned = self.get("/?view=unassigned")[1]
        self.assertIn(other, unassigned)
        self.assertNotIn(mine, unassigned)
        by_sev = self.get("/?sort=severity")[1]
        self.assertLess(by_sev.index(mine), by_sev.index(other))
        by_sla = self.get("/?sort=sla")[1]
        self.assertLess(by_sla.index(mine), by_sla.index(other))    # Critical's 1h runs out first
        self.cookie = ""
        self.assertIn("choose your name on the", self.get("/?view=mine")[1])

    def test_over_sla_tile_and_targets(self):
        c = cases.create(self.data, {"title": "Late", "severity": "Critical"}, datetime.now() - timedelta(days=3))
        home = self.get("/")[1]
        self.assertRegex(home, r'class="tile over"[^>]*><b>1</b><span>Over SLA')
        self.assertIn("over by", home)
        self.assertEqual(self.post("/team/sla", {f"{s}_{k}": "x" for s in sla.DEFAULTS for k in ("triage", "contain")})[0], 400)
        fields = {f"{s}_{k}": "8000" for s in sla.DEFAULTS for k in ("triage", "contain")}
        self.assertEqual(self.post("/team/sla", fields)[0], 303)
        self.assertEqual(sla.targets(self.data)["Critical"]["triage"], 8000 * 3600)
        self.assertNotIn("over by", self.get("/")[1])
        self.assertEqual(self.post("/team/sla", {"action": "reset"})[0], 303)
        self.assertEqual(sla.targets(self.data), sla.DEFAULTS)
        self.assertIn(c["id"], self.get("/?sort=oldest")[1])

    def test_new_investigation_with_assignee_and_foreign_posts(self):
        from vulnflow.web import jobs
        self.assertNotIn('name="case_assignee"', self.get("/cases/new")[1])      # no team yet
        team.add(self.data, "Ana")
        self.assertIn('<select id="case_assignee" name="case_assignee">', self.get("/cases/new")[1])
        status, _, resp = self.post("/analyze-folder", {"case": "new", "report_name": "Beacon", "case_owner": "OT plant",
                                                         "case_assignee": "Ana", "path": SAMPLE})
        self.assertTrue(jobs.wait_idle(120))
        self.assertEqual(status, 303)
        cid = re.fullmatch(r"/cases/(VS-\d{4}-\d{3})/", resp.getheader("Location"))[1]
        made = cases.load(self.data, cid)
        self.assertEqual((made["assignee"], made["owner"]), ("Ana", "OT plant"))
        self.assertIn("Assigned to Ana", [e["text"] for e in cases.timeline(self.data, cid)])
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=10)
        body = urllib.parse.urlencode({"csrf": self.csrf, "name": "Ana"})
        conn.request("POST", "/team/me", body, {"Host": "127.0.0.1:%d" % self.srv.server_port,
                                                "Origin": "http://evil.example",
                                                "Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()


if __name__ == "__main__":
    unittest.main()
