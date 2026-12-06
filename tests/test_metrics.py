"""Metrics: the figures (vulnflow/metrics.py) and the page that shows them (GET /metrics)."""
import json
import os
import shutil
import sys
import tempfile
import threading
import types
import unittest
import urllib.error
import urllib.request
from datetime import datetime
from http.server import ThreadingHTTPServer

from vulnflow import cases, metrics
from vulnflow.correlate import Config

NOW = datetime(2026, 12, 6, 12, 0, 0)          # a Sunday


def case(cid, opened, severity="Medium", network="", status="open", closed=None, outcome=None,
         triage=None, times=None, **extra):
    c = {"id": cid, "title": cid, "severity": severity, "network": network, "status": status,
         "opened": opened, "closed": closed, "outcome": outcome,
         "phase_times": {"intake": opened, **({"triage": triage} if triage else {})}, "times": times or {}}
    c.update(extra)
    return c


CASES = [
    # opened 2 days ago, triaged after 2 h, still open
    case("VS-2026-001", "2026-12-04T12:00:00", "High", "Plant 3", triage="2026-12-04T14:00:00"),
    # opened 10 days ago, closed 6 days ago as benign after 4 days; triage after 1 h
    case("VS-2026-002", "2026-11-26T12:00:00", "Low", "Plant 3", "closed", "2026-11-30T12:00:00", "benign",
         triage="2026-11-26T13:00:00",
         times={"first_activity": "2026-11-20T00:00:00", "detected": "2026-11-22T00:00:00",
                "contained": "2026-11-22T06:00:00"}),
    # opened 40 days ago, closed 1 day ago, remediated
    case("VS-2026-003", "2026-10-27T12:00:00", "High", "HQ", "closed", "2026-12-05T12:00:00", "remediated"),
    # opened 100 days ago, still open (backlog > 30 d)
    case("VS-2026-004", "2026-08-28T12:00:00", "Critical", "", "attention"),
]


class ComputeTests(unittest.TestCase):
    def test_no_cases(self):
        m = metrics.compute([], NOW, 30)
        self.assertEqual(m["counts"], {"cases": 0, "opened": 0, "closed": 0, "backlog": 0, "over_sla": None})
        self.assertIsNone(m["medians"]["to_close"]["seconds"])
        self.assertIsNone(m["benign_rate"]["rate"])
        self.assertEqual(len(m["weekly"]), 12)
        self.assertEqual(sum(b["count"] for b in m["backlog_age"]), 0)
        self.assertEqual(m["networks"], [])
        self.assertIsNone(m["assignees"])
        json.dumps(m)

    def test_one_case(self):
        m = metrics.compute(CASES[:1], NOW, 7)
        self.assertEqual((m["counts"]["opened"], m["counts"]["closed"], m["counts"]["backlog"]), (1, 0, 1))
        self.assertEqual(m["medians"]["to_triage"], {"seconds": 7200, "n": 1})
        self.assertEqual(m["networks"], [{"network": "Plant 3", "count": 1}])

    def test_period_counts_and_medians(self):
        m = metrics.compute(CASES, NOW, 30)
        self.assertEqual(m["since"], "2026-11-06T12:00:00")
        self.assertEqual(m["counts"], {"cases": 4, "opened": 2, "closed": 2, "backlog": 2, "over_sla": None})
        self.assertEqual(m["medians"]["to_triage"], {"seconds": (7200 + 3600) / 2, "n": 2})
        self.assertEqual(m["medians"]["to_close"], {"seconds": (4 * 86400 + 39 * 86400) / 2, "n": 2})
        self.assertEqual(m["medians"]["dwell"], {"seconds": 2 * 86400, "n": 1})
        self.assertEqual(m["medians"]["to_contain"], {"seconds": 6 * 3600, "n": 1})
        self.assertEqual(m["benign_rate"], {"rate": 0.5, "benign": 1, "closed": 2})
        sev = {s["severity"]: s for s in m["close_by_severity"]}
        self.assertEqual(sev["Low"]["seconds"], 4 * 86400)
        self.assertEqual(sev["High"]["seconds"], 39 * 86400)
        self.assertEqual(sev["Critical"]["n"], 0)
        self.assertEqual({o["outcome"]: o["count"] for o in m["outcomes"]},
                         {"remediated": 1, "accepted": 0, "benign": 1, "inconclusive": 0})
        self.assertEqual(m["networks"], [{"network": "Plant 3", "count": 2}])
        self.assertEqual({b["bucket"]: b["count"] for b in m["backlog_age"]},
                         {"<1d": 0, "1–3d": 1, "3–7d": 0, "7–30d": 0, ">30d": 1})
        self.assertEqual(m["options"]["networks"], ["HQ", "Plant 3"])

    def test_periods(self):
        self.assertEqual(metrics.compute(CASES, NOW, 7)["counts"]["opened"], 1)
        self.assertEqual(metrics.compute(CASES, NOW, 7)["counts"]["closed"], 2)
        every = metrics.compute(CASES, NOW, None)
        self.assertEqual((every["counts"]["opened"], every["since"]), (4, None))
        self.assertEqual({n["network"] for n in every["networks"]}, {"Plant 3", "HQ", metrics.NO_NETWORK})

    def test_weekly_buckets(self):
        weeks = metrics.compute(CASES, NOW, 30)["weekly"]
        self.assertEqual(weeks[-1]["week"], "2026-11-30")              # this week's Monday
        self.assertEqual(weeks[0]["week"], "2026-09-14")
        self.assertEqual(weeks[-1], {"week": "2026-11-30", "opened": 1, "closed": 2})
        self.assertEqual(weeks[-2], {"week": "2026-11-23", "opened": 1, "closed": 0})
        self.assertEqual(sum(w["opened"] for w in weeks), 3)          # the 100-day-old case is out of range

    def test_filters(self):
        m = metrics.compute(CASES, NOW, None, {"network": "Plant 3"})
        self.assertEqual(m["counts"]["cases"], 2)
        m = metrics.compute(CASES, NOW, None, {"severity": "High", "network": ""})
        self.assertEqual((m["counts"]["cases"], m["filters"]), (2, {"severity": "High"}))
        self.assertEqual(metrics.compute(CASES, NOW, None, {"severity": "Low", "network": "HQ"})["counts"]["cases"], 0)

    def test_assignee_load(self):
        some = [{**CASES[0], "assignee": "ana"}, CASES[1], CASES[3]]
        self.assertEqual(metrics.compute(some, NOW, 30)["assignees"],
                         [{"assignee": "ana", "open": 1}, {"assignee": "Unassigned", "open": 1}])

    def test_over_sla_with_an_sla_module(self):
        fake = types.ModuleType("vulnflow.sla")
        fake.status = lambda c, targets, now: {"triage": {"state": "breached" if c["id"] == "VS-2026-004" else "met"},
                                                "contain": {"state": "running"}}
        sys.modules["vulnflow.sla"] = fake
        self.addCleanup(sys.modules.pop, "vulnflow.sla", None)
        self.assertEqual(metrics.compute(CASES, NOW, 30, sla_targets={})["counts"]["over_sla"], 1)
        self.assertIsNone(metrics.compute(CASES, NOW, 30)["counts"]["over_sla"])

    def test_triage_time_from_the_timeline(self):
        old = case("VS-2025-001", "2025-01-01T09:00:00")
        old.pop("phase_times")
        line = [{"at": "2025-01-01T09:30:00", "text": "Note mentioning nothing"},
                {"at": "2025-01-01T09:20:00", "text": "Analysis #1 finished; moved to Triage"},
                {"at": "2025-01-01T09:00:00", "text": "Case created"}]
        filled = metrics.with_triage_time(old, line)
        self.assertNotIn("phase_times", old)
        self.assertEqual(cases.durations(filled)["to_triage"], 1200)
        self.assertIs(metrics.with_triage_time(CASES[0], line), CASES[0])     # phase times win
        self.assertIs(metrics.with_triage_time(old, []), old)

    def test_duration_text(self):
        self.assertEqual([metrics.duration_text(s) for s in (None, 59, 45 * 60, 5 * 3600 + 1200, 7200, 3.5 * 86400)],
                         ["—", "1m", "45m", "5h 20m", "2h", "3.5d"])


class MetricsPageTests(unittest.TestCase):
    def setUp(self):
        from vulnflow.web import make_handler
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.data)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.data, Config()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}"

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def test_empty(self):
        status, body = self.get("/metrics")
        self.assertEqual(status, 200)
        self.assertIn("<h1>Metrics</h1>", body)
        self.assertIn("No investigations yet", body)
        self.assertIn('href="/metrics" aria-current="page"', body)
        status, raw = self.get("/metrics.json")
        self.assertEqual((status, json.loads(raw)["counts"]["cases"]), (200, 0))

    def test_cases_and_filters(self):
        a = cases.create(self.data, cases.clean({"report_name": "Beacon", "report_network": "Plant <3>",
                                                 "case_severity": "high"}))["id"]
        b = cases.create(self.data, cases.clean({"report_name": "Old one", "case_severity": "low"}))["id"]
        cases.finish_analysis(self.data, a, ["run_a"])
        cases.set_phase(self.data, a, "remediation")
        cases.close(self.data, a, "benign", "")
        cases.update(self.data, b, lambda c: c.pop("phase_times"))       # a case from before phase times
        cases.log(self.data, b, "Analysis #1 finished; moved to Triage")
        status, body = self.get("/metrics?period=7")
        self.assertEqual(status, 200)
        for text in ("Median time to close (MTTR)", "Benign rate", "100%", "Opened and closed per week",
                     "Open backlog by age", "Outcomes", "Cases by network", "Plant &lt;3&gt;", "Last 7 days"):
            self.assertIn(text, body)
        self.assertNotIn("Plant <3>", body)
        self.assertNotIn("Median dwell", body)                  # no key times anywhere
        self.assertNotIn("Open load per assignee", body)
        m = json.loads(self.get("/metrics.json?period=all")[1])
        self.assertEqual((m["counts"]["opened"], m["counts"]["closed"], m["counts"]["backlog"]), (2, 1, 1))
        self.assertEqual(m["medians"]["to_triage"]["n"], 2)     # one from the timeline
        m = json.loads(self.get("/metrics.json?severity=Low&period=bogus")[1])
        self.assertEqual((m["counts"]["cases"], m["period_days"]), (1, 30))
        status, body = self.get("/metrics?network=Nowhere")
        self.assertIn("No investigations match", body)


if __name__ == "__main__":
    unittest.main()
