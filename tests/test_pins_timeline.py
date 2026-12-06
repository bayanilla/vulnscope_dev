"""Leads of every kind and the incident timeline on the case page (vulnflow/web/pins_page.py)."""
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
from vulnflow.web import cases_page
from vulnflow.web.pins_page import incident_timeline


class IncidentTimelineTests(unittest.TestCase):
    def test_rows_are_oldest_first_with_milestones(self):
        case = {"pins": [
            {"kind": "alert", "value": "IPS alert", "why": "callback", "when": "2026-10-16T09:00", "source": "run-1"},
            {"host": "10.0.0.5", "why": "P1"},                                   # old host pin, no time
            {"kind": "event", "value": "First login", "when": "2026-10-16T02:00:00"},
            {"kind": "ip", "value": "203.0.113.45"},                             # no time: not on the timeline
            {"kind": "hash", "value": "abc", "when": "not a time"}],
            "times": {"detected": "2026-10-16T09:00", "first_activity": "2026-10-16T03:12"}}
        rows = incident_timeline(case)
        self.assertEqual([(r["kind"], r["text"]) for r in rows],
                         [("event", "First login"), ("milestone", "First malicious activity"),
                          ("milestone", "Detected"), ("alert", "IPS alert"), ("hash", "abc")])
        self.assertEqual(rows[3], {"at": "2026-10-16T09:00", "kind": "alert", "label": "Alert", "text": "IPS alert",
                                   "why": "callback", "source": "run-1"})
        self.assertEqual(rows[1]["label"], "Key time")
        self.assertEqual(incident_timeline({}), [])

    def test_zoned_times_sort_with_local_ones(self):
        rows = incident_timeline({"pins": [{"kind": "event", "value": "b", "when": "2026-10-16T12:00:00+00:00"},
                                           {"kind": "event", "value": "a", "when": "2026-10-15T12:00:00Z"}]})
        self.assertEqual([r["text"] for r in rows], ["a", "b"])


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class PinsPageTests(unittest.TestCase):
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
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', self.get("/cases/new"))[1]
        self.cid = cases.create(self.data, {"title": "Beaconing"})["id"]
        saved = cases_page.ANALYST
        cases_page.ANALYST = lambda req: "R. Diaz"
        self.addCleanup(setattr, cases_page, "ANALYST", saved)

    def get(self, path):
        with urllib.request.urlopen(self.base + path) as resp:
            return resp.read().decode()

    def post(self, path, fields, csrf=True):
        body = urllib.parse.urlencode({**({"csrf": self.csrf} if csrf else {}), **fields}).encode()
        try:
            with self.opener.open(urllib.request.Request(self.base + path, data=body)) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def test_cards_render_and_pin_form_works(self):
        page = self.get(f"/cases/{self.cid}/")
        self.assertIn("<h2>Leads</h2>", page)
        self.assertIn("No leads yet besides hosts.", page)
        self.assertIn('type="datetime-local" name="when"', page)
        self.assertNotIn("<h2>Incident timeline</h2>", page)                  # nothing to show yet

        self.assertEqual(self.post(f"/cases/{self.cid}/pin", {"kind": "ip", "value": "203.0.113.45"}, csrf=False)[0], 403)
        self.assertEqual(self.post(f"/cases/{self.cid}/pin", {"kind": "ip", "value": "203.0.113.45",
                                                               "why": "<callback>"})[0], 303)
        page = self.get(f"/cases/{self.cid}/")
        self.assertIn("<h2>Incident timeline</h2>", page)
        self.assertIn("Events pinned with a time appear here.", page)
        self.assertIn("&lt;callback&gt;", page)
        self.assertIn("Pinned by R. Diaz", page)

        self.assertEqual(self.post(f"/cases/{self.cid}/pin", {"kind": "alert", "value": "IPS alert 2210",
                                                               "when": "2026-10-16T03:12", "why": "first sign"})[0], 303)
        cases.set_times(self.data, self.cid, {"detected": "2026-10-16T09:40"})
        page = self.get(f"/cases/{self.cid}/")
        timeline = page[page.index("<h2>Incident timeline</h2>"):]
        self.assertLess(timeline.index("IPS alert 2210"), timeline.index("Detected"))
        self.assertIn("2026-10-16 03:12", timeline)
        self.assertLess(page.index("<h2>Leads</h2>"), page.index("<h2>Incident timeline</h2>"))
        self.assertLess(page.index("<h2>Incident timeline</h2>"), page.index("<h2>Analyses</h2>"))

        status, page = self.post(f"/cases/{self.cid}/pin", {"kind": "event", "value": "x", "when": "soon"})
        self.assertEqual(status, 200)
        self.assertIn("ISO date and time", page)

        self.assertEqual(self.post(f"/cases/{self.cid}/unpin", {"kind": "ip", "value": "203.0.113.45"})[0], 303)
        pins = cases.load(self.data, self.cid)["pins"]
        self.assertEqual([p["value"] for p in pins], ["IPS alert 2210"])
        self.assertEqual(pins[0]["by"], "R. Diaz")
        log = cases.timeline(self.data, self.cid)
        self.assertTrue(any(e["text"] == "Unpinned 203.0.113.45" and e.get("by") == "R. Diaz" for e in log))

    def test_host_pins_stay_out_of_leads(self):
        cases.pin(self.data, self.cid, "10.0.0.5", "P1")
        page = self.get(f"/cases/{self.cid}/")
        leads = page[page.index("<h2>Leads</h2>"):page.index("</section>", page.index("<h2>Leads</h2>"))]
        self.assertNotIn("10.0.0.5", leads)

    def test_closed_case_has_no_forms(self):
        cases.pin(self.data, self.cid, "evil.example", kind="domain")
        cases.close(self.data, self.cid, "benign", "")
        page = self.get(f"/cases/{self.cid}/")
        self.assertIn("evil.example", page)
        self.assertNotIn(f'action="/cases/{self.cid}/unpin"', page)
        self.assertNotIn('class="pinform"', page)


if __name__ == "__main__":
    unittest.main()
