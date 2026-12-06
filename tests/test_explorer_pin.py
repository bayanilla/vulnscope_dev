"""Pin to case from the Explorer (vulnflow/web/explorer_pin.py, vulnflow/static/casepin.js)."""
import html
import json
import os
import re
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from vulnflow import cases, saved
from vulnflow.correlate import Config

PAGE = "<!doctype html><html><head><title>x</title></head><body>explorer</body></html>"


class ExplorerPinTests(unittest.TestCase):
    def setUp(self):
        from vulnflow.web import make_handler
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.data, Config()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}"
        for run in ("run_a", "run_b"):
            os.makedirs(os.path.join(self.data, run, "out"))
            with open(os.path.join(self.data, run, "out", "explorer.html"), "w", encoding="utf-8") as fh:
                fh.write(PAGE)
        self.cid = cases.create(self.data, {"title": "Beaconing"})["id"]
        cases.finish_analysis(self.data, self.cid, ["run_a"])

    def get(self, path):
        with urllib.request.urlopen(self.base + path) as resp:
            return resp.read().decode()

    def meta(self, page):
        m = re.search(r'<meta name="vulnscope-case" content="([^"]+)">', page)
        return json.loads(html.unescape(m[1])) if m else None

    def pin(self, body, csrf=None):
        info = self.meta(self.get("/runs/run_a/explorer.html")) or {}
        data = json.dumps({"csrf": info.get("csrf", "") if csrf is None else csrf, "source": "run_a", **body}).encode()
        req = urllib.request.Request(f"{self.base}/cases/{self.cid}/pin.json", data=data,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_page_gets_case_and_script_only_for_an_open_case(self):
        page = self.get("/runs/run_a/explorer.html")
        info = self.meta(page)
        self.assertEqual((info["id"], info["run"]), (self.cid, "run_a"))
        self.assertIn("window.VSPin", page)
        self.assertIn('<meta name="vulnscope-contacts"', page)          # still there
        plain = self.get("/runs/run_b/explorer.html")                      # not in a case
        self.assertIsNone(self.meta(plain))
        self.assertNotIn("window.VSPin", plain)
        cases.close(self.data, self.cid, "benign", "")
        self.assertNotIn("window.VSPin", self.get("/runs/run_a/explorer.html"))

    def test_reopened_report_gets_no_pin_controls(self):
        with open(os.path.join(self.data, "run_a", saved.MARKER), "w", encoding="utf-8") as fh:
            json.dump({"source": "/somewhere"}, fh)
        self.assertNotIn("window.VSPin", self.get("/runs/run_a/explorer.html"))

    def test_pins_typed_leads_with_time_source_and_count(self):
        status, got = self.pin({"kind": "alert", "value": "ET EXPLOIT x: 203.0.113.5 → web01",
                                "why": "first exploit", "when": "2026-03-01T10:00:00Z"})
        self.assertEqual((status, got), (200, {"ok": True, "case": self.cid, "pins": 1, "added": True}))
        from vulnflow.web import cases_page
        self.addCleanup(setattr, cases_page, "ANALYST", cases_page.ANALYST)
        cases_page.ANALYST = lambda req: "Ana"
        self.assertEqual(self.pin({"kind": "host", "value": "10.0.1.10"})[1]["pins"], 2)
        self.assertEqual(cases.load(self.data, self.cid)["pins"][1]["by"], "Ana")
        status, got = self.pin({"kind": "host", "value": "10.0.1.10"})
        self.assertEqual((got["pins"], got["added"]), (2, False))
        p = cases.load(self.data, self.cid)["pins"][0]
        self.assertEqual((p["kind"], p["when"], p["source"], p["why"]),
                         ("alert", "2026-03-01T10:00:00Z", "run_a", "first exploit"))
        texts = [e["text"] for e in cases.timeline(self.data, self.cid)]
        self.assertTrue(any(t.startswith("Pinned alert ET EXPLOIT x") for t in texts), texts)

    def test_refusals(self):
        self.assertEqual(self.pin({"kind": "host", "value": "h"}, csrf="wrong")[0], 403)
        status, got = self.pin({"kind": "host", "value": "h", "source": "run_b"})
        self.assertEqual(status, 400)
        self.assertIn("not part of", got["error"])
        self.assertEqual(self.pin({"kind": "bogus", "value": "h"})[0], 400)
        self.assertEqual(self.pin({"kind": "event", "value": "x", "when": "yesterday"})[0], 400)
        self.assertEqual(self.pin({"kind": "ip", "value": "  "})[0], 400)
        info = self.meta(self.get("/runs/run_a/explorer.html"))
        cases.close(self.data, self.cid, "benign", "")
        status, got = self.pin({"kind": "host", "value": "h"}, csrf=info["csrf"])
        self.assertEqual(status, 409)
        self.assertIn("closed", got["error"])
        self.assertNotIn("pins", cases.load(self.data, self.cid))


if __name__ == "__main__":
    unittest.main()
