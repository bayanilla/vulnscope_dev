"""Observables across cases (vulnflow/observables.py), the watchlist and their pages."""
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
from unittest import mock

from vulnflow import cases
from vulnflow import observables as obs
from vulnflow.correlate import Config
from vulnflow.ioc_archive import read_archives
from vulnflow.web import jobs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "samples", "scan_and_telemetry")


def results(data_dir, run_id, iocs=(), hosts=(), findings=(), window=("2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z")):
    out = os.path.join(data_dir, run_id, "out")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump({"generated": "2026-10-03T00:00:00Z",
                   "summary": {"window_start": window[0], "window_end": window[1]},
                   "ioc_matches": [{"type": t, "value": v} for t, v in iocs],
                   "hosts": list(hosts), "findings": list(findings)}, fh)


def make_case(data_dir, title, runs=(), pins=()):
    cid = cases.create(data_dir, {"title": title})["id"]
    if runs:
        cases.finish_analysis(data_dir, cid, list(runs))
    for kind, value in pins:
        cases.pin(data_dir, cid, value, kind=kind)
    return cid


class ObservableTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)
        obs._memo.clear()

    def test_collects_iocs_hosts_cves_and_pins_across_cases(self):
        results(self.data, "run_a", iocs=[("domain", "Bad.Example."), ("ip", "203.0.113.9")],
                hosts=[{"host": "10.0.0.5", "indicators": 2}, {"host": "10.0.0.6", "indicators": 0}],
                findings=[{"priority": "P1", "cves": ["cve-2021-41773"]}, {"priority": "P3", "cves": ["CVE-2000-0001"]}])
        results(self.data, "run_b", iocs=[("domain", "bad.example")], window=("2026-11-01T00:00:00Z", "2026-11-05T00:00:00Z"))
        a = make_case(self.data, "Plant 3", ["run_a"])
        b = make_case(self.data, "Plant 4", ["run_b"], pins=[("cve", "CVE-2021-41773"), ("identity", "arn:aws:iam::1:user/x")])
        found = {(o["type"], o["value"]): o for o in obs.collect(self.data)}
        self.assertNotIn(("cve", "CVE-2000-0001"), found)              # P3 only
        self.assertNotIn(("host", "10.0.0.6"), found)                  # no indicators
        self.assertIn(("host", "10.0.0.5"), found)
        self.assertIn(("identity", "arn:aws:iam::1:user/x"), found)
        dom = found[("domain", "bad.example")]                         # normalized: case and trailing dot
        self.assertTrue(dom["recurring"])
        self.assertEqual({c["id"] for c in dom["cases"]}, {a, b})
        self.assertEqual((dom["first_seen"], dom["last_seen"], dom["count"]),
                         ("2026-10-01T00:00:00", "2026-11-05T00:00:00", 2))
        self.assertTrue(found[("cve", "CVE-2021-41773")]["recurring"])
        self.assertFalse(found[("ip", "203.0.113.9")]["recurring"])
        self.assertEqual(obs.collect(self.data)[0]["recurring"], True)  # most cases first
        rel = obs.related(self.data, a)
        self.assertEqual([r["case"]["id"] for r in rel], [b])
        self.assertEqual(set(rel[0]["shared"]), {("domain", "bad.example"), ("cve", "CVE-2021-41773")})
        self.assertEqual(obs.related(self.data, make_case(self.data, "Alone")), [])

    def test_index_rereads_only_what_changed(self):
        results(self.data, "run_a", iocs=[("ip", "203.0.113.9")])
        results(self.data, "run_b", iocs=[("ip", "203.0.113.9")])
        make_case(self.data, "A", ["run_a"])
        make_case(self.data, "B", ["run_b"])
        obs.collect(self.data)
        self.assertTrue(os.path.isfile(os.path.join(self.data, "observables", "index.json")))
        obs._memo.clear()
        with mock.patch.object(obs, "run_items", wraps=obs.run_items) as read:
            obs.collect(self.data)
            self.assertEqual(read.call_count, 0)                       # from index.json
            results(self.data, "run_b", iocs=[("ip", "203.0.113.10"), ("ip", "203.0.113.9")])
            got = {o["value"] for o in obs.collect(self.data)}
            self.assertEqual(read.call_count, 1)
        self.assertIn("203.0.113.10", got)

    def test_watchlist_is_an_ioc_list(self):
        self.assertIsNone(obs.snapshot(self.data, os.path.join(self.data, "run")))
        self.assertTrue(obs.watch(self.data, "domain", "evil[.]example", "https://blog.example/post"))
        self.assertFalse(obs.watch(self.data, "domain", "EVIL.example"))   # already there
        self.assertTrue(obs.watch(self.data, "host", "10.0.0.5"))         # a host is watched as its address
        for kind, value, url in (("ip", "not-an-ip", ""), ("identity", "x", ""), ("domain", "a.example", "javascript:x"),
                                 ("domain", "=cmd", "")):
            with self.assertRaises(obs.ObservableError):
                obs.watch(self.data, kind, value, url)
        self.assertEqual([(r["type"], r["indicator"]) for r in obs.watchlist(self.data)],
                         [("domain", "evil.example"), ("ip", "10.0.0.5")])
        with open(obs.watchlist_path(self.data), encoding="utf-8") as fh:
            self.assertEqual(fh.readline().strip(), "type,indicator,source_url")
        snap = obs.snapshot(self.data, os.path.join(self.data, "run"))
        archive, _ = read_archives([snap])
        self.assertEqual(set(archive), {("domain", "evil.example"), ("ip", "10.0.0.5")})
        self.assertEqual(archive[("domain", "evil.example")]["articles"], ["https://blog.example/post"])
        self.assertTrue(obs.unwatch(self.data, "domain", "evil.example"))
        self.assertFalse(obs.unwatch(self.data, "domain", "evil.example"))
        self.assertEqual(len(obs.watchlist(self.data)), 1)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class ObservablePageTests(unittest.TestCase):
    def setUp(self):
        from vulnflow.web import make_handler
        obs._memo.clear()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.data)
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

    def test_page_json_watch_and_related_card(self):
        status, page = self.get("/observables")
        self.assertEqual(status, 200)
        self.assertIn("No observables yet", page)
        self.assertIn('href="/observables" aria-current="page"', page)
        results(self.data, "run_a", iocs=[("domain", "c2.example"), ("ip", "203.0.113.9")])
        results(self.data, "run_b", iocs=[("domain", "c2.example")])
        a = make_case(self.data, "Beaconing <b>", ["run_a"])
        b = make_case(self.data, "Phish", ["run_b"])
        c = make_case(self.data, "Unrelated")
        _, page = self.get("/observables")
        self.assertIn("c2.example", page)
        self.assertIn("Recurring", page)
        self.assertIn(f'href="/cases/{a}/"', page)
        self.assertIn("Beaconing &lt;b&gt;", page)
        _, page = self.get("/observables?type=ip&q=203")
        self.assertIn("203.0.113.9", page)
        self.assertNotIn("c2.example</span>", page)
        data = json.loads(self.get("/observables.json?type=domain")[1])
        self.assertEqual([(o["value"], len(o["cases"])) for o in data["observables"]], [("c2.example", 2)])
        _, case_page = self.get(f"/cases/{a}/")
        self.assertIn("Related cases", case_page)
        self.assertIn(f'href="/cases/{b}/"', case_page)
        self.assertNotIn("Related cases", self.get(f"/cases/{c}/")[1])
        self.assertEqual(self.post("/observables/watch", {"type": "ip", "value": "203.0.113.9"}, csrf=False)[0], 403)
        status, _, headers = self.post("/observables/watch", {"type": "ip", "value": "203.0.113.9", "back": "/observables?type=ip"})
        self.assertEqual((status, headers["Location"]), (303, "/observables?type=ip"))
        status, _, headers = self.post("/observables/watch", {"type": "domain", "value": "x.example", "back": "//evil.example"})
        self.assertEqual(headers["Location"], "/observables")
        status, page, _ = self.post("/observables/watch", {"type": "ip", "value": "nope"})
        self.assertEqual(status, 200)
        self.assertIn("not a valid ip address", page)
        self.assertEqual(json.loads(self.get("/observables.json")[1])["watchlist"][0]["indicator"], "203.0.113.9")
        self.post("/observables/unwatch", {"type": "ip", "value": "203.0.113.9"})
        self.assertEqual([r["indicator"] for r in obs.watchlist(self.data)], ["x.example"])

    def test_new_case_analysis_reads_the_watchlist(self):
        obs.watch(self.data, "ip", "198.51.100.65")            # in the sample's traffic, not its IOC list
        _, _, headers = self.post("/analyze-folder", {"case": "new", "report_name": "Watched", "path": SAMPLE})
        self.assertTrue(jobs.wait_idle(120))
        cid = re.fullmatch(r"/cases/(VS-\d{4}-\d{3})/", headers["Location"])[1]
        run_id = cases.load(self.data, cid)["analyses"][0]
        root = os.path.join(self.data, run_id)
        self.assertTrue(os.path.isfile(os.path.join(root, "in", obs.SNAPSHOT)))
        with open(os.path.join(root, "out", "results.json"), encoding="utf-8") as fh:
            matched = {(m["type"], m["value"]) for m in json.load(fh)["ioc_matches"]}
        self.assertIn(("ip", "198.51.100.65"), matched)
        found = {(o["type"], o["value"]) for o in obs.collect(self.data)}
        self.assertIn(("ip", "198.51.100.65"), found)


if __name__ == "__main__":
    unittest.main()
