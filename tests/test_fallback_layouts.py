"""The fallback reader for unknown layouts, saved column mappings, and the F5 and Juniper readers."""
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

from vulnflow import mappings
from vulnflow.correlate import Config
from vulnflow.parsers import FORMATS, detect, layout
from vulnflow.pipeline import run
from vulnflow.schema import Flow, ParseStats, ThreatEvent, ZeekEvent

ROWS = [(1764936000 + i * 7, f"10.0.0.{i % 9 + 2}", 40000 + i * 13, f"203.0.113.{i % 5 + 1}", (443, 22, 53)[i % 3],
         100 + i, 2000 + i) for i in range(30)]


def threats(path):
    stats = ParseStats(file=os.path.basename(path), fmt=detect(path))
    return [r for r in FORMATS[stats.fmt][1](path, stats) if isinstance(r, ThreatEvent)]


def read(path):
    fmt = detect(path)
    stats = ParseStats(file=os.path.basename(path), fmt=fmt)
    recs = list(FORMATS[fmt][1](path, stats))
    return fmt, stats, [r for r in recs if isinstance(r, Flow)], [r for r in recs if isinstance(r, ZeekEvent)]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {"VULNSCOPE_HOME": os.path.join(self.tmp, "home")})
        env.start()
        self.addCleanup(env.stop)

    def write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path


class GuessedLayouts(Base):
    def test_kibana_csv_with_ecs_names_and_indicators(self):
        head = ('"@timestamp","source.ip","source.port","destination.ip","destination.port","network.transport",'
                '"source.bytes","destination.bytes","url.full","dns.question.name"\n')
        body = "".join(f'"Dec 5, 2025 @ 12:00:{t % 60:02d}.000",{s},{sp},{d},{dp},tcp,{bo},{bi},'
                       f"https://evil.example/x,evil.example\n" for t, s, sp, d, dp, bo, bi in ROWS)
        fmt, stats, flows, events = read(self.write("kibana.csv", head + body))
        self.assertEqual(fmt, "generic")
        self.assertEqual(stats.layout["status"], "guessed")
        self.assertEqual(len(flows), 30)
        f = flows[0]
        self.assertEqual((f.src_ip, f.dst_ip, f.dst_port, f.bytes_out, f.bytes_in), ("10.0.0.2", "203.0.113.1", 443, 100, 2000))
        self.assertEqual(f.ts.isoformat(), "2025-12-05T12:00:00+00:00")
        self.assertEqual(events[0].fields, {"domain": "evil.example", "url": "https://evil.example/x"})
        self.assertTrue(any("Kibana" in n for n in stats.notes))

    def test_headerless_table_is_oriented_by_its_ports(self):
        # server address and port first, client second: the ports show which side is which
        text = "".join(f"{t},{d},{s},{dp},{sp},tcp\n" for t, s, sp, d, dp, _, _ in ROWS)
        _, stats, flows, _ = read(self.write("noheader.csv", text))
        self.assertEqual(stats.layout["status"], "guessed")
        self.assertIn("src_ip", stats.layout["guessed"])
        self.assertEqual((flows[0].src_ip, flows[0].dst_ip, flows[0].dst_port), ("10.0.0.2", "203.0.113.1", 443))

    def test_elasticsearch_search_response_and_ndjson_dump(self):
        hits = [{"_index": "logs", "_source": {"@timestamp": "2025-12-05T12:00:00Z",
                                               "source": {"ip": s, "port": sp, "bytes": bo},
                                               "destination": {"ip": d, "port": dp, "bytes": bi},
                                               "file": {"hash": {"sha256": "a" * 64}}}}
                for _, s, sp, d, dp, bo, bi in ROWS]
        doc = self.write("search.json", json.dumps({"hits": {"hits": hits}}, indent=2))
        dump = self.write("dump.ndjson", "".join(json.dumps(h) + "\n" for h in hits))
        for path, mode in ((doc, "json-doc"), (dump, "json")):
            _, stats, flows, events = read(path)
            self.assertEqual(stats.layout["mode"], mode)
            self.assertEqual(len(flows), 30)
            self.assertEqual(flows[0].bytes_in, 2000)
            self.assertEqual(events[0].fields["hash"], "a" * 64)

    def test_cef_in_and_out_are_bytes_from_source_and_back(self):
        text = "".join(f"Dec  5 12:00:00 fw CEF:0|V|FW|1|100|traffic|3|rt={t * 1000} src={s} spt={sp} dst={d} "
                       f"dpt={dp} proto=TCP act=accept in={bo} out={bi} request=http://x.example/a\n"
                       for t, s, sp, d, dp, bo, bi in ROWS)
        _, stats, flows, _ = read(self.write("cef.log", text))
        self.assertEqual(stats.layout["fields"]["bytes_out"], "in")
        self.assertEqual((flows[0].bytes_out, flows[0].bytes_in), (100, 2000))

    def test_asim_and_leef_names(self):
        asim = ("TimeGenerated,SrcIpAddr,SrcPortNumber,DstIpAddr,DstPortNumber,NetworkProtocol,DvcAction,SrcBytes,"
                "DstBytes,DstDomain\n" + "".join(f"2025-12-05T12:00:00Z,{s},{sp},{d},{dp},TCP,Deny,{bo},{bi},c2.example\n"
                                                for _, s, sp, d, dp, bo, bi in ROWS))
        _, _, flows, events = read(self.write("asim.csv", asim))
        self.assertEqual((flows[0].action, flows[0].established), ("deny", False))
        self.assertEqual(events[0].fields, {"domain": "c2.example"})
        leef = "".join(f"LEEF:2.0|V|FW|1|traffic|devTime={t * 1000}\tsrc={s}\tdst={d}\tsrcPort={sp}\tdstPort={dp}\t"
                       f"proto=6\tsrcBytes={bo}\tdstBytes={bi}\n" for t, s, sp, d, dp, bo, bi in ROWS)
        _, _, flows, _ = read(self.write("leef.log", leef))
        self.assertEqual((flows[0].proto, flows[0].dst_port, flows[0].bytes_out), ("tcp", 443, 100))

    def test_local_remote_columns_follow_the_direction(self):
        path = self.write("x.csv", "Timestamp,ActionType,LocalIP,LocalPort,RemoteIP,RemotePort\n"
                                   "2025-12-05T12:00:00Z,InboundConnectionAccepted,10.0.0.5,3389,203.0.113.9,51515\n"
                                   "2025-12-05T12:00:01Z,ConnectionSuccess,10.0.0.5,50000,203.0.113.9,443\n"
                                   "2025-12-05T12:00:02Z,ListeningConnectionCreated,10.0.0.5,445,0.0.0.0,0\n")
        plan = layout.plan(path)
        stats = ParseStats(file="x.csv", fmt="generic")
        flows = [r for r in layout.read(path, plan, stats) if isinstance(r, Flow)]
        self.assertEqual([(f.src_ip, f.dst_port) for f in flows], [("203.0.113.9", 3389), ("10.0.0.5", 443)])
        self.assertEqual(stats.dropped["listening socket, not a connection"], 1)

    def test_a_named_header_is_read_as_before(self):
        path = self.write("flows.csv", "src_ip,dst_ip,dst_port,proto,query\n10.0.0.1,203.0.113.5,53,udp,bad.example\n")
        _, stats, flows, events = read(path)
        self.assertIsNone(stats.layout)
        self.assertEqual(len(flows), 1)
        self.assertEqual(events[0].fields, {"domain": "bad.example"})

    def test_text_that_is_no_log_is_not_guessed(self):
        _, stats, flows, _ = read(self.write("notes.txt", "hello world\nthis is not a log\nat all\n"))
        self.assertIsNone(stats.layout)
        self.assertEqual(flows, [])


class SavedMappings(Base):
    def headerless(self, name="noheader.csv"):
        return self.write(name, "".join(f"{t},{d},{s},{dp},{sp},tcp,{bo}\n" for t, s, sp, d, dp, bo, _ in ROWS))

    def test_approve_correct_and_reuse(self):
        _, stats, _, _ = read(self.headerless())
        fields = dict(stats.layout["fields"])
        fields["bytes_out"] = 6                       # the analyst adds the bytes column the guess missed
        saved = mappings.approve(stats.layout, fields, "Branch router export", "noheader.csv")
        self.assertEqual((saved["version"], saved["name"]), (1, "Branch router export"))
        _, stats2, flows, _ = read(self.headerless("next_day.csv"))
        self.assertEqual(stats2.layout["status"], "approved")
        self.assertEqual(flows[0].bytes_out, 100)
        again = mappings.approve(stats.layout, fields, "", "noheader.csv")
        self.assertEqual(again["version"], 2)
        self.assertTrue(mappings.retire(again["id"]))
        self.assertEqual(mappings.find(saved["fingerprint"])["version"], 1)
        with open(mappings.path(), encoding="utf-8") as fh:
            self.assertNotIn("203.0.113", fh.read())    # column names only, never log values

    def test_bad_mappings_are_refused(self):
        _, stats, _, _ = read(self.headerless())
        with self.assertRaises(mappings.MappingError):
            mappings.approve(stats.layout, {"src_ip": 1})
        with self.assertRaises(mappings.MappingError):
            mappings.approve(stats.layout, {"src_ip": 1, "dst_ip": 1})
        with self.assertRaises(mappings.MappingError):
            mappings.approve(stats.layout, {"src_ip": 1, "dst_ip": 99})

    def test_guessed_file_feeds_ioc_matching_and_the_report(self):
        head = "@timestamp,source.ip,source.port,destination.ip,destination.port,dns.question.name\n"
        body = "".join(f"2025-12-05T12:00:00Z,{s},{sp},{d},{dp},evil.example\n" for _, s, sp, d, dp, _, _ in ROWS)
        data = self.write("kibana.csv", head + body)
        iocs = self.write("iocs.csv", "type,indicator\ndomain,evil.example\nip,203.0.113.2\n")
        res, _ = run([data, iocs], os.path.join(self.tmp, "out"))
        self.assertEqual({m["value"] for m in res["ioc_matches"]}, {"evil.example", "203.0.113.2"})
        self.assertEqual(res["inputs"][0]["layout"]["status"], "guessed")
        with open(os.path.join(self.tmp, "out", "technical_report.md"), encoding="utf-8") as fh:
            self.assertIn("Files read by a guessed or saved column mapping", fh.read())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class MappingPages(Base):
    def setUp(self):
        super().setUp()
        from vulnflow.web import make_handler
        self.data = os.path.join(self.tmp, "data")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.data, Config()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}"
        self.opener = urllib.request.build_opener(_NoRedirect)
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', self.get("/analyze")[1])[1]

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def post(self, path, fields):
        data = urllib.parse.urlencode({"csrf": self.csrf, **fields}).encode()
        try:
            with self.opener.open(urllib.request.Request(self.base + path, data=data)) as resp:
                return resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(), dict(exc.headers)

    def test_approve_from_the_run_page(self):
        folder = os.path.join(self.tmp, "logs")
        os.makedirs(folder)
        with open(os.path.join(folder, "noheader.csv"), "w", encoding="utf-8") as fh:
            fh.write("".join(f"{t},{s},{d},{sp},{dp},tcp\n" for t, s, sp, d, dp, _, _ in ROWS))
        code, _, headers = self.post("/analyze-folder", {"path": folder, "report_name": "guess"})
        self.assertEqual(code, 303)
        run_page = headers["Location"]
        _, page = self.get(run_page)
        self.assertIn("Log layouts read by a guess", page)
        run_id = run_page.strip("/").split("/")[1]
        code, body, _ = self.post(f"/runs/{run_id}/mapping", {"input": "0", "f_src_ip": "1", "f_dst_ip": "1"})
        self.assertEqual(code, 400)
        self.assertIn("only one field", body)
        code, _, _ = self.post(f"/runs/{run_id}/mapping", {"input": "0", "f_src_ip": "1", "f_dst_ip": "2",
                                                           "f_dst_port": "4", "name": "Router"})
        self.assertEqual(code, 303)
        _, page = self.get(run_page)
        self.assertIn('Approved as "Router" version 1', page)
        _, listing = self.get("/mappings")
        self.assertIn("Router", listing)
        mid = mappings.load_all()[0]["id"]
        self.assertEqual(self.post("/mappings/retire", {"id": mid})[0], 303)
        self.assertIsNone(mappings.find(mappings.load_all()[0]["fingerprint"]))
        self.assertEqual(self.post("/mappings/retire", {"id": mid, "csrf": "wrong"})[0], 403)


class ElasticAndFilebeat(Base):
    """What Filebeat / Elastic Agent and Elasticsearch hand over, in their three common shapes."""

    def doc(self, i, with_ports=True):
        d = {"@timestamp": f"2025-12-05T13:00:{i:02d}.000Z", "event": {"action": "flow-expiration"},
             "source": {"ip": f"10.0.0.{i + 1}", "address": f"10.0.0.{i + 1}"},
             "destination": {"ip": "203.0.113.50", "address": "203.0.113.50"},
             "observer": {"vendor": "Cisco", "product": "asa"}}
        if with_ports:
            d["source"]["port"] = 50000 + i
            d["destination"]["port"] = 443
            d["url"] = {"original": "http://bad.example/a"}
        return d

    def test_ecs_ndjson_with_ports_on_few_events(self):
        docs = [self.doc(i, with_ports=i % 4 == 0) for i in range(12)]   # ports on a quarter of events
        fmt, stats, flows, events = read(self.write("ecs.ndjson", "\n".join(json.dumps(d) for d in docs) + "\n"))
        self.assertEqual(fmt, "generic")
        self.assertEqual(len(flows), 12)
        self.assertEqual(sum(1 for f in flows if f.dst_port == 443), 3)
        self.assertEqual(len([e for e in events if e.fields.get("url")]), 3)

    def test_single_line_search_response(self):
        body = {"took": 2, "hits": {"total": {"value": 3}, "hits": [{"_index": "logs", "_id": str(i),
                                                                       "_source": self.doc(i)} for i in range(3)]}}
        fmt, stats, flows, _ = read(self.write("search.json", json.dumps(body)))
        self.assertEqual(fmt, "generic")
        self.assertEqual([(f.src_ip, f.dst_port) for f in flows],
                         [("10.0.0.1", 443), ("10.0.0.2", 443), ("10.0.0.3", 443)])


if __name__ == "__main__":
    unittest.main()
