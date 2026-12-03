"""Microsoft Defender for Endpoint network reader: every export shape, direction per ActionType,
joining a connection's rows, and the endpoint context the Explorer shows."""
import csv
import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from vulnflow import sample_mde
from vulnflow.endpoint import Endpoint
from vulnflow.parsers import detect, mde
from vulnflow.schema import Flow, ParseStats, ZeekEvent

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COLS = ["Timestamp", "DeviceId", "DeviceName", "ActionType", "RemoteIP", "RemotePort", "RemoteUrl", "LocalIP",
        "LocalPort", "Protocol", "LocalIPType", "RemoteIPType", "InitiatingProcessFileName",
        "InitiatingProcessCommandLine", "InitiatingProcessAccountDomain", "InitiatingProcessAccountName",
        "InitiatingProcessSHA1", "ReportId", "AdditionalFields"]


def row(ts, action, remote, rport, local, lport, proto="Tcp", proc="powershell.exe", cmd="powershell -enc AAA",
        user="mkovac", url="", report=1, extra=""):
    return {"Timestamp": ts, "DeviceId": "d1", "DeviceName": "ws04.corp.example", "ActionType": action,
            "RemoteIP": remote, "RemotePort": rport, "RemoteUrl": url, "LocalIP": local, "LocalPort": lport,
            "Protocol": proto, "LocalIPType": "Private", "RemoteIPType": "Public", "InitiatingProcessFileName": proc,
            "InitiatingProcessCommandLine": cmd, "InitiatingProcessAccountDomain": "corp",
            "InitiatingProcessAccountName": user, "InitiatingProcessSHA1": "ab" * 20, "ReportId": report,
            "AdditionalFields": extra}


OUT = row("2026-11-30T14:12:00.1234567Z", "ConnectionSuccess", "198.51.100.77", 443, "10.0.1.14", 50001,
          url="cdn-sync.example.net")
REQ = row("2026-11-30T14:11:59.9000000Z", "ConnectionRequest", "198.51.100.77", 443, "10.0.1.14", 50001,
          url="cdn-sync.example.net", report=2)
IN = row("2026-11-30T14:20:00Z", "InboundConnectionAccepted", "10.0.1.20", 61000, "10.0.1.14", 3389,
         proc="svchost.exe", cmd="svchost.exe -k termsvcs", user="system", report=3)
FAIL = row("2026-11-30T14:21:00Z", "ConnectionFailed", "10.0.0.44", 445, "10.0.1.14", 50100, report=4)
ATTEMPT = row("2026-11-30T14:22:00Z", "ConnectionAttempt", "192.0.2.9", 51515, "10.0.1.14", 3389,
              proc="svchost.exe", report=5)
FOUND = row("2026-11-30T14:23:00Z", "ConnectionFound", "10.0.1.30", 1433, "10.0.1.14", 55000, proc="app.exe", report=6)
LISTEN = row("2026-11-30T14:24:00Z", "ListeningConnectionCreated", "", "", "10.0.1.14", 4444, proc="rundll32.exe",
             report=7)
LOOP = row("2026-11-30T14:25:00Z", "ConnectionSuccess", "127.0.0.1", 8080, "127.0.0.1", 50200, report=8)
HTTP = row("2026-11-30T14:12:01Z", "HttpConnectionInspected", "198.51.100.77", 443, "10.0.1.14", 50001, report=9,
           extra=json.dumps({"direction": "Out", "host": "cdn-sync.example.net", "uri": "/api/check"}))
ALL = [OUT, REQ, IN, FAIL, ATTEMPT, FOUND, LISTEN, LOOP, HTTP]
INFO = {"Timestamp": "2026-11-30T13:00:00Z", "DeviceId": "d1", "DeviceName": "ws04.corp.example",
        "NetworkAdapterName": "Ethernet0", "MacAddress": "00-15-5D-01-02-03", "NetworkAdapterType": "Ethernet",
        "NetworkAdapterStatus": "Up", "IPAddresses": json.dumps([
            {"IPAddress": "10.0.1.14", "SubnetPrefix": 24, "AddressType": "Private"},
            {"IPAddress": "fe80::1", "SubnetPrefix": 64, "AddressType": "LinkLocal"}]),
        "DefaultGateways": json.dumps(["10.0.1.1"]), "DnsAddresses": json.dumps(["10.0.0.10"]), "ReportId": 77}


class MdeReaderTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, text, gz=False):
        path = os.path.join(self.dir, name)
        with (gzip.open(path, "wt", encoding="utf-8") if gz else open(path, "w", encoding="utf-8")) as fh:
            fh.write(text)
        return path

    def csv_text(self, rows, header=None):
        buf = io.StringIO()
        w = csv.writer(buf)
        cols = list(rows[0])
        w.writerow(header or cols)
        for r in rows:
            w.writerow([r[c] for c in cols])
        return buf.getvalue()

    def parse(self, path):
        self.assertEqual(detect(path), "mde", os.path.basename(path))
        stats = ParseStats(file=os.path.basename(path), fmt="mde")
        recs = list(mde.parse(path, stats))
        return [r for r in recs if isinstance(r, Flow)], [r for r in recs if isinstance(r, ZeekEvent)], stats

    def check_all(self, flows, events, stats):
        by_port = {f.dst_port: f for f in flows}
        self.assertEqual(len(flows), 5)                      # request + success joined; loopback dropped
        c2 = by_port[443]
        self.assertEqual((c2.src_ip, c2.src_port, c2.dst_ip, c2.established), ("10.0.1.14", 50001, "198.51.100.77", True))
        self.assertEqual(c2.ts.isoformat(), "2026-11-30T14:11:59.900000+00:00")      # the first row's time
        rdp = [f for f in flows if f.dst_port == 3389]
        self.assertEqual({(f.src_ip, f.dst_ip, f.established) for f in rdp},
                         {("10.0.1.20", "10.0.1.14", True), ("192.0.2.9", "10.0.1.14", False)})
        self.assertFalse(by_port[445].established)
        self.assertEqual((by_port[1433].src_ip, by_port[1433].dst_ip), ("10.0.1.14", "10.0.1.30"))
        streams = sorted(e.stream for e in events)
        self.assertEqual(streams, ["mde_inspected", "mde_listen"] + ["mde_network"] * 5)
        net = next(e for e in events if e.stream == "mde_network" and e.dst_ip == "198.51.100.77")
        self.assertEqual(net.fields["process"], "powershell.exe")
        self.assertEqual(net.fields["user"], "corp\\mkovac")
        self.assertEqual(net.fields["domain"], "cdn-sync.example.net")       # matched against IOC domains
        self.assertEqual(net.fields["action"], "ConnectionSuccess")          # the joined row's outcome
        insp = next(e for e in events if e.stream == "mde_inspected")
        self.assertEqual(insp.fields["additional"]["uri"], "/api/check")
        self.assertEqual(stats.dropped["loopback connection (on the device itself)"], 1)

    def test_portal_csv_and_gzip(self):
        for name, gz in (("DeviceNetworkEvents.csv", False), ("DeviceNetworkEvents.csv.gz", True)):
            self.check_all(*self.parse(self.write(name, self.csv_text(ALL), gz)))

    def test_sentinel_csv(self):
        rows = [dict(r) for r in ALL]
        header = ["TimeGenerated [UTC]"] + list(rows[0])[1:]
        self.check_all(*self.parse(self.write("sentinel.csv", self.csv_text(rows, header))))

    def test_sentinel_csv_text_time(self):
        r = dict(OUT, Timestamp="11/30/2026, 2:12:00.123 PM")
        flows, _, _ = self.parse(self.write("la.csv", self.csv_text([r], ["TimeGenerated [UTC]"] + list(r)[1:])))
        self.assertEqual(flows[0].ts.isoformat(), "2026-11-30T14:12:00.123000+00:00")

    def test_json_shapes(self):
        typed = [dict(r, AdditionalFields=json.loads(r["AdditionalFields"]) if r["AdditionalFields"] else None) for r in ALL]
        graph = {"@odata.context": "x", "schema": [{"name": k, "type": "String"} for k in COLS], "results": typed}
        camel = {"schema": [], "results": [{k[0].lower() + k[1:]: v for k, v in r.items()} for r in typed]}
        hub = {"records": [{"time": r["Timestamp"], "tenantId": "t", "category": "AdvancedHunting-DeviceNetworkEvents",
                            "properties": r} for r in typed]}
        sentinel = [dict(r, Type="DeviceNetworkEvents", TimeGenerated=r["Timestamp"]) for r in typed]
        for name, text in (("array.json", json.dumps(typed)), ("graph.json", json.dumps(graph)),
                           ("graph_camel.json", json.dumps(camel)), ("hub.json", json.dumps(hub)),
                           ("rows.ndjson", "\n".join(json.dumps(r) for r in typed)),
                           ("hub_capture.json", "\n".join(json.dumps({"records": hub["records"][i:i + 3]})
                                                          for i in range(0, len(typed), 3))),
                           ("sentinel.json", json.dumps(sentinel))):
            with self.subTest(name):
                self.check_all(*self.parse(self.write(name, text)))

    def test_network_info(self):
        _, events, _ = self.parse(self.write("DeviceNetworkInfo.csv", self.csv_text([INFO])))
        self.assertEqual([(e.stream, e.dst_ip) for e in events], [("mde_device", "10.0.1.14")])  # no link-local
        self.assertEqual(events[0].fields["mac"], "00-15-5D-01-02-03")

    def test_other_tables_and_formats_not_taken(self):
        other = {"records": [{"time": "t", "category": "AdvancedHunting-DeviceProcessEvents",
                              "properties": {"ActionType": "ProcessCreated", "DeviceName": "x"}}]}
        self.assertNotEqual(detect(self.write("proc.json", json.dumps(other))), "mde")
        self.assertNotEqual(detect(self.write("flows.csv", "src_ip,dst_ip,dst_port\n10.0.0.1,10.0.0.2,80\n")), "mde")
        mixed = {"records": other["records"] + [{"time": OUT["Timestamp"], "category": "AdvancedHunting-DeviceNetworkEvents",
                                                 "properties": OUT}]}
        flows, _, stats = self.parse(self.write("mixed.json", json.dumps(mixed)))
        self.assertEqual(len(flows), 1)
        self.assertEqual(stats.dropped["row from another Defender table"], 1)

    def test_endpoint_context(self):
        _, events, _ = self.parse(self.write("e.csv", self.csv_text(ALL)))
        _, info, _ = self.parse(self.write("i.csv", self.csv_text([INFO])))
        ep = Endpoint()
        for e in info:
            ep.add_device(e)
        for e in events:
            {"mde_network": ep.add_network, "mde_listen": ep.add_listen, "mde_inspected": ep.add_signal}[e.stream](e)
        self.assertEqual(ep.names["10.0.1.14"], "ws04.corp.example")
        card = ep.card("10.0.1.14")
        ps = next(p for p in card["processes"] if p["process"] == "powershell.exe")
        self.assertEqual(ps["user"], "corp\\mkovac")
        self.assertEqual(ps["cmds"], ["powershell -enc AAA"])
        self.assertEqual(card["listen"][0]["port"], 4444)
        self.assertIn("uri: /api/check", card["signals"][0]["detail"])
        self.assertEqual(card["macs"], ["00-15-5D-01-02-03"])
        self.assertEqual(ep.pair_procs("198.51.100.77", "10.0.1.14"), ["powershell.exe (corp\\mkovac)"])
        ex = {"src_ip": "10.0.1.14", "src_port": 50001, "dst_ip": "198.51.100.77", "dst_port": 443}
        ep.annotate(ex)
        self.assertEqual(ex["endpoint"]["process"], "powershell.exe")


class MdeSampleTest(unittest.TestCase):
    def test_sample_is_current_and_explorer_shows_processes(self):
        tmp = tempfile.mkdtemp()
        try:
            sample_mde.generate(os.path.join(tmp, "s"))
            for name in sorted(os.listdir(os.path.join(tmp, "s"))):
                with open(os.path.join(tmp, "s", name), "rb") as a, \
                        open(os.path.join(ROOT, "samples", "mde_endpoint_network", name), "rb") as b:
                    self.assertEqual(a.read(), b.read(), f"{name}: run python3 -m vulnflow.sample_mde")
            out = os.path.join(tmp, "out")
            subprocess.run([sys.executable, "-m", "vulnflow", "analyze", os.path.join(tmp, "s"), "-o", out],
                           check=True, cwd=ROOT, capture_output=True)
            from vulnflow.explore import read_data
            with open(os.path.join(out, "explorer.html"), encoding="utf-8") as fh:
                data = read_data(fh.read())
            names = {n["id"]: n["name"] for n in data["nodes"]}
            self.assertEqual(names["10.20.1.14"], "hl-ws04.halden.example")
            card = data["focus"]["10.20.1.14"]
            self.assertEqual(card["endpoint"]["processes"][0]["process"], "powershell.exe")
            c2 = next(a for a in card["attackers"] if a["ip"] == sample_mde.C2)
            self.assertIn("powershell.exe (halden\\mkovac)", c2["procs"])
            self.assertEqual(c2["connection_examples"][0]["endpoint"]["process"], "powershell.exe")
            self.assertEqual(card["probed_only"], 56)                  # the SMB sweep's unanswered addresses
            self.assertTrue(data["timeline"]["flows"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
