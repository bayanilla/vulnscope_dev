"""IOC IP addresses found anywhere in an input file's text (ioc_archive.sweep_files)."""
import gzip
import os
import shutil
import tempfile
import unittest

from vulnflow.correlate import Config
from vulnflow.errors import UserError
from vulnflow.ioc_archive import Matcher, is_archive, read_archives, sweep_files
from vulnflow.pipeline import run

ARCHIVE = {("ip", "203.0.113.66"): {"id": "ip:203.0.113.66", "type": "ip", "value": "203.0.113.66"},
           ("ip", "2001:db8::66"): {"id": "ip:2001:db8::66", "type": "ip", "value": "2001:db8::66"},
           ("domain", "evil.example"): {"id": "domain:evil.example", "type": "domain", "value": "evil.example"}}


class Sweep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, data, mode="w"):
        path = os.path.join(self.tmp, name)
        with open(path, mode) as fh:
            fh.write(data)
        return path

    def test_addresses_anywhere_in_any_text(self):
        notes = self.write("ticket.txt", "User 10.0.0.5 reported pop-ups; proxy showed X-Forwarded-For: 203.0.113.66\n"
                                         "nothing here 203.0.113.6 or 1203.0.113.66 or 203.0.113.660\n"
                                         "v6 peer [2001:DB8:0:0:0:0:0:66]:443\n")
        m = Matcher(ARCHIVE, {"10.0.0.5"})
        read = sweep_files(m, [notes])
        self.assertEqual(read, [{"file": "ticket.txt", "lines": 3, "hits": 2}])
        got = {row["value"]: row for row in m.matches()}
        self.assertEqual(got["203.0.113.66"]["observed"], {"line(s) in ticket.txt": 1})
        self.assertEqual(got["203.0.113.66"]["hosts"], ["10.0.0.5"])     # the scanned host on the same line
        self.assertEqual(got["2001:db8::66"]["observed"], {"line(s) in ticket.txt": 1})

    def test_end_of_sentence_and_internal_neighbours(self):
        notes = self.write("notes.txt", "Host 10.9.9.9 kept calling 203.0.113.66.\n")
        m = Matcher(ARCHIVE, set())
        sweep_files(m, [notes], internal=lambda h: h.startswith("10."))
        (row,) = m.matches()
        self.assertEqual((row["value"], row["hosts"]), ("203.0.113.66", ["10.9.9.9"]))

    def test_gzip_binary_and_no_ip_indicators(self):
        gz = os.path.join(self.tmp, "fw.log.gz")
        with gzip.open(gz, "wt") as fh:
            fh.write("deny 192.0.2.1 -> 203.0.113.66\n")
        blob = self.write("dump.bin", b"\x00\x01 203.0.113.66", mode="wb")
        m = Matcher(ARCHIVE, set())
        read = sweep_files(m, [gz, blob])
        self.assertEqual(read, [{"file": "fw.log.gz", "lines": 1, "hits": 1},
                                {"file": "dump.bin", "unit": "string", "bytes": 15, "hits": 1}])
        only_domains = {k: v for k, v in ARCHIVE.items() if k[0] == "domain"}
        self.assertEqual(sweep_files(Matcher(only_domains, set()), [gz]), [])

    def test_a_run_reports_hits_in_files_no_reader_understood(self):
        flows = self.write("flows.csv", "src_ip,dst_ip,dst_port,proto\n10.0.0.5,198.51.100.7,443,tcp\n")
        notes = self.write("analyst_notes.txt", "Beacon seen from 10.0.0.5 to 203.0.113.66 every 60s\n")
        iocs = self.write("iocs.csv", "type,indicator\nip,203.0.113.66\n")
        res, _ = run([flows, notes, iocs], os.path.join(self.tmp, "out"))
        (row,) = res["ioc_matches"]
        self.assertEqual((row["value"], row["observed"]), ("203.0.113.66", {"line(s) in analyst_notes.txt": 1}))
        self.assertEqual(row["hosts"], ["10.0.0.5"])
        sweep = {s["file"]: s for s in res["ioc_archive"]["text_sweep"]}
        self.assertEqual(set(sweep), {"flows.csv", "analyst_notes.txt"})
        res, _ = run([flows, notes, iocs], os.path.join(self.tmp, "out2"), Config(ioc_text_sweep=False))
        self.assertEqual(res["ioc_matches"], [])
        self.assertNotIn("text_sweep", res["ioc_archive"])

    def test_a_run_with_no_telemetry_still_reports_ioc_hits(self):
        notes = self.write("ticket.txt", "User 10.0.0.5 saw a pop-up; proxy shows 203.0.113.66\n")
        iocs = self.write("iocs.csv", "type,indicator\nip,203.0.113.66\n")
        res, _ = run([notes, iocs], os.path.join(self.tmp, "out"))
        (row,) = res["ioc_matches"]
        self.assertEqual((row["observed"], row["hosts"]), ({"line(s) in ticket.txt": 1}, ["10.0.0.5"]))
        self.assertEqual(res["summary"]["flows"], 0)
        with self.assertRaisesRegex(UserError, "No network telemetry"):
            run([notes], os.path.join(self.tmp, "out2"))
        with self.assertRaisesRegex(UserError, "No network telemetry"):
            run([notes, iocs], os.path.join(self.tmp, "out3"), Config(ioc_text_sweep=False))


class IocLists(unittest.TestCase):
    """A plain list with one indicator per line works as the IOC list, as well as the typed CSV."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, text, encoding="utf-8"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding=encoding, newline="") as fh:
            fh.write(text)
        return path

    LIST = ("# from the threat intel team\nip\n203.0.113[.]66\n198.51.100.7:443 # C2 port\n"
            "[2001:db8::66]:443\n198.51.100.0/24\nbad[.]example\nhxxp://bad.example/payload\n"
            "CVE-2024-3400\n44D88612FEA8A8F36DE82E1278ABB02F\n")

    def test_one_indicator_per_line(self):
        path = self.write("ioc_ips.txt", self.LIST)
        self.assertTrue(is_archive(path))
        archive, (stat,) = read_archives([path])
        self.assertEqual(sorted(archive), [("cve", "CVE-2024-3400"), ("domain", "bad.example"),
                                           ("hash", "44d88612fea8a8f36de82e1278abb02f"), ("ip", "198.51.100.7"),
                                           ("ip", "2001:db8::66"), ("ip", "203.0.113.66"),
                                           ("url", "http://bad.example/payload")])
        self.assertEqual((stat.fmt, stat.read, stat.kept), ("ioc_list", 8, 7))
        self.assertEqual(stat.dropped, {"address range (only single addresses are matched)": 1})

    def test_a_plain_list_needs_ioc_in_its_name_or_to_be_chosen(self):
        hosts = self.write("hosts.txt", "10.0.0.5\n10.0.0.6\n")
        chosen = self.write("blocklist.txt", "203.0.113.66\n")
        self.assertFalse(is_archive(hosts))
        self.assertFalse(is_archive(chosen))
        self.assertFalse(is_archive(self.write("ioc_notes.txt", "Call the ISP about the outage\nthen 10.0.0.5\n")))
        flows = self.write("flows.csv", "src_ip,dst_ip,dst_port,proto\n10.0.0.5,203.0.113.66,443,tcp\n")
        res, _ = run([flows, hosts, chosen], os.path.join(self.tmp, "out"), Config(ioc_lists=[chosen]))
        (row,) = res["ioc_matches"]
        self.assertEqual((row["value"], row["observed"]["network session"]), ("203.0.113.66", 1))
        self.assertEqual(res["ioc_archive"]["files"], ["blocklist.txt"])

    def test_typed_csv_saved_as_unicode(self):
        path = self.write("iocs.csv", "type,indicator\r\nip,203.0.113.66\r\n", encoding="utf-16")
        self.assertTrue(is_archive(path))
        archive, _ = read_archives([path])
        self.assertEqual(list(archive), [("ip", "203.0.113.66")])

    def test_a_chosen_file_with_no_indicators_is_refused(self):
        with self.assertRaisesRegex(UserError, "No indicators found in notes.txt"):
            read_archives([self.write("notes.txt", "just some words\nand more\n")])


if __name__ == "__main__":
    unittest.main()
