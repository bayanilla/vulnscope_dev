"""MITRE ATT&CK tags: the mapping from findings and indicators to techniques, the run summary, the
technical report's table and the case page's ATT&CK card."""
import json
import os
import shutil
import tempfile
import time
import unittest
from types import SimpleNamespace

from vulnflow import attack
from vulnflow.pipeline import run
from vulnflow.report import technical_report

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def finding(host="10.0.0.5", exploit=True, ext=1, scope="port", indicators=(), top=()):
    return {"host": host, "exploit_available": exploit, "indicators": list(indicators),
            "exposure": {"scope": scope, "external_sources": ext, "top_sources": list(top)}}


class Mapping(unittest.TestCase):
    def test_table_holds_every_technique_the_rules_return(self):
        self.assertEqual(attack.TECHNIQUES["T1190"], "Exploit Public-Facing Application")
        self.assertEqual(attack.TECHNIQUES["T1041"], "Exfiltration Over C2 Channel")
        self.assertTrue(set(attack.LATERAL_TECHNIQUES.values()) <= set(attack.TECHNIQUES))

    def test_internet_reached_exploitable_service_is_t1190(self):
        self.assertEqual(attack.finding_techniques(finding()), ["T1190"])
        self.assertEqual(attack.finding_techniques(finding(exploit=False)), [])
        self.assertEqual(attack.finding_techniques(finding(ext=0)), [])
        self.assertEqual(attack.finding_techniques(finding(scope="host")), [])

    def test_indicators(self):
        f = finding(ext=0, indicators=[
            {"type": "return_connection", "peer": "203.0.113.9"},
            {"type": "new_lateral", "targets": [{"ip": "10.0.0.6", "ports": [445, 3389]},
                                                {"ip": "10.0.0.7", "ports": [22, 5985, 1433]}]},
            {"type": "exfil", "peer": "203.0.113.9"},
            {"type": "lateral_spread", "peer": "10.0.0.9"},
        ])
        self.assertEqual(attack.finding_techniques(f), ["T1071", "T1021.001", "T1021.002", "T1021.004",
                                                        "T1021.006", "T1041", "T1210"])

    def test_upload_to_another_address_is_t1048(self):
        f = finding(ext=0, indicators=[{"type": "exfil", "peer": "198.51.100.7"}])
        self.assertEqual(attack.finding_techniques(f), ["T1048"])
        self.assertEqual(attack.finding_techniques(f, contacts=["198.51.100.7"]), ["T1041"])
        # an outside top source counts as the contacting address when none is given
        f["exposure"]["top_sources"] = [["198.51.100.7", 3, True]]
        self.assertEqual(attack.finding_techniques(f), ["T1041"])

    def test_alerts_and_ioc_matches_alone_map_to_nothing(self):
        f = finding(ext=0, indicators=[{"type": "threat_alert"}, {"type": "corroborated"}])
        self.assertEqual(attack.finding_techniques(f), [])
        self.assertEqual(attack.summarize({"findings": [], "ioc_matches": [{"value": "203.0.113.9"}]}), {})

    def test_url_uses_a_slash_for_sub_techniques(self):
        self.assertEqual(attack.url("T1021.001"), "https://attack.mitre.org/techniques/T1021/001/")
        self.assertEqual(attack.url("T1190"), "https://attack.mitre.org/techniques/T1190/")


class Summary(unittest.TestCase):
    RES = {
        "findings": [{"host": "10.0.0.5", "techniques": ["T1190", "T1071"]},
                     {"host": "10.0.0.6", "techniques": ["T1190"]},
                     {"host": "10.0.0.5", "techniques": ["T1190"]}],
        "cloud": {"rule_counts": {"login_burst": 4},
                  "rules": {"login_burst": {"title": "x", "severity": "high", "technique": "T1110 Brute Force"},
                            "root_used": {"title": "y", "severity": "high", "technique": "T1078.004 Valid Accounts"}},
                  "flagged": [{"rule": "login_burst", "ip": "198.51.100.7"}]},
    }

    def test_counts_hosts_and_cloudtrail(self):
        got = attack.summarize(self.RES)
        self.assertEqual(list(got), ["T1190", "T1071", "T1110"])
        self.assertEqual(got["T1190"], {"name": "Exploit Public-Facing Application",
                                        "hosts": ["10.0.0.5", "10.0.0.6"], "count": 3})
        self.assertEqual(got["T1110"], {"name": "Brute Force", "hosts": ["198.51.100.7"], "count": 4})

    def test_report_table(self):
        lines = attack.markdown_section(self.RES)
        self.assertEqual(lines[0], "## ATT&CK techniques seen")
        self.assertIn("| T1190 | Exploit Public-Facing Application | 2 | 3 |", lines)
        self.assertIn("| T1110 | Brute Force | 1 | 4 |", lines)
        self.assertEqual(attack.markdown_section({"findings": []}), [])


class Analysis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        folder = os.path.join(ROOT, "samples", "scan_and_telemetry")
        files = sorted(os.path.join(d, f) for d, _, fs in os.walk(folder) for f in fs
                       if not f.endswith((".md", ".json")))
        cls.out = os.path.join(cls.tmp, "out")
        run(files, cls.out)
        with open(os.path.join(cls.out, "results.json"), encoding="utf-8") as fh:
            cls.res = json.load(fh)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, True)

    def test_findings_hosts_and_run_are_tagged(self):
        for f in self.res["findings"]:
            self.assertTrue(set(f["techniques"]) <= set(attack.TECHNIQUES))
            if not {"T1041", "T1048"} & set(f["techniques"]):  # those need every contacting address
                self.assertEqual(f["techniques"], attack.finding_techniques(f))
        tagged = {f["host"] for f in self.res["findings"] if f["techniques"]}
        self.assertTrue(tagged)
        for h in self.res["hosts"]:
            want = attack.ordered(t for f in self.res["findings"] if f["host"] == h["host"] for t in f["techniques"])
            self.assertEqual(h["techniques"], want)
        self.assertEqual(self.res["attack"], attack.summarize(self.res))
        self.assertIn("T1190", self.res["attack"])

    def test_technical_report_has_the_table(self):
        self.assertIn("## ATT&CK techniques seen", technical_report(self.res))
        with open(os.path.join(self.out, "technical_report.md"), encoding="utf-8") as fh:
            self.assertIn("| T1190 | Exploit Public-Facing Application |", fh.read())

    def test_case_techniques(self):
        from vulnflow.web.attack_card import case_techniques
        rows = case_techniques(self.out)
        self.assertEqual([r["id"] for r in rows], list(self.res["attack"]))
        first = rows[0]
        self.assertEqual(set(first), {"id", "name", "url", "hosts", "count"})
        self.assertTrue(first["url"].startswith("https://attack.mitre.org/techniques/"))
        rows[0]["hosts"].append("changed by a caller")
        self.assertNotIn("changed by a caller", case_techniques(self.out)[0]["hosts"])
        self.assertEqual(case_techniques(os.path.join(self.tmp, "nowhere")), [])


class Card(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.req = SimpleNamespace(app=SimpleNamespace(run_out=lambda r: os.path.join(self.tmp, r)))

    def write(self, run_id, res):
        os.makedirs(os.path.join(self.tmp, run_id), exist_ok=True)
        path = os.path.join(self.tmp, run_id, "results.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(res, fh)
        return path

    def test_registered_on_the_case_page(self):
        from vulnflow.web import cases_page, routes  # noqa: F401
        from vulnflow.web.attack_card import attack_card
        self.assertIn((60, attack_card), cases_page.CARDS["aside"])

    def test_lists_the_latest_analysis_with_links(self):
        from vulnflow.web.attack_card import attack_card
        self.write("run1", {"attack": {"T1190": {"name": "Exploit Public-Facing Application",
                                                 "hosts": ["10.0.0.5"], "count": 1}}})
        self.write("run2", {"attack": {"T1021.001": {"name": "Remote Services: Remote Desktop Protocol",
                                                     "hosts": ["10.0.0.5", "10.0.0.6"], "count": 3}}})
        got = attack_card(self.req, {"analyses": ["run1", "run2"]})
        self.assertIn("<h2>ATT&amp;CK</h2>", got)
        self.assertIn('href="https://attack.mitre.org/techniques/T1021/001/" target="_blank" rel="noopener"', got)
        self.assertIn("2 hosts, seen 3 times", got)
        self.assertNotIn("T1190", got)
        self.assertEqual(attack_card(self.req, {"analyses": []}), "")
        self.assertEqual(attack_card(self.req, {"analyses": ["gone"]}), "")

    def test_older_results_are_summarized_and_names_escaped(self):
        from vulnflow.web.attack_card import attack_card, case_techniques
        path = self.write("old", {"findings": [{"host": "10.0.0.5", "techniques": ["T1210"]}]})
        rows = case_techniques(os.path.dirname(path))
        self.assertEqual([(r["id"], r["hosts"], r["count"]) for r in rows], [("T1210", ["10.0.0.5"], 1)])
        # rewritten file: read again (new mtime), and what it holds is escaped
        time.sleep(0.01)
        self.write("old", {"attack": {"T9999": {"name": "<b>odd</b>", "hosts": [], "count": 0}}})
        os.utime(path, (time.time() + 5, time.time() + 5))
        got = attack_card(self.req, {"analyses": ["old"]})
        self.assertIn("&lt;b&gt;odd&lt;/b&gt;", got)
        self.assertIn("0 hosts", got)

    def test_nothing_tagged(self):
        from vulnflow.web.attack_card import attack_card
        self.write("run", {"findings": [], "attack": {}})
        self.assertIn("No ATT&amp;CK techniques", attack_card(self.req, {"analyses": ["run"]}))


if __name__ == "__main__":
    unittest.main()
