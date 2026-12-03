"""AWS CloudTrail: detection of each delivery shape, the record reading, the risky-call rules,
linking callers to hosts and flow logs, the Explorer data (with flows and CloudTrail only) and the
report section."""
import csv
import gzip
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from vulnflow import cloudtrail, pipeline, report, sample_cloudtrail
from vulnflow.correlate import Config
from vulnflow.parsers import cloudtrail as reader
from vulnflow.parsers import detect
from vulnflow.results_schema import problems
from vulnflow.schema import ParseStats

T0 = datetime(2026, 10, 20, 7, 0, tzinfo=timezone.utc)
ACCT = "111122223333"
NETS = ["10.0.0.0/8"]


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def user(name, key="AKIAEXAMPLEUSER0001"):
    return {"type": "IAMUser", "principalId": "AIDAEXAMPLE", "arn": f"arn:aws:iam::{ACCT}:user/{name}",
            "accountId": ACCT, "accessKeyId": key, "userName": name}


def role(name, session, key="ASIAEXAMPLESESSION01"):
    return {"type": "AssumedRole", "principalId": f"AROAEXAMPLE:{session}",
            "arn": f"arn:aws:sts::{ACCT}:assumed-role/{name}/{session}", "accountId": ACCT, "accessKeyId": key,
            "sessionContext": {"sessionIssuer": {"type": "Role", "userName": name,
                                                 "arn": f"arn:aws:iam::{ACCT}:role/{name}"},
                               "attributes": {"creationDate": iso(T0), "mfaAuthenticated": "false"}}}


def rec(name, source, who, ip, t, error="", req=None, resp=None, extra=None, n=[0]):
    n[0] += 1
    r = {"eventVersion": "1.11", "userIdentity": who, "eventTime": iso(t), "eventSource": source,
         "eventName": name, "awsRegion": "us-east-2", "sourceIPAddress": ip, "userAgent": "aws-cli/2.15.0",
         "requestParameters": req, "responseElements": resp, "eventID": f"ev-{n[0]:06d}",
         "eventType": "AwsApiCall", "recipientAccountId": ACCT, "eventCategory": "Management"}
    if error:
        r["errorCode"] = error
        r["errorMessage"] = "not authorized"
    if extra:
        r.update(extra)
    return r


def login(ip, t, ok=True, mfa="Yes", name="alice"):
    return rec("ConsoleLogin", "signin.amazonaws.com", user(name, key=""), ip, t,
               resp={"ConsoleLogin": "Success" if ok else "Failure"},
               extra={"additionalEventData": {"MFAUsed": mfa, "LoginTo": "https://console.aws.amazon.com"},
                      "eventType": "AwsConsoleSignIn"})


def events(records):
    return [e for e in (reader.to_event(r) for r in records) if e]


class CloudTrailReaderTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, text, gz=False):
        path = os.path.join(self.dir, name)
        with (gzip.open(path, "wt") if gz else open(path, "w")) as fh:
            fh.write(text)
        return path

    def parse(self, path):
        fmt = detect(path)
        self.assertEqual(fmt, "aws_cloudtrail", os.path.basename(path))
        stats = ParseStats(file=os.path.basename(path), fmt=fmt)
        return list(reader.parse(path, stats)), stats

    def sample(self):
        return [login("203.0.113.10", T0),
                rec("GetCallerIdentity", "sts.amazonaws.com", user("bob"), "198.51.100.7", T0 + timedelta(minutes=1)),
                rec("Decrypt", "kms.amazonaws.com", {"type": "AWSService", "invokedBy": "ec2.amazonaws.com"},
                    "ec2.amazonaws.com", T0 + timedelta(minutes=2))]

    def test_every_delivery_shape(self):
        recs = self.sample()
        shapes = {
            f"{ACCT}_CloudTrail_us-east-2_20261020T0700Z_abcdefgh12345678.json.gz":
                (json.dumps({"Records": recs}), True),
            "records_pretty.json": (json.dumps({"Records": recs}, indent=2), False),
            "array.json": (json.dumps(recs), False),
            "lines.ndjson": ("\n".join(json.dumps(r) for r in recs) + "\n", False),
            "one_event.json": (json.dumps(recs[1], indent=4), False),
        }
        for name, (text, gz) in shapes.items():
            got, stats = self.parse(self.write(name, text, gz))
            self.assertEqual(len(got), 1 if name == "one_event.json" else 3, name)
            self.assertTrue(all(e.stream == "cloudtrail" for e in got))

    def test_console_csv_download(self):
        path = os.path.join(self.dir, "event_history.csv")
        with open(path, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["Event ID", "Event name", "Event time", "User name", "Event source", "Resources",
                        "AWS access key", "AWS region", "Error code", "Source IP address", "CloudTrail event"])
            for r in self.sample():
                w.writerow([r["eventID"], r["eventName"], r["eventTime"], "", r["eventSource"], "",
                            "", "us-east-2", "", r["sourceIPAddress"], json.dumps(r)])
        got, _ = self.parse(path)
        self.assertEqual([e.fields["event_name"] for e in got], ["ConsoleLogin", "GetCallerIdentity", "Decrypt"])
        self.assertEqual(got[1].fields["identity"], "user/bob")

    def test_not_taken_for_other_json(self):
        path = self.write("other.json", json.dumps([{"ts": 1, "src": "10.0.0.1", "eventName": "x"}]))
        self.assertNotEqual(detect(path), "aws_cloudtrail")

    def test_fields(self):
        login_ev, api, svc = events(self.sample())
        self.assertEqual(login_ev.src_ip, "203.0.113.10")
        self.assertEqual(login_ev.fields["mfa"], "Yes")
        self.assertIn('"Success"', login_ev.fields["response"])
        self.assertEqual((api.fields["identity"], api.fields["access_key"]), ("user/bob", "AKIAEXAMPLEUSER0001"))
        self.assertIsNone(svc.src_ip)                       # a service name is not an address
        self.assertEqual(svc.fields["caller"], "ec2.amazonaws.com")
        self.assertEqual(api.ts, T0 + timedelta(minutes=1))

    def test_identities(self):
        self.assertEqual(reader.identity({"type": "Root", "accountId": ACCT})[0], f"root ({ACCT})")
        self.assertEqual(reader.identity(role("web-role", "i-0abc"))[0], "role/web-role (i-0abc)")
        hidden = {"type": "IAMUser", "accountId": ACCT, "userName": "HIDDEN_DUE_TO_SECURITY_REASONS"}
        self.assertEqual(reader.identity(hidden)[0], "user/(name hidden by AWS)")
        ic = {"type": "IdentityCenterUser", "accountId": ACCT, "onBehalfOf": {"userId": "uid-1",
              "identityStoreArn": "arn:aws:identitystore::111122223333:identitystore/d-1"}}
        self.assertTrue(reader.identity(ic)[0].startswith("identity-center/"))
        ev = events([rec("GetObject", "s3.amazonaws.com", role("web-role", "i-0abc"), "10.1.1.5", T0)])[0]
        self.assertEqual(ev.fields["instance"], "i-0abc")

    def test_bad_records_are_dropped(self):
        text = json.dumps({"Records": [{"eventName": "x"}, "junk", self.sample()[1],
                                       dict(self.sample()[1], eventTime="not a time")]})
        got, stats = self.parse(self.write("mixed.json", text))
        self.assertEqual(len(got), 1)


class CloudTrailRulesTest(unittest.TestCase):
    def analyze(self, records, hosts=()):
        return cloudtrail.analyze(events(records), NETS, hosts)

    def rules(self, res):
        return [f["rule"] for f in res["flagged"]]

    def test_sign_ins(self):
        recs = [login("198.51.100.23", T0 + timedelta(seconds=30 * i), ok=False, name="HIDDEN_DUE_TO_SECURITY_REASONS")
                for i in range(6)]
        recs += [login("198.18.30.25", T0, mfa="No", name="dmitri"), login("203.0.113.10", T0)]
        res = self.analyze(recs)
        r = self.rules(res)
        self.assertEqual(r.count("console_login_failed"), 6)
        self.assertEqual(r.count("login_burst"), 1)
        self.assertEqual(r.count("console_login_no_mfa"), 1)
        burst = next(f for f in res["flagged"] if f["rule"] == "login_burst")
        self.assertEqual(burst["ip"], "198.51.100.23")
        self.assertIn("6 failed sign-ins", burst["detail"])

    def test_risky_calls(self):
        who, ip = user("svc-deploy"), "203.0.113.66"
        t = T0
        recs = [
            rec("CreateAccessKey", "iam.amazonaws.com", who, ip, t, req={"userName": "svc-deploy"}),
            rec("CreateUser", "iam.amazonaws.com", who, ip, t, req={"userName": "backdoor"}),
            rec("AttachUserPolicy", "iam.amazonaws.com", who, ip, t,
                req={"userName": "backdoor", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
            rec("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", who, ip, t,
                req={"groupId": "sg-1", "ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}),
            rec("CreateNetworkAclEntry", "ec2.amazonaws.com", who, ip, t,
                req={"networkAclId": "acl-1", "egress": True, "ruleAction": "allow"}),
            rec("StopLogging", "cloudtrail.amazonaws.com", who, ip, t, req={"name": "main-trail"}),
            rec("UpdateDetector", "guardduty.amazonaws.com", who, ip, t, req={"detectorId": "d1", "enable": True}),
            rec("UpdateDetector", "guardduty.amazonaws.com", who, ip, t, req={"detectorId": "d1", "enable": False}),
            rec("PutBucketPolicy", "s3.amazonaws.com", who, ip, t,
                req={"bucketName": "b1", "bucketPolicy": {"Statement": [{"Principal": "*"}]}}),
            rec("GetSecretValue", "secretsmanager.amazonaws.com", who, ip, t, req={"secretId": "prod/db"}),
            rec("GetSecretValue", "secretsmanager.amazonaws.com", role("web-role", "app"), "10.1.1.5", t,
                req={"secretId": "prod/db"}),                                  # a workload inside: routine
            rec("CreateAccessKey", "iam.amazonaws.com", who, ip, t, error="AccessDenied"),   # denied: not flagged
        ]
        res = self.analyze(recs)
        r = self.rules(res)
        for rule in ("access_key_created", "user_created", "admin_policy", "network_opened", "logging_stopped",
                     "bucket_exposed", "secret_read"):
            self.assertIn(rule, r, rule)
        self.assertEqual(r.count("access_key_created"), 1)
        self.assertEqual(r.count("network_opened"), 1)            # the egress ACL entry is not counted
        self.assertEqual(r.count("logging_stopped"), 2)           # StopLogging + UpdateDetector(enable false)
        self.assertEqual(r.count("secret_read"), 1)
        opened = next(f for f in res["flagged"] if f["rule"] == "network_opened")
        self.assertEqual(opened["severity"], "high")              # open to the world
        self.assertEqual(res["denied"], 1)

    def test_denied_burst(self):
        who, ip = user("svc-deploy"), "203.0.113.66"
        recs = [rec(f"List{i % 12}", "iam.amazonaws.com", who, ip, T0 + timedelta(seconds=10 * i), error="AccessDenied")
                for i in range(25)]
        recs.append(rec("ListX", "iam.amazonaws.com", who, ip, T0 + timedelta(hours=2), error="AccessDenied"))
        res = self.analyze(recs)
        bursts = [f for f in res["flagged"] if f["rule"] == "denied_burst"]
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0]["ip"], ip)
        quiet = self.analyze(recs[:3])
        self.assertNotIn("denied_burst", self.rules(quiet))

    def test_once_rules_keep_the_first_call_and_count(self):
        inst, ip = role("web-role", "i-0abc"), "203.0.113.66"
        recs = [rec("ListBuckets", "s3.amazonaws.com", inst, ip, T0 + timedelta(minutes=m)) for m in (9, 3, 6)]
        recs.append(rec("ListBuckets", "s3.amazonaws.com", inst, "10.1.1.5", T0))       # from the instance itself
        root = {"type": "Root", "accountId": ACCT, "arn": f"arn:aws:iam::{ACCT}:root", "principalId": ACCT}
        recs += [rec("DescribeRegions", "ec2.amazonaws.com", root, "203.0.113.10", T0 + timedelta(minutes=m))
                 for m in (1, 2)]
        res = self.analyze(recs)
        creds = [f for f in res["flagged"] if f["rule"] == "instance_creds_elsewhere"]
        self.assertEqual(len(creds), 1)
        self.assertEqual(creds[0]["ts"], iso(T0 + timedelta(minutes=3)))      # the earliest, whatever the order
        self.assertEqual(creds[0]["count"], 3)
        self.assertEqual([f["count"] for f in res["flagged"] if f["rule"] == "root_used"], [2])

    def test_linking_callers_to_hosts(self):
        run = rec("RunInstances", "ec2.amazonaws.com", user("terraform"), "203.0.113.10", T0,
                  resp={"instancesSet": {"items": [{"instanceId": "i-0abc", "privateIpAddress": "10.1.1.5"}]}})
        recs = [run, rec("GetObject", "s3.amazonaws.com", role("web-role", "i-0abc"), "10.1.1.5", T0,
                         req={"bucketName": "assets"}),
                rec("GetObject", "s3.amazonaws.com", role("web-role", "i-0abc"), "203.0.113.66", T0,
                    req={"bucketName": "assets"})]
        res = self.analyze(recs, hosts={"10.1.1.5"})
        self.assertEqual(res["instances"], {"i-0abc": "10.1.1.5"})
        card = res["hosts"]["10.1.1.5"]
        self.assertEqual(card["events"], 1)                   # its own call
        self.assertEqual(card["about"], 2)                    # launched, and its credentials used outside
        self.assertEqual(card["flagged"], 1)
        callers = {c["name"]: c for c in res["callers"]}
        self.assertEqual(callers["10.1.1.5"]["where"], "inside")
        self.assertEqual(callers["10.1.1.5"]["host"], "10.1.1.5")
        self.assertEqual(callers["203.0.113.66"]["where"], "outside")
        self.assertIn("assets", {r["id"] for r in res["resources"]})

    def test_no_events(self):
        self.assertIsNone(cloudtrail.analyze([], NETS))


class CloudTrailRunTest(unittest.TestCase):
    """The sample end to end: with VPC flow logs, and CloudTrail alone."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        ct = sample_cloudtrail.write(os.path.join(cls.dir, "in"))
        # a few VPC flow records: web-prod-07 and the outside address in the CloudTrail story
        t = int(datetime(2026, 10, 20, 7, 50, tzinfo=timezone.utc).timestamp())
        flows = "\n".join(f"2 {ACCT} eni-0a1 203.0.113.66 10.60.1.16 5{i}000 443 6 10 840 {t + 60 * i} {t + 60 * i + 50} ACCEPT OK"
                          for i in range(3))
        with open(os.path.join(cls.dir, "in", "vpc.log"), "w") as fh:
            fh.write(flows + "\n")
        cfg = Config(internal_nets=["10.0.0.0/8"])
        cls.res, _ = pipeline.run([ct, os.path.join(cls.dir, "in", "vpc.log")], os.path.join(cls.dir, "out"), cfg,
                                  article_previews=False)
        cls.only, _ = pipeline.run([ct], os.path.join(cls.dir, "only"), Config(internal_nets=["10.0.0.0/8"]),
                                   article_previews=False)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def page(self, name):
        with open(os.path.join(self.dir, name, "explorer.html"), encoding="utf-8") as fh:
            return fh.read()

    def test_results(self):
        cloud = self.res["cloud"]
        self.assertGreater(cloud["events"], 300)
        rules = set(cloud["rule_counts"])
        for rule in ("instance_creds_elsewhere", "denied_burst", "access_key_created", "network_opened",
                     "bucket_exposed", "logging_stopped", "login_burst", "console_login_no_mfa", "root_used"):
            self.assertIn(rule, rules, rule)
        attacker = next(c for c in cloud["callers"] if c["name"] == "203.0.113.66")
        self.assertEqual(attacker["flows_near"], 3)
        self.assertIn("10.60.1.16", cloud["hosts"])
        self.assertEqual(problems(self.res), [])
        self.assertEqual(problems(self.only), [])

    def test_explorer_data(self):
        from vulnflow import explore
        data = explore.read_data(self.page("out"))
        self.assertIn("cloud", data)
        self.assertEqual(data["cloud"]["label"], f"AWS account {ACCT}")
        self.assertIn("203.0.113.66", {x["ip"] if isinstance(x, dict) else x[0] for x in data["internet"]})
        node = next(n for n in data["nodes"] if n["id"] == "10.60.1.16")
        self.assertGreater(node["cloud"][1], 0)                # flagged calls on its badge

    def test_cloudtrail_only_stand_ins(self):
        from vulnflow import explore
        data = explore.read_data(self.page("only"))
        self.assertTrue(data["cloud"]["standins"])
        ids = {n["id"] for n in data["nodes"]}
        self.assertIn("role/web-prod-role (i-0a7f3c9e5b1d24e07)", ids)
        node = next(n for n in data["nodes"] if n["id"] == "role/web-prod-role (i-0a7f3c9e5b1d24e07)")
        self.assertEqual(node["name"], "")

    def test_report_section(self):
        tech = report.technical_report(self.res)
        self.assertIn("## AWS account activity", tech)
        self.assertIn("### Flagged calls", tech)
        exe = report.executive_summary(self.only)
        self.assertIn("## AWS account activity", exe)
        self.assertNotIn("### Flagged calls", exe)


if __name__ == "__main__":
    unittest.main()
