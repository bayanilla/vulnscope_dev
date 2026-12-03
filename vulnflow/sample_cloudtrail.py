"""AWS CloudTrail for the 4,324-host sample's prod account (111122223333, us-east-2).

Written as CloudTrail delivers it to S3, one ``{"Records": [...]}`` per file, named
``<account>_CloudTrail_<region>_<YYYYMMDDTHHmmZ>_<unique>.json``, but not gzipped: the repository
keeps no archives (``scripts/check_repo.py``). S3 delivers ``.json.gz``; the reader takes both. The same file also makes the
CloudTrail-only sample (``aws_cloudtrail_only/``).

Routine activity: administrators signing in to the console (with MFA) from the head office, a
deploy role launching the web and worker instances, instance-profile roles calling KMS, SSM and
Secrets Manager from their own private addresses through VPC endpoints, and AWS services acting
for the account.

The lead (fictional, continuing the flow-log story): 203.0.113.66 reaches web-prod-07 (10.60.1.16,
Log4Shell in the scan) and web-prod-07 calls back to it. Forty minutes later the instance's role
credentials are used from 203.0.113.66: who-am-I, a burst of denied IAM and S3 calls, the
production database secret read. An hour later, with the deploy user's key taken from that secret,
the same address creates a new access key, opens SSH to the world on the web security group,
makes a bucket public and stops the trail. Separately, 198.51.100.23 fails eight console sign-ins
in four minutes, and one staff member signs in without MFA.
"""
from __future__ import annotations

import json
import os
import random
import uuid
from datetime import datetime, timedelta

from .sample_hosts import C2_LIKE, HQ_PUBLIC, START

ACCOUNT = "111122223333"
REGION = "us-east-2"
ATTACKER = C2_LIKE                     # 203.0.113.66, already in the flow logs
BRUTE = "198.51.100.23"
STAFF_HOME = "198.18.30.25"
WEB07 = ("i-0a7f3c9e5b1d24e07", "10.60.1.16")
WEB = [(f"i-0{1000 + i:04d}c9e5b1d2web", f"10.60.1.{10 + i}") for i in range(10)]
WORKERS = [(f"i-0{2000 + i:04d}c9e5b1dwrk", f"10.60.1.{130 + i}") for i in range(4)]
VPCE = "vpce-0e1d2c3b4a5f60718"
AGENT_CLI = "aws-cli/2.17.40 Python/3.11.9 Linux/6.1 exe/x86_64.amzn.2023 prompt/off command/"
AGENT_SDK = "Boto3/1.35.10 md/Botocore#1.35.10 ua/2.0 os/linux#6.1 md/arch#x86_64 lang/python#3.11.9"
AGENT_CONSOLE = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
AGENT_TOOL = "aws-cli/2.15.0 Python/3.11.6 Linux/6.5.0-kali3-amd64 exe/x86_64.kali prompt/off"


class _Trail:
    def __init__(self, rng: random.Random):
        self.rng, self.records = rng, []

    def add(self, ts: datetime, name: str, source: str, ip: str, who: dict, *, agent=AGENT_SDK, error="",
            message="", request=None, response=None, read_only=None, extra=None, kind="AwsApiCall",
            resources=None, vpce=""):
        rec = {"eventVersion": "1.11", "userIdentity": who,
               "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": source, "eventName": name,
               "awsRegion": REGION, "sourceIPAddress": ip, "userAgent": agent,
               "requestParameters": request, "responseElements": response,
               "requestID": str(uuid.UUID(int=self.rng.getrandbits(128))),
               "eventID": str(uuid.UUID(int=self.rng.getrandbits(128))),
               "readOnly": name.startswith(("Describe", "Get", "List")) if read_only is None else read_only,
               "eventType": kind, "managementEvent": True, "recipientAccountId": ACCOUNT,
               "eventCategory": "Management"}
        if error:
            rec["errorCode"], rec["errorMessage"] = error, message or f"User is not authorized to perform: {name}"
        if extra:
            rec["additionalEventData"] = extra
        if resources:
            rec["resources"] = resources
        if vpce:
            rec["vpcEndpointId"], rec["vpcEndpointAccountId"] = vpce, ACCOUNT
        if kind == "AwsApiCall" and ip and ip[0].isdigit():
            rec["tlsDetails"] = {"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256",
                                 "clientProvidedHostHeader": source.replace(".amazonaws.com", f".{REGION}.amazonaws.com")}
        self.records.append(rec)


def _user(name, key=""):
    return {"type": "IAMUser", "principalId": "AIDA" + name.upper().replace(".", "")[:12].ljust(17, "X"),
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "accountId": ACCOUNT,
            **({"accessKeyId": key} if key else {}), "userName": name}


def _role(role, session, key="ASIAEXAMPLESESSION01", mfa="false"):
    return {"type": "AssumedRole", "principalId": f"AROAEXAMPLE{role.upper()[:8]}:{session}",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session}", "accountId": ACCOUNT,
            "accessKeyId": key,
            "sessionContext": {"sessionIssuer": {"type": "Role", "principalId": f"AROAEXAMPLE{role.upper()[:8]}",
                                                 "arn": f"arn:aws:iam::{ACCOUNT}:role/{role}",
                                                 "accountId": ACCOUNT, "userName": role},
                               "attributes": {"creationDate": "2026-10-19T00:00:00Z", "mfaAuthenticated": mfa}}}


def _root():
    return {"type": "Root", "principalId": ACCOUNT, "arn": f"arn:aws:iam::{ACCOUNT}:root", "accountId": ACCOUNT}


def _service(svc):
    return {"type": "AWSService", "invokedBy": svc}


def _login(t: _Trail, ts, who, ip, ok=True, mfa=True):
    t.add(ts, "ConsoleLogin", "signin.amazonaws.com", ip, who, agent=AGENT_CONSOLE, kind="AwsConsoleSignIn",
          read_only=False, response={"ConsoleLogin": "Success" if ok else "Failure"},
          error="" if ok else "", message="" if ok else "Failed authentication",
          extra={"LoginTo": "https://console.aws.amazon.com/console/home", "MobileVersion": "No",
                 "MFAUsed": "Yes" if mfa and ok else "No"})
    if not ok:
        t.records[-1]["errorMessage"] = "Failed authentication"


def _run_instances(t: _Trail, ts, ip, insts, name):
    t.add(ts, "RunInstances", "ec2.amazonaws.com", ip, _role("terraform-deployer", "ci-run-4182"), agent=AGENT_SDK,
          request={"instancesSet": {"items": [{"imageId": "ami-0abcdef1234567890", "minCount": len(insts),
                                               "maxCount": len(insts)}]}, "instanceType": "m7g.large"},
          response={"instancesSet": {"items": [{"instanceId": i, "privateIpAddress": a,
                                                "tagSet": {"items": [{"key": "Name", "value": name}]}}
                                               for i, a in insts]}})


def build(rng: random.Random) -> list[dict]:
    t = _Trail(rng)
    day0 = START                                             # 2026-10-19 00:00 UTC
    # -- launches (instance id -> private address) --------------------------------------------
    _run_instances(t, day0 + timedelta(hours=-6), HQ_PUBLIC, WEB[:6] + [WEB07] + WEB[7:], "web-prod")
    _run_instances(t, day0 + timedelta(hours=-6, minutes=4), HQ_PUBLIC, WORKERS, "worker-prod")
    for day in range(2):
        base = day0 + timedelta(days=day)
        # administrators, from the head office, with MFA
        alice = _user("alice.admin")
        _login(t, base + timedelta(hours=13, minutes=2), alice, HQ_PUBLIC)
        for k, name in enumerate(["DescribeInstances", "DescribeSecurityGroups", "DescribeAlarms", "ListBuckets",
                                  "DescribeDBInstances", "GetMetricData"]):
            src = {"DescribeAlarms": "monitoring", "ListBuckets": "s3", "DescribeDBInstances": "rds",
                   "GetMetricData": "monitoring"}.get(name, "ec2") + ".amazonaws.com"
            t.add(base + timedelta(hours=13, minutes=5 + 3 * k), name, src, HQ_PUBLIC,
                  _role("AdminAccess", "alice.admin", mfa="true"), agent=AGENT_CONSOLE, kind="AwsApiCall")
        # a staff member from home, no MFA
        if day == 1:
            _login(t, base + timedelta(hours=15, minutes=40), _user("dmitri.ops"), STAFF_HOME, mfa=False)
            t.add(base + timedelta(hours=15, minutes=43), "DescribeInstances", "ec2.amazonaws.com", STAFF_HOME,
                  _user("dmitri.ops"), agent=AGENT_CONSOLE)
        # workloads: instance roles from their own private addresses, through VPC endpoints
        for h in range(0, 24, 2):
            for iid, addr in WEB[:3] + [WEB07]:
                ts = base + timedelta(hours=h, minutes=rng.randint(0, 110))
                who = _role("web-prod-role", iid, key="ASIAWEBPRODINSTANCE")
                t.add(ts, "GetSecretValue", "secretsmanager.amazonaws.com", addr, who,
                      request={"secretId": "prod/web/session-key"}, vpce=VPCE)
                t.add(ts + timedelta(seconds=2), "GetParameter", "ssm.amazonaws.com", addr, who,
                      request={"name": "/prod/web/feature-flags"}, vpce=VPCE)
            for iid, addr in WORKERS:
                ts = base + timedelta(hours=h, minutes=rng.randint(0, 110))
                t.add(ts, "Decrypt", "kms.amazonaws.com", addr, _role("worker-prod-role", iid, key="ASIAWORKERINSTANCE"),
                      request={"keyId": "alias/prod-data"}, vpce=VPCE)
        # AWS services acting for the account
        for h in range(0, 24, 6):
            t.add(base + timedelta(hours=h, minutes=1), "AssumeRole", "sts.amazonaws.com", "ec2.amazonaws.com",
                  _service("ec2.amazonaws.com"), agent="ec2.amazonaws.com", kind="AwsApiCall",
                  request={"roleArn": f"arn:aws:iam::{ACCOUNT}:role/web-prod-role"})
            t.add(base + timedelta(hours=h, minutes=3), "DescribeLogGroups", "logs.amazonaws.com",
                  "AWS Internal/3", _service("cloudwatch.amazonaws.com"), agent="cloudwatch.amazonaws.com")
    # root, once, from the head office (break-glass check)
    _login(t, day0 + timedelta(hours=10, minutes=15), _root(), HQ_PUBLIC)
    t.add(day0 + timedelta(hours=10, minutes=18), "GetAccountSummary", "iam.amazonaws.com", HQ_PUBLIC, _root(),
          agent=AGENT_CONSOLE)

    # -- the lead: web-prod-07's role credentials used from the address that exploited it ------
    t0 = day0 + timedelta(hours=31, minutes=40)
    stolen = _role("web-prod-role", WEB07[0], key="ASIAWEBPRODINSTANCE")
    t.add(t0, "GetCallerIdentity", "sts.amazonaws.com", ATTACKER, stolen, agent=AGENT_TOOL)
    probes = [("ListUsers", "iam"), ("ListRoles", "iam"), ("ListBuckets", "s3"), ("ListAccessKeys", "iam"),
              ("GetAccountAuthorizationDetails", "iam"), ("ListPolicies", "iam"), ("DescribeDBInstances", "rds"),
              ("ListFunctions20150331", "lambda"), ("DescribeTrails", "cloudtrail"), ("ListDetectors", "guardduty"),
              ("ListKeys", "kms"), ("DescribeVpcs", "ec2"), ("ListGroups", "iam"), ("GetBucketPolicy", "s3")]
    for k in range(28):
        name, svc = probes[k % len(probes)]
        err = "Client.UnauthorizedOperation" if svc == "ec2" else "AccessDenied"
        t.add(t0 + timedelta(seconds=20 + 9 * k), name, f"{svc}.amazonaws.com", ATTACKER, stolen, agent=AGENT_TOOL,
              error=err)
    t.add(t0 + timedelta(minutes=6), "DescribeInstances", "ec2.amazonaws.com", ATTACKER, stolen, agent=AGENT_TOOL)
    t.add(t0 + timedelta(minutes=7), "ListSecrets", "secretsmanager.amazonaws.com", ATTACKER, stolen, agent=AGENT_TOOL)
    t.add(t0 + timedelta(minutes=8), "GetSecretValue", "secretsmanager.amazonaws.com", ATTACKER, stolen,
          agent=AGENT_TOOL, request={"secretId": "prod/deploy/svc-deploy-key"})
    t.add(t0 + timedelta(minutes=8, seconds=30), "GetSecretValue", "secretsmanager.amazonaws.com", ATTACKER, stolen,
          agent=AGENT_TOOL, request={"secretId": "prod/rds/master"})
    t.add(t0 + timedelta(minutes=10), "CreateUser", "iam.amazonaws.com", ATTACKER, stolen, agent=AGENT_TOOL,
          error="AccessDenied", request={"userName": "support-sync"})
    # an hour later, as svc-deploy (long-term key read from the secret)
    t1 = t0 + timedelta(hours=1, minutes=5)
    deploy = _user("svc-deploy", key="AKIAEXAMPLEDEPLOY01")
    t.add(t1, "GetCallerIdentity", "sts.amazonaws.com", ATTACKER, deploy, agent=AGENT_TOOL)
    t.add(t1 + timedelta(minutes=2), "CreateAccessKey", "iam.amazonaws.com", ATTACKER, deploy, agent=AGENT_TOOL,
          read_only=False, request={"userName": "svc-deploy"},
          response={"accessKey": {"accessKeyId": "AKIAEXAMPLENEWKEY77", "status": "Active", "userName": "svc-deploy"}})
    t.add(t1 + timedelta(minutes=4), "AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", ATTACKER, deploy,
          agent=AGENT_TOOL, read_only=False,
          request={"groupId": "sg-0web0prod0000001", "ipPermissions": {"items": [
              {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}},
          response={"_return": True})
    t.add(t1 + timedelta(minutes=6), "PutBucketPolicy", "s3.amazonaws.com", ATTACKER, deploy, agent=AGENT_TOOL,
          read_only=False, request={"bucketName": "corp-prod-exports",
                                    "bucketPolicy": {"Statement": [{"Effect": "Allow", "Principal": "*",
                                                                    "Action": "s3:GetObject"}]}},
          resources=[{"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::corp-prod-exports"}])
    t.add(t1 + timedelta(minutes=9), "StopLogging", "cloudtrail.amazonaws.com", ATTACKER, deploy, agent=AGENT_TOOL,
          read_only=False, request={"name": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/org-trail"})
    t.add(t1 + timedelta(minutes=12), "DescribeInstances", "ec2.amazonaws.com", ATTACKER,
          _user("svc-deploy", key="AKIAEXAMPLENEWKEY77"), agent=AGENT_TOOL)
    # password guessing against the console, unrelated to the lead
    tb = day0 + timedelta(hours=26, minutes=12)
    for k in range(8):
        _login(t, tb + timedelta(seconds=30 * k), {"type": "IAMUser", "principalId": ACCOUNT, "accountId": ACCOUNT,
                                                  "accessKeyId": "", "userName": "HIDDEN_DUE_TO_SECURITY_REASONS"},
               BRUTE, ok=False)
    rng.shuffle(t.records)                        # S3 files keep no order
    return t.records


def write(outdir: str, seed: int = 42) -> str:
    os.makedirs(outdir, exist_ok=True)
    records = build(random.Random(seed))
    stamp = (START + timedelta(days=2) - timedelta(minutes=5)).strftime("%Y%m%dT%H%MZ")
    p = os.path.join(outdir, f"{ACCOUNT}_CloudTrail_{REGION}_{stamp}_Sample0CloudTr01.json")
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"Records": records}, fh, separators=(",", ":"))
    return p


FOLDER_ONLY = "aws_cloudtrail_only"


def generate(samples_dir: str) -> list[str]:
    """Add the CloudTrail file to the 4,324-host sample and write the CloudTrail-only sample."""
    from .sample_hosts import FOLDER
    a = write(os.path.join(samples_dir, FOLDER))
    b = write(os.path.join(samples_dir, FOLDER_ONLY))
    return [a, b]


if __name__ == "__main__":       # python3 -m vulnflow.sample_cloudtrail samples
    import sys
    print("\n".join(generate(sys.argv[1] if len(sys.argv) > 1 else "samples")))
