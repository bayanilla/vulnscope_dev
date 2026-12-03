"""AWS account activity from CloudTrail: risky API calls, who made them, from where, and which
hosts in the network traffic they belong to.

``analyze`` reads the run's CloudTrail events (parsers/cloudtrail.py) once and returns the
``cloud`` section of results.json:

* **flagged calls**: the built-in rules below, each a lead to check, not proof (an administrator
  creating an access key is routine; the same call from an unknown outside address is not);
* **callers**: every address that called the AWS API, inside or outside, with the identities and
  access keys it used and how many of its calls were denied;
* **identities** and **access keys**: who did what, from which addresses;
* **host links**: an inside caller is the host with that address; an EC2 instance is tied to its
  private address through RunInstances responses and through instance-profile sessions (the
  session name is the instance id) made from an inside address. Outside callers are matched with
  the flow logs by address and time: flows with that address within ``LINK_WINDOW`` of its calls.

With no flows at all (CloudTrail only) the same section drives an identity view: see
``standin_hosts``.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

# One rule per kind of risky call: title, severity (high / medium / low), MITRE ATT&CK technique.
RULES = {
    "console_login_failed": ("Failed console sign-in", "medium", "T1110 Brute Force"),
    "login_burst": ("Many failed console sign-ins from one address", "high", "T1110 Brute Force"),
    "console_login_no_mfa": ("Console sign-in without MFA", "medium", "T1078.004 Valid Accounts: Cloud Accounts"),
    "root_used": ("Root account used", "high", "T1078.004 Valid Accounts: Cloud Accounts"),
    "access_key_created": ("New access key created", "high", "T1098.001 Additional Cloud Credentials"),
    "user_created": ("New IAM user or console password", "medium", "T1136.003 Create Account: Cloud Account"),
    "admin_policy": ("Administrator policy attached", "high", "T1098.003 Additional Cloud Roles"),
    "network_opened": ("Firewall rule opened (security group or network ACL)", "medium",
                       "T1562.007 Disable or Modify Cloud Firewall"),
    "logging_stopped": ("Logging or threat detection turned off", "high", "T1562.008 Disable or Modify Cloud Logs"),
    "secret_read": ("Secret read", "medium", "T1555.006 Cloud Secrets Management Stores"),
    "bucket_exposed": ("Bucket policy or public access changed", "medium", "T1537 Transfer Data to Cloud Account"),
    "denied_burst": ("Burst of denied calls (enumeration)", "high", "T1580 Cloud Infrastructure Discovery"),
    "instance_creds_elsewhere": ("EC2 instance credentials used from another address", "high",
                                 "T1552.005 Unsecured Credentials: Cloud Instance Metadata API"),
}
SEV_RANK = {"high": 0, "medium": 1, "low": 2}
# rules listed once per identity and address (with a count), not once per call
ONCE = {"instance_creds_elsewhere", "root_used"}

USER_CALLS = {"CreateUser", "CreateLoginProfile", "UpdateLoginProfile"}
POLICY_CALLS = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy",
                "PutGroupPolicy"}
FIREWALL_CALLS = {"AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "CreateNetworkAclEntry",
                  "ReplaceNetworkAclEntry", "ModifySecurityGroupRules"}
LOGGING_CALLS = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteDetector",
                 "UpdateDetector", "DisassociateFromMasterAccount", "DisassociateFromAdministratorAccount",
                 "DeleteFlowLogs", "StopConfigurationRecorder", "DeleteConfigurationRecorder",
                 "DeleteDeliveryChannel", "DisableSecurityHub", "DeleteLogGroup"}
BUCKET_CALLS = {"PutBucketPolicy", "PutBucketAcl", "DeleteBucketPolicy", "DeleteBucketPublicAccessBlock",
                "DeletePublicAccessBlock", "PutBucketPublicAccessBlock", "PutPublicAccessBlock",
                "PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock"}
SECRET_CALLS = {"GetSecretValue", "BatchGetSecretValue"}
WORLD = ("0.0.0.0/0", "::/0", "AllUsers", "AuthenticatedUsers", '"Principal":"*"', '"AWS":"*"')

# Bursts: this many denied calls, or this many different denied calls, from one address within
# BURST_WINDOW is enumeration (a stolen key being tried against everything it might reach).
BURST_WINDOW = timedelta(minutes=10)
BURST_DENIED = 20
BURST_KINDS = 10
LOGIN_BURST = 5
# flows within this long of an outside caller's calls count as the same activity
LINK_WINDOW = timedelta(minutes=15)
MAX_FLAGGED = 1000          # flagged calls listed in results.json (all are counted)
MAX_LISTED = 500            # callers, identities and keys listed
MAX_HOST_CALLS = 60         # calls kept per host card


def denied(code: str) -> bool:
    """An authorization failure (the caller lacked permission), as opposed to any other error."""
    c = (code or "").lower()
    return "accessdenied" in c or "unauthorized" in c or c in ("forbidden", "vpceaccessdenied")


def _req(f: dict) -> str:
    return (f.get("request") or "") + (f.get("response") or "")


def event_flags(f: dict, outside: bool = False) -> list[tuple[str, str]]:
    """(rule, severity) for one call; most rules only count calls that worked. ``outside``: the call
    came from an outside address (a secret read by a workload inside the network is routine)."""
    name, err = f.get("event_name", ""), f.get("error_code", "")
    out = []
    if name == "ConsoleLogin":
        resp = f.get("response") or ""
        if '"Failure"' in resp or err:
            out.append(("console_login_failed", "medium"))
        elif f.get("mfa", "").lower() in ("no", "false"):
            out.append(("console_login_no_mfa", "medium"))
    if err:
        return out
    if f.get("identity_type") == "Root" and f.get("event_type") != "AwsServiceEvent" and not f.get("caller"):
        out.append(("root_used", "high"))
    if name == "CreateAccessKey":
        out.append(("access_key_created", "high"))
    elif name in USER_CALLS:
        out.append(("user_created", "medium"))
    elif name in POLICY_CALLS and ("AdministratorAccess" in _req(f) or '"Action":"*"' in _req(f).replace(" ", "")):
        out.append(("admin_policy", "high"))
    elif name in FIREWALL_CALLS:
        req = _req(f)
        # a network ACL entry counts when it allows inbound traffic; security group rules always open something
        if "NetworkAcl" not in name or ('"egress":false' in req.replace(" ", "") and "allow" in req.lower()):
            out.append(("network_opened", "high" if any(w in req for w in WORLD) else "medium"))
    elif name in LOGGING_CALLS:
        req = _req(f).replace(" ", "")
        if name != "UpdateDetector" or '"enable":false' in req:
            out.append(("logging_stopped", "high" if name in ("StopLogging", "DeleteTrail", "DeleteDetector")
                        else "medium"))
    elif name in SECRET_CALLS and outside:
        out.append(("secret_read", "medium"))
    elif name in BUCKET_CALLS:
        out.append(("bucket_exposed", "high" if name.startswith("Delete") or any(w in _req(f) for w in WORLD)
                    else "medium"))
    return out


def _iso(ts) -> str | None:
    return ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if ts else None


def _internal(nets, ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


class _Who:
    """Running totals for one caller, identity or key."""
    __slots__ = ("events", "denied", "flagged", "first", "last", "ips", "ids", "keys", "calls", "agents",
                 "regions", "kind", "account", "sev")

    def __init__(self):
        self.events = self.denied = self.flagged = 0
        self.first = self.last = None
        self.ips, self.ids, self.keys = Counter(), Counter(), Counter()
        self.calls, self.agents, self.regions = Counter(), Counter(), Counter()
        self.kind = self.account = ""
        self.sev = 9

    def add(self, ts, f, ip, flags):
        self.events += 1
        self.denied += denied(f.get("error_code", ""))
        self.flagged += bool(flags)
        if flags:
            self.sev = min(self.sev, min(SEV_RANK[s] for _, s in flags))
        if ts:
            self.first = ts if self.first is None or ts < self.first else self.first
            self.last = ts if self.last is None or ts > self.last else self.last
        if ip:
            self.ips[ip] += 1
        self.ids[f.get("identity", "")] += 1
        if f.get("access_key"):
            self.keys[f["access_key"]] += 1
        self.calls[f.get("event_name", "")] += 1
        if f.get("user_agent"):
            self.agents[f["user_agent"]] += 1
        if f.get("region"):
            self.regions[f["region"]] += 1

    def out(self, **extra) -> dict:
        d = {"events": self.events, "denied": self.denied, "flagged": self.flagged,
             "severity": {0: "high", 1: "medium", 2: "low"}.get(self.sev, ""),
             "first": _iso(self.first), "last": _iso(self.last),
             "ips": [[k, n] for k, n in self.ips.most_common(12)],
             "identities": [[k, n] for k, n in self.ids.most_common(8) if k],
             "keys": [[k, n] for k, n in self.keys.most_common(8)],
             "calls": [[k, n] for k, n in self.calls.most_common(10)],
             "user_agents": [[k, n] for k, n in self.agents.most_common(3)],
             "regions": [k for k, _ in self.regions.most_common(6)]}
        d.update(extra)
        return d


def _flag_row(ts, ip, f, rule, sev) -> dict:
    title, _, technique = RULES[rule]
    return {"rule": rule, "title": title, "severity": sev, "technique": technique, "ts": _iso(ts),
            "ip": ip or "", "caller": f.get("caller", ""), "identity": f.get("identity", ""),
            "key": f.get("access_key", ""), "event": f.get("event_name", ""),
            "source": f.get("event_source", ""), "region": f.get("region", ""),
            "error": f.get("error_code", ""), "detail": (f.get("request") or f.get("response") or "")[:300],
            "event_id": f.get("event_id", ""), "user_agent": f.get("user_agent", "")[:160], "count": 1}


def analyze(events, internal_nets, hosts=(), store=None) -> dict | None:
    """The ``cloud`` section of results.json, or None when the run has no CloudTrail events.
    ``hosts``: the internal addresses the run has a host card for; ``store``: the flow store, for
    tying outside callers to the flow logs by address and time."""
    nets = [ipaddress.ip_network(c, strict=False) for c in internal_nets]
    callers: dict[str, _Who] = defaultdict(_Who)
    ids: dict[str, _Who] = defaultdict(_Who)
    keys: dict[str, _Who] = defaultdict(_Who)
    accounts, rules, services, regions = Counter(), Counter(), Counter(), Counter()
    flagged: list[dict] = []
    once: dict[tuple, dict] = {}
    denied_at: dict[str, list] = defaultdict(list)        # caller -> [(ts, event name)]
    failed_logins: dict[str, list] = defaultdict(list)
    instances: dict[str, str] = {}                        # instance id -> private address
    by_instance: dict[str, list] = defaultdict(list)       # instance id -> calls naming it
    host_calls: dict[str, list] = defaultdict(list)        # address -> its calls (as caller)
    res_who: dict[str, _Who] = defaultdict(_Who)            # resource -> who touched it
    res_kind: dict[str, str] = {}
    id_res: dict[str, Counter] = defaultdict(Counter)       # identity -> resources it touched
    n = n_denied = n_service = 0
    first = last = None
    for e in events:
        f = e.fields
        ts = e.ts
        n += 1
        if ts:
            first = ts if first is None or ts < first else first
            last = ts if last is None or ts > last else last
        ip = e.src_ip or ""
        who = f.get("identity", "") or "unknown"
        if f.get("account"):
            accounts[f["account"]] += 1
        services[f.get("event_source", "")] += 1
        if f.get("region"):
            regions[f["region"]] += 1
        outside = bool(ip) and not _internal(nets, ip)
        flags = event_flags(f, outside)
        if f.get("instance") and outside:
            # an instance profile's session (the session name is the instance id) calling from an
            # outside address: the instance's own public or NAT address, or its stolen credentials
            flags.append(("instance_creds_elsewhere", "high"))
        for rule, sev in flags:
            if rule in ONCE:
                # one row per identity and address (per day for root): the first call, with a count
                k = (rule, ip or f.get("caller"), f.get("identity"), _iso(ts)[:10] if rule == "root_used" and ts else "")
                if k in once:
                    row = once[k]
                    row["count"] += 1
                    if ts and row["ts"] and _iso(ts) < row["ts"]:      # S3 files keep no order: list the first call
                        row.update({x: y for x, y in _flag_row(ts, ip, f, rule, sev).items() if x != "count"})
                    continue
            rules[rule] += 1
            if len(flagged) < MAX_FLAGGED * 4:
                row = _flag_row(ts, ip, f, rule, sev)
                if rule in ONCE:
                    once[k] = row
                flagged.append(row)
        key = ip or f.get("caller") or "unknown"
        if not ip:
            n_service += 1
        callers[key].add(ts, f, ip, flags)
        callers[key].kind = "inside" if ip and _internal(nets, ip) else "outside" if ip else "aws"
        ids[who].add(ts, f, ip, flags)
        ids[who].kind = f.get("identity_type", "")
        ids[who].account = f.get("account", "")
        if f.get("access_key"):
            keys[f["access_key"]].add(ts, f, ip, flags)
        if denied(f.get("error_code", "")):
            n_denied += 1
            if ts:
                denied_at[key].append((ts, f.get("event_name", ""), f))
        if f.get("event_name") == "ConsoleLogin" and any(r == "console_login_failed" for r, _ in flags) and ts:
            failed_logins[key].append((ts, "", f))
        for iid, addr in f.get("instances") or ():
            if addr:
                instances[iid] = addr
        if f.get("instance") and ip and _internal(nets, ip):
            instances.setdefault(f["instance"], ip)
        for kind, rid in targets(f):
            res_kind[rid] = kind
            res_who[rid].add(ts, f, ip, flags)
            id_res[who][rid] += 1
        for iid in _named_instances(f) | ({f["instance"]} if f.get("instance") else set()):
            if len(by_instance[iid]) < MAX_HOST_CALLS:
                by_instance[iid].append(_call(ts, ip, f, flags))
        if ip and _internal(nets, ip) and len(host_calls[ip]) < MAX_HOST_CALLS * 4:
            host_calls[ip].append(_call(ts, ip, f, flags))
    if not n:
        return None

    # bursts: denied calls and failed sign-ins close together from one caller
    for key, rows in denied_at.items():
        hit = _burst(rows, BURST_DENIED, BURST_KINDS)
        if hit:
            ts, cnt, kinds, f = hit
            rules["denied_burst"] += 1
            row = _flag_row(ts, key if _ip(key) else "", f, "denied_burst", "high")
            row["detail"] = f"{cnt} denied calls ({kinds} different) within {int(BURST_WINDOW.total_seconds() // 60)} minutes"
            flagged.append(row)
            callers[key].flagged += 1
            callers[key].sev = 0
    for key, rows in failed_logins.items():
        hit = _burst(rows, LOGIN_BURST, 10 ** 9)
        if hit:
            ts, cnt, _, f = hit
            rules["login_burst"] += 1
            row = _flag_row(ts, key if _ip(key) else "", f, "login_burst", "high")
            row["detail"] = f"{cnt} failed sign-ins within {int(BURST_WINDOW.total_seconds() // 60)} minutes"
            flagged.append(row)
            callers[key].sev = 0
    for row in once.values():
        if row["count"] > 1:
            row["detail"] = (f"{row['count']} calls" + (f"; {row['detail']}" if row["detail"] else ""))[:300]
    flagged.sort(key=lambda r: (SEV_RANK[r["severity"]], r["ts"] or "", r["rule"]))

    hosts = set(hosts)
    near = _flows_near(store, {k: c for k, c in callers.items() if _ip(k)}) if store is not None else {}
    caller_rows = []
    for key, c in callers.items():
        row = c.out(ip=key if _ip(key) else "", name=key, where=c.kind,
                    host=key if key in hosts else "", flows_near=near.get(key, 0))
        caller_rows.append(row)
    caller_rows.sort(key=lambda r: (r["severity"] == "", SEV_RANK.get(r["severity"], 9), -r["flagged"],
                                    -r["denied"], -r["events"], r["name"]))
    id_rows = sorted((c.out(id=k, type=c.kind, account=c.account,
                            resources=[[r, x] for r, x in id_res[k].most_common(12)]) for k, c in ids.items()),
                     key=lambda r: (r["severity"] == "", SEV_RANK.get(r["severity"], 9), -r["flagged"], -r["events"], r["id"]))
    key_rows = sorted((c.out(key=k) for k, c in keys.items()),
                      key=lambda r: (r["severity"] == "", SEV_RANK.get(r["severity"], 9), -r["flagged"], -r["events"], r["key"]))

    res_rows = sorted((c.out(id=k, kind=res_kind[k], host=instances.get(k, "")) for k, c in res_who.items()),
                      key=lambda r: (r["severity"] == "", SEV_RANK.get(r["severity"], 9), -r["flagged"], -r["events"], r["id"]))
    # what each host did in the account (as a caller) and what was done to its instance
    host_cards = {}
    by_addr = defaultdict(list)
    for iid, addr in instances.items():
        by_addr[addr].append(iid)
    for addr in set(host_calls) | set(by_addr):
        own = host_calls.get(addr, [])
        about = [c for iid in by_addr.get(addr, []) for c in by_instance.get(iid, []) if c["ip"] != addr]
        calls = sorted(own + [dict(c, about=True) for c in about], key=lambda c: (not c["flag"], c["ts"] or ""))
        host_cards[addr] = {"instances": sorted(by_addr.get(addr, [])),
                            "events": len(own), "about": len(about),
                            "flagged": sum(bool(c["flag"]) for c in own + about),
                            "identities": [k for k, _ in Counter(c["who"] for c in own).most_common(6)],
                            "calls": calls[:MAX_HOST_CALLS]}
    return {
        "events": n, "denied": n_denied, "service_calls": n_service,
        "window": [_iso(first), _iso(last)],
        "accounts": [k for k, _ in accounts.most_common()],
        "regions": [[k, v] for k, v in regions.most_common(20)],
        "services": [[k, v] for k, v in services.most_common(20)],
        "rule_counts": {r: rules[r] for r in RULES if rules[r]},
        "rules": {r: {"title": t, "severity": s, "technique": m} for r, (t, s, m) in RULES.items()},
        "flagged": flagged[:MAX_FLAGGED], "flagged_total": len(flagged),
        "callers": caller_rows[:MAX_LISTED], "callers_total": len(caller_rows),
        "identities": id_rows[:MAX_LISTED], "identities_total": len(id_rows),
        "keys": key_rows[:MAX_LISTED], "keys_total": len(key_rows),
        "resources": res_rows[:MAX_LISTED], "resources_total": len(res_rows),
        "instances": dict(sorted(instances.items())),
        "hosts": host_cards,
        "note": "Flagged calls are leads to check, not proof: the same call can be routine administration.",
    }


def _ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _call(ts, ip, f, flags) -> dict:
    return {"ts": _iso(ts), "ip": ip, "who": f.get("identity", ""), "key": f.get("access_key", ""),
            "call": f.get("event_name", ""), "service": f.get("event_source", "").replace(".amazonaws.com", ""),
            "error": f.get("error_code", ""), "flag": flags[0][0] if flags else "",
            "sev": flags[0][1] if flags else ""}


_PARAM = re.compile(r'"(bucketName|groupId|secretId|userName|roleName|keyId|functionName|dBInstanceIdentifier|'
                    r'policyArn|detectorId|name)":"([^"]{1,200})"')
PARAM_KIND = {"bucketName": "S3 bucket", "groupId": "Security group", "secretId": "Secret", "userName": "IAM user",
              "roleName": "IAM role", "keyId": "KMS key", "functionName": "Lambda function",
              "dBInstanceIdentifier": "RDS database", "policyArn": "IAM policy", "detectorId": "GuardDuty detector"}
NAME_KIND = {"cloudtrail.amazonaws.com": "CloudTrail trail", "ssm.amazonaws.com": "SSM parameter"}
ARN_KIND = {"s3": "S3 bucket", "iam": "IAM", "secretsmanager": "Secret", "kms": "KMS key", "lambda": "Lambda function",
            "rds": "RDS database", "cloudtrail": "CloudTrail trail", "ec2": "EC2"}


def targets(f: dict) -> list[tuple[str, str]]:
    """(kind, id) of each AWS resource a call names: an S3 bucket, a security group, a secret, an
    IAM user, an EC2 instance ... from its request and its ``resources`` list."""
    out = {}
    src = f.get("event_source", "")
    for key, val in _PARAM.findall(f.get("request") or ""):
        if key == "name":
            if src in NAME_KIND:
                out[val.rsplit("/", 1)[-1]] = NAME_KIND[src]
            continue
        if key == "userName" and not src.startswith("iam."):
            continue
        out[val] = PARAM_KIND[key]
    for arn in f.get("resources") or ():
        parts = arn.split(":", 5)
        if len(parts) == 6 and not arn.rsplit("/", 1)[-1].startswith("i-"):
            out.setdefault(parts[5].rsplit("/", 1)[-1] or arn, ARN_KIND.get(parts[2], parts[2]))
    for iid in _named_instances(f) | {i for i, _ in f.get("instances") or ()}:
        out[iid] = "EC2 instance"
    return [(k, v) for v, k in out.items()]


def _named_instances(f: dict) -> set[str]:
    """EC2 instance ids a call names in its request or resources, or launched (RunInstances)."""
    found = {iid for iid, _ in f.get("instances") or () if iid}
    for arn in f.get("resources") or ():
        tail = arn.rsplit("/", 1)[-1]
        if tail.startswith("i-"):
            found.add(tail)
    req = f.get("request") or ""
    if '"instanceId"' in req or '"instancesSet"' in req:
        try:
            found |= _ids_in(json.loads(req.rstrip("…")))
        except ValueError:
            pass
    return found


def _ids_in(v) -> set[str]:
    if isinstance(v, dict):
        out = set()
        for k, x in v.items():
            if k == "instanceId" and isinstance(x, str) and x.startswith("i-"):
                out.add(x)
            else:
                out |= _ids_in(x)
        return out
    if isinstance(v, list):
        return set().union(*(_ids_in(x) for x in v)) if v else set()
    return set()


def _burst(rows, min_calls, min_kinds):
    """The first window of BURST_WINDOW holding ``min_calls`` rows or ``min_kinds`` different calls:
    (start, calls, kinds, an event in it), else None."""
    rows = sorted(rows, key=lambda r: r[0])
    j = 0
    kinds = Counter()
    for i, (ts, name, f) in enumerate(rows):
        kinds[name] += 1
        while rows[j][0] < ts - BURST_WINDOW:
            kinds[rows[j][1]] -= 1
            if not kinds[rows[j][1]]:
                del kinds[rows[j][1]]
            j += 1
        if i - j + 1 >= min_calls or len(kinds) >= min_kinds:
            start = rows[j][0]
            inside = [r for r in rows[j:] if r[0] <= start + BURST_WINDOW]
            return start, len(inside), len({r[1] for r in inside}), rows[j][2]
    return None


def _flows_near(store, callers: dict) -> dict[str, int]:
    """Flows with each caller's address within LINK_WINDOW of its first and last call."""
    rows = []
    for ip, c in callers.items():
        if c.first and c.last:
            lo, hi = c.first - LINK_WINDOW, c.last + LINK_WINDOW
            rows.append((ip, lo.astimezone(timezone.utc).replace(tzinfo=None),
                         hi.astimezone(timezone.utc).replace(tzinfo=None)))
    if not rows:
        return {}
    try:
        store.insert_rows("cloud_callers", {"ip": "VARCHAR", "lo": "TIMESTAMP", "hi": "TIMESTAMP"}, rows)
        got = store.con.execute("""
            SELECT c.ip, count(*) FROM flows f JOIN cloud_callers c ON f.src_ip = c.ip OR f.dst_ip = c.ip
            WHERE f.ts BETWEEN c.lo AND c.hi GROUP BY c.ip""").fetchall()
    except Exception:                 # no flows table (CloudTrail only): nothing to link
        return {}
    return {ip: int(k) for ip, k in got}


# -- CloudTrail only: an identity view -------------------------------------------------------------
def account_label(cloud: dict) -> str:
    acc = cloud.get("accounts") or []
    return "AWS account " + (acc[0] if len(acc) == 1 else f"{len(acc)} accounts" if acc else "")


def now_iso() -> str:
    return _iso(datetime.now(timezone.utc)) or ""


# -- Explorer ---------------------------------------------------------------------------------------
MAX_EXPLORER_CALLERS = 60
MAX_EXPLORER_FLAGGED = 300
MAX_EXPLORER_LIST = 200
SEV_NAME = {"high": "High", "medium": "Medium", "low": "Low"}


def _slim(row: dict, keys) -> dict:
    return {k: row[k] for k in keys if k in row}


def explorer(data: dict, cloud: dict) -> None:
    """Add the AWS account to the Explorer data: ``data["cloud"]`` (the account node, its callers,
    flagged calls, identities, keys and resources) and a cloud badge (``cloud``: [calls, flagged]) on
    each drawn host that called the AWS API or whose instance a call named. With no hosts at all
    (CloudTrail only), identities and resources become the hosts: see ``_standins``."""
    if not data["nodes"]:
        _standins(data, cloud)
    drawn = {n["id"] for n in data["nodes"]}
    _flagged_on_arc(data, cloud)
    for n in data["nodes"]:
        card = cloud["hosts"].get(n["id"])
        if card:
            n["cloud"] = [card["events"] + card["about"], card["flagged"]]
    who = ("events", "denied", "flagged", "severity", "first", "last", "ips", "identities", "keys", "calls",
           "user_agents", "regions")
    data["cloud"] = {
        "label": account_label(cloud), "accounts": cloud["accounts"], "events": cloud["events"],
        "denied": cloud["denied"], "window": cloud["window"], "rules": cloud["rules"],
        "rule_counts": cloud["rule_counts"], "standins": cloud.get("standins", False),
        "callers": [_slim(c, who + ("ip", "name", "where", "host", "flows_near"))
                    for c in cloud["callers"][:MAX_EXPLORER_CALLERS]],
        "callers_total": cloud["callers_total"],
        "flagged": cloud["flagged"][:MAX_EXPLORER_FLAGGED], "flagged_total": cloud["flagged_total"],
        "identities": [_slim(c, who + ("id", "type", "account", "resources")) for c in cloud["identities"][:MAX_EXPLORER_LIST]],
        "keys": [_slim(c, who + ("key",)) for c in cloud["keys"][:MAX_EXPLORER_LIST]],
        "resources": [_slim(c, who + ("id", "kind", "host")) for c in cloud["resources"][:MAX_EXPLORER_LIST]],
        "hosts": {ip: card for ip, card in cloud["hosts"].items() if ip in drawn},
        "instances": {i: a for i, a in cloud["instances"].items() if a in drawn},
    }


KIND_RANK = {"alert": 0, "vuln": 1, "reached": 2, "outbound": 3, "attempt": 4, "blocked": 5}
MAX_EXTRA_ARC = 12


def _flagged_on_arc(data: dict, cloud: dict) -> None:
    """Outside addresses with flagged AWS calls always get a place on the internet arc, with the hosts
    they exchanged traffic with (none when they only called the API), so their beam to the account shows."""
    have = {e["ip"] for e in data.get("internet", [])}
    extra = 0
    for c in cloud["callers"]:
        if c["where"] != "outside" or not c["flagged"] or c["ip"] in have or extra >= MAX_EXTRA_ARC:
            continue
        targets, sessions, out_s, hosts = [], 0, 0, set()
        for host, f in data.get("focus", {}).items():
            for a in f.get("attackers", ()):
                if a["ip"] == c["ip"]:
                    targets.append([host, a["kind"], a["sessions"] + a["out_sessions"], a["dir"]])
                    sessions += a["sessions"]
                    out_s += a["out_sessions"]
                    hosts.add(host)
        targets.sort(key=lambda t: (KIND_RANK.get(t[1], 9), -t[2]))
        kind = targets[0][1] if targets else "attempt"
        data.setdefault("internet", []).append({
            "ip": c["ip"], "kind": kind, "sessions": sessions, "alerts": 0, "targets": targets[:12],
            "in_sessions": sessions, "out_sessions": out_s, "out_hosts": sum(t[3] != "in" for t in targets),
            "alerts_in": 0, "dir": "both" if sessions and out_s else "out" if out_s else "in",
            "hosts_total": len(hosts)})
        extra += 1


def _standins(data: dict, cloud: dict) -> None:
    """CloudTrail only: every identity and every resource it touched is drawn as a host. Identities
    are grouped by kind (IAM users, roles, root, AWS services), resources by service. An identity's
    card lists the addresses that used it on the left (outside addresses go on the internet arc)
    and the resources it touched on the right; a resource's card lists who touched it."""
    cloud["standins"] = True
    idents = cloud["identities"][:MAX_EXPLORER_LIST]
    resources = cloud["resources"][:MAX_EXPLORER_LIST]
    group = {"IAMUser": "IAM users", "AssumedRole": "IAM roles", "Role": "IAM roles", "Root": "Root account",
             "AWSService": "AWS services", "AWSAccount": "Other AWS accounts", "FederatedUser": "Federated users",
             "IdentityCenterUser": "Identity Center users"}
    nodes, focus, links = [], {}, {}
    internet: dict[str, dict] = {}
    known_res = {r["id"]: r for r in resources}

    def node(nid, name, subnet, row):
        sev = SEV_NAME.get(row.get("severity", ""), "")
        nodes.append({"id": nid, "name": "", "scanned": False, "observed": True, "subnet": subnet,
                      "sev": sev, "pri": "", "score": 0, "ev": "lead" if row.get("flagged") else "", "os": "",
                      "ext": len([ip for ip, _ in row.get("ips", []) if ip]), "alert": bool(row.get("flagged"))})

    def caller_rows(row):
        rows = []
        flagged_ips = {f["ip"] for f in cloud["flagged"] if f["identity"] == row.get("id")} if "type" in row else set()
        for ip, n in row.get("ips", []):
            c = next((c for c in cloud["callers"] if c["name"] == ip), {})
            bad = ip in flagged_ips or (c.get("flagged") and "type" not in row)
            den = c.get("denied", 0)
            rows.append({"ip": ip, "kind": "alert" if bad else "reached" if n > den else "blocked", "dir": "in",
                         "sessions": n, "established": max(0, n - den), "blocked": min(den, n), "ports": [],
                         "vuln_ports": [], "out_sessions": 0, "out_established": 0, "out_ports": [],
                         "connection_examples": [], "alerts": c.get("flagged", 0) if bad else 0,
                         "alerts_blocked": 0, "alerts_in": 0, "alert_examples": [],
                         "signatures": sorted({f["title"] for f in cloud["flagged"] if f["ip"] == ip})[:3],
                         "returned": False, "first": c.get("first"), "last": c.get("last")})
        return rows

    for row in idents:
        nid = row["id"]
        node(nid, nid, group.get(row["type"], "Other identities"), row)
        peers = []
        for rid, n in row.get("resources", []):
            r = known_res.get(rid)
            if not r:
                continue
            band = "High" if r["severity"] == "high" else "Medium" if r["severity"] == "medium" else "Unknown"
            peers.append({"ip": rid, "out": n, "in": 0, "out_tries": n, "in_tries": 0, "ports_out": [],
                          "ports_in": [], "connection_examples": [], "p": 0.0, "band": band,
                          "tag": "FLAGGED" if r["flagged"] else f"{n} CALL{'S' if n != 1 else ''}",
                          "why": [f"{n} call(s) by {nid}: " + ", ".join(k for k, _ in r["calls"][:4])]})
            links[tuple(sorted((nid, rid)))] = links.get(tuple(sorted((nid, rid))), 0) + n
        atk = caller_rows(row)
        for a in atk:
            e = internet.setdefault(a["ip"], {"ip": a["ip"], "kind": a["kind"], "sessions": 0, "alerts": 0,
                                              "targets": [], "in_sessions": 0, "out_sessions": 0, "out_hosts": 0,
                                              "alerts_in": 0, "dir": "in", "hosts_total": 0})
            e["sessions"] += a["sessions"]
            e["in_sessions"] += a["sessions"]
            e["alerts"] += a["alerts"]
            e["targets"].append([nid, a["kind"], a["sessions"], "in"])
            e["hosts_total"] += 1
            if a["kind"] == "alert":
                e["kind"] = "alert"
        focus[nid] = _focus(atk, peers)
    for r in resources:
        node(r["id"], r["id"], r["kind"] + "s" if not r["kind"].endswith("s") else r["kind"], r)
        peers = [{"ip": who, "out": 0, "in": n, "out_tries": 0, "in_tries": n, "ports_out": [], "ports_in": [],
                  "connection_examples": [], "p": 0.0, "band": "Unknown", "tag": f"{n} CALL{'S' if n != 1 else ''}",
                  "why": [f"{n} call(s) on {r['id']}"]} for who, n in r.get("identities", []) if who]
        focus[r["id"]] = _focus([], peers)
    # only addresses on the arc, internal callers (no flows to place them) included
    inet = sorted(internet.values(), key=lambda e: (e["kind"] != "alert", -e["hosts_total"], -e["sessions"], e["ip"]))
    subnets: dict[str, dict] = {}
    for n in nodes:
        sn = subnets.setdefault(n["subnet"], {"id": n["subnet"], "hosts": 0, "drawn": 0, "p1": 0, "likely": 0,
                                              "lead": 0, "max_score": 0, "exposed": 0, "alert_hosts": 0})
        sn["hosts"] += 1
        sn["drawn"] += 1
        sn["lead"] += n["ev"] == "lead"
        sn["exposed"] += bool(n["ext"])
        sn["alert_hosts"] += n["alert"]
    order = sorted(nodes, key=lambda n: (not n["alert"], {"High": 0, "Medium": 1}.get(n["sev"], 2), n["id"]))
    data.update({
        "nodes": order, "focus": focus,
        "links": [[a, b, w] for (a, b), w in sorted(links.items(), key=lambda kv: -kv[1])[:3000]],
        "subnets": sorted(subnets.values(), key=lambda x: x["id"]),
        "internet": [dict(e, targets=e["targets"][:12]) for e in inet[:48]], "internet_total": len(inet),
        "internet_in_total": len(inet), "internet_out_total": 0,
        "start": order[0]["id"] if order else None,
    })
    data["counts"]["hosts"] = len(nodes)


def _focus(attackers, peers) -> dict:
    return {"attackers": attackers, "attackers_total": len(attackers), "peers": peers, "peers_total": len(peers),
            "hop2": [], "probed_only": 0, "probed_blocked": 0, "probed_ranges": [], "probed_ranges_total": 0,
            "ot_events": [], "ot_events_total": 0, "findings": [], "blast": {"high": 0, "medium": 0, "low": 0}}


# ---------------------------------------------------------------- report section
def _md(v) -> str:
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def markdown_section(cloud: dict, technical: bool) -> str:
    """The "AWS account activity" section of the executive summary (short) and technical report (tables)."""
    accts = ", ".join(cloud.get("accounts") or []) or "unknown"
    w0, w1 = (cloud.get("window") or [None, None])[:2]
    L = ["## AWS account activity", "",
         f"{cloud['events']:,} AWS CloudTrail API calls were read for account(s) {accts}, "
         f"from {w0 or 'unknown'} to {w1 or 'unknown'}; {cloud['denied']:,} were denied. "
         f"{cloud['flagged_total']:,} call(s) match a built-in rule. {cloud['note']}", ""]
    counts = cloud.get("rule_counts") or {}
    if counts:
        rules = cloud["rules"]
        L += ["| Rule | Severity | ATT&CK | Times flagged |", "|---|---|---|---:|"]
        for r in sorted(counts, key=lambda r: (SEV_RANK[rules[r]["severity"]], -counts[r])):
            L.append(f"| {_md(rules[r]['title'])} | {rules[r]['severity']} | {rules[r]['technique']} | {counts[r]} |")
        L.append("")
    else:
        L += ["No call matched a built-in rule.", ""]
    outside = [c for c in cloud.get("callers", []) if c.get("flagged") and c.get("where") == "outside"]
    if outside:
        L += ["Outside addresses with flagged calls: "
              + ", ".join(f"{_md(c['ip'] or c['name'])} ({c['flagged']} flagged"
                          + (f", {c['flows_near']} flow(s) nearby" if c.get("flows_near") else "") + ")"
                          for c in outside[:8]) + ".", ""]
    if not technical:
        L += ["The technical report lists each flagged call with the identity, access key and address behind it.", ""]
        return "\n".join(L) + "\n"
    if cloud["flagged"]:
        shown = cloud["flagged"][:100]
        L += [f"### Flagged calls ({len(shown)} of {cloud['flagged_total']})" if cloud["flagged_total"] > len(shown)
              else "### Flagged calls", "",
              "| Time (UTC) | Severity | Rule | Call | Identity | Access key | From | Error | Detail |",
              "|---|---|---|---|---|---|---|---|---|"]
        for f in shown:
            L.append(f"| {_md(f['ts'])} | {f['severity']} | {_md(f['title'])} | {_md(f['event'])} | "
                     f"{_md(f['identity'])} | {_md(f['key'])} | {_md(f['ip'] or f['caller'])} | {_md(f['error'])} | "
                     f"{_md((f.get('detail') or '')[:120])} |")
        L.append("")
    if cloud.get("callers"):
        L += ["### Callers", "", "| Address or service | Where | Calls | Denied | Flagged | Identities | Flows nearby |",
              "|---|---|---:|---:|---:|---|---:|"]
        for c in cloud["callers"][:25]:
            L.append(f"| {_md(c['ip'] or c['name'])} | {c['where']} | {c['events']} | {c['denied']} | {c['flagged']} | "
                     f"{_md(', '.join(k for k, _ in c.get('identities', [])[:3]))} | {c.get('flows_near', 0)} |")
        L.append("")
    if cloud.get("identities"):
        L += ["### Identities", "", "| Identity | Type | Calls | Denied | Flagged | Addresses |",
              "|---|---|---:|---:|---:|---|"]
        for r in cloud["identities"][:25]:
            L.append(f"| {_md(r['id'])} | {_md(r['type'])} | {r['events']} | {r['denied']} | {r['flagged']} | "
                     f"{_md(', '.join(ip for ip, _ in r.get('ips', [])[:3]))} |")
        L.append("")
    return "\n".join(L) + "\n"
