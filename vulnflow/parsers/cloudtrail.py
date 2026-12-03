"""AWS CloudTrail management events: who called which AWS API, from where, and whether it worked.

Inputs recognised (plain or ``.gz``):

* the files CloudTrail delivers to S3: one JSON object with a ``Records`` array;
* a JSON array of events, or one event per line (NDJSON: CloudWatch Logs exports, CloudTrail Lake
  query results, SIEM exports);
* the CloudTrail console's "Download events" CSV. Its ``CloudTrail event`` column holds the whole
  event and is used when present; otherwise the columns themselves are read.

Each event becomes one ``CloudEvent``: the time, the caller's address (``sourceIPAddress``; when AWS
itself made the call it holds a service name such as ``ec2.amazonaws.com`` or ``AWS Internal/#`` and
the address is empty), and a small set of fields the analysis needs. The rest of the event is not
kept. Nothing here contacts AWS: only local files are read.

Written against the AWS CloudTrail User Guide as read on 2026-12-03 (record contents, eventVersion
1.11; userIdentity element; log file examples): record fields, the userIdentity types (Root,
IAMUser, AssumedRole, Role, FederatedUser, Directory, AWSAccount, AWSService, IdentityCenterUser,
BuilderIdUser, SAMLUser, WebIdentityUser, Unknown), ConsoleLogin's ``responseElements.ConsoleLogin``
Success/Failure and ``additionalEventData.MFAUsed``, and the S3 file layout (gzip JSON with one
``Records`` array, in no guaranteed order).
"""
from __future__ import annotations

import csv
import json

from ..schema import CloudEvent, ParseStats
from ._util import clean_ip, open_text, parse_ts, text

# Larger than any one event (CloudTrail caps an event at 256 KB); a file that holds this much text
# without a complete event in it is not CloudTrail.
MAX_EVENT_TEXT = 8 * 1024 * 1024
CHUNK = 1 << 20
# Request and response details kept per event, as compact text. Enough for the rules and the host
# card; the full event stays in the input file.
MAX_DETAIL = 600
# request parameters and response elements worth keeping (the rest is dropped)
KEEP_REQUEST = ("userName", "roleName", "groupName", "policyArn", "policyName", "bucketName", "groupId",
                "ipPermissions", "cidrIp", "networkAclId", "ruleAction", "egress", "cidrBlock", "name",
                "trailName", "detectorId", "secretId", "accessKeyId", "instancesSet", "instanceId",
                "instanceType", "imageId", "publicAccessBlock", "PublicAccessBlockConfiguration",
                "AccessControlPolicy", "x-amz-acl", "bucketPolicy", "policy", "withDecryption",
                "keyId", "functionName", "dBInstanceIdentifier", "flowLogIds", "configurationRecorderName",
                "enable", "maxResults")
KEEP_RESPONSE = ("ConsoleLogin", "accessKey", "instancesSet", "user", "role")


def looks_like(head: str, first: str) -> bool:
    """True for CloudTrail JSON/NDJSON or the console's CSV download."""
    if '"eventSource"' in head and '"eventName"' in head and (
            '"eventTime"' in head or '"Records"' in head or '"eventVersion"' in head):
        return True
    low = first.lower()
    return "event name" in low and "event source" in low and ("event time" in low or "cloudtrail event" in low)


def _objects(fh):
    """Every JSON object in a ``{"Records": [...]}`` file, a JSON array, or NDJSON, read a piece at a
    time so a large file is never held whole."""
    dec = json.JSONDecoder()
    buf, eof = "", False

    def fill():
        nonlocal buf, eof
        chunk = fh.read(CHUNK)
        if not chunk:
            eof = True
        buf += chunk

    fill()
    start = buf.lstrip()
    if start.startswith("{") and '"Records"' not in buf[:4096] and start.split("\n", 1)[0].strip() == "{":
        # one pretty-printed event
        while not eof:
            if len(buf) > MAX_EVENT_TEXT:
                raise ValueError("a CloudTrail event larger than 8 MB: not a CloudTrail file")
            fill()
        yield buf
        return
    if start.startswith("{") and '"Records"' not in buf[:4096]:
        # NDJSON (or one event): line by line
        rest = buf
        while True:
            lines = rest.split("\n")
            rest = lines.pop()
            for line in lines:
                if line.strip():
                    yield line
            if eof:
                if rest.strip():
                    yield rest
                return
            chunk = fh.read(CHUNK)
            if not chunk:
                eof = True
            rest += chunk
    # an array: either the whole file, or the value of "Records"
    at = buf.find('"Records"') if start.startswith("{") else -1
    pos = buf.find("[", at + 9 if at >= 0 else 0)
    while pos < 0 and not eof:
        fill()
        pos = buf.find("[", at + 9 if at >= 0 else 0)
    if pos < 0:
        raise ValueError("no list of CloudTrail events found")
    buf = buf[pos + 1:]
    while True:
        i = 0
        while i < len(buf) and buf[i] in " \t\r\n,":
            i += 1
        buf = buf[i:]
        if not buf:
            if eof:
                return
            fill()
            continue
        if buf[0] == "]":
            return
        try:
            value, end = dec.raw_decode(buf)
        except json.JSONDecodeError:
            if eof:
                raise
            if len(buf) > MAX_EVENT_TEXT:
                raise ValueError("a CloudTrail event larger than 8 MB: not a CloudTrail file") from None
            fill()
            continue
        yield value
        buf = buf[end:]


def _compact(value, keys) -> str:
    """The listed keys of a request/response object, as short JSON text."""
    if not isinstance(value, dict):
        return ""
    kept = {k: value[k] for k in keys if k in value}
    if not kept:
        return ""
    s = json.dumps(kept, separators=(",", ":"), default=str, ensure_ascii=False)
    return s if len(s) <= MAX_DETAIL else s[:MAX_DETAIL - 1] + "…"


def identity(uid: dict) -> tuple[str, str, str]:
    """(identity, type, account) of a ``userIdentity``. The identity is the role or user name an
    analyst would search for: an assumed role is named by its role ARN plus the session name, since
    the role is what has the permissions and the session is who used it."""
    kind = text(uid.get("type"))
    arn = text(uid.get("arn"))
    account = text(uid.get("accountId"))
    if kind == "Root":
        return f"root ({account})" if account else "root", kind, account
    if kind == "AssumedRole":
        issuer = (uid.get("sessionContext") or {}).get("sessionIssuer") or {}
        role = text(issuer.get("userName")) or (arn.split("/")[1] if arn.count("/") >= 2 else arn)
        session = arn.rsplit("/", 1)[-1] if "/" in arn else ""
        return (f"role/{role}" + (f" ({session})" if session and session != role else "")), kind, account
    if kind == "IAMUser":
        name = text(uid.get("userName")) or arn.rsplit("/", 1)[-1]
        if name == "HIDDEN_DUE_TO_SECURITY_REASONS":       # a failed sign-in with a mistyped user name
            name = "(name hidden by AWS)"
        return f"user/{name}", kind, account
    if kind in ("AWSService", "AWSAccount"):
        return text(uid.get("invokedBy")) or text(uid.get("principalId")) or kind, kind, account
    if kind == "IdentityCenterUser":
        who = text((uid.get("onBehalfOf") or {}).get("userId")) if isinstance(uid.get("onBehalfOf"), dict) else ""
        return f"identity-center/{who or text(uid.get('principalId')) or 'user'}", kind, account
    if kind == "FederatedUser":
        return f"federated/{arn.rsplit('/', 1)[-1] if '/' in arn else text(uid.get('principalId'))}", kind, account
    return arn or text(uid.get("principalId")) or text(uid.get("userName")) or kind or "unknown", kind or "Unknown", account


def to_event(rec: dict) -> CloudEvent | None:
    """One CloudTrail record as a CloudEvent, or None when it is not one."""
    if not isinstance(rec, dict) or not rec.get("eventName") or not rec.get("eventSource"):
        return None
    uid = rec.get("userIdentity") if isinstance(rec.get("userIdentity"), dict) else {}
    who, kind, account = identity(uid)
    src = text(rec.get("sourceIPAddress"))
    ip = clean_ip(src)
    session = uid.get("sessionContext") if isinstance(uid.get("sessionContext"), dict) else {}
    attrs = session.get("attributes") if isinstance(session.get("attributes"), dict) else {}
    extra = rec.get("additionalEventData") if isinstance(rec.get("additionalEventData"), dict) else {}
    resources = []
    for r in rec.get("resources") or []:
        if isinstance(r, dict) and r.get("ARN"):
            resources.append(text(r.get("ARN"))[:200])
    fields = {
        "event_name": text(rec.get("eventName"))[:120],
        "event_source": text(rec.get("eventSource"))[:120],
        "region": text(rec.get("awsRegion"))[:40],
        "account": text(rec.get("recipientAccountId")) or account,
        "identity": who[:200], "identity_type": kind[:40],
        "arn": text(uid.get("arn"))[:300],
        "access_key": text(uid.get("accessKeyId"))[:40],
        "caller": "" if ip else src[:120],          # the AWS service that made the call, if it was one
        "user_agent": text(rec.get("userAgent"))[:300],
        "error_code": text(rec.get("errorCode"))[:120],
        "error_message": text(rec.get("errorMessage"))[:300],
        "read_only": rec.get("readOnly") if isinstance(rec.get("readOnly"), bool) else None,
        "event_id": text(rec.get("eventID"))[:64],
        "event_type": text(rec.get("eventType"))[:40],
        "category": text(rec.get("eventCategory"))[:20],
        "mfa": text(attrs.get("mfaAuthenticated") or extra.get("MFAUsed"))[:10],
        "vpc_endpoint": text(rec.get("vpcEndpointId"))[:60],
        "request": _compact(rec.get("requestParameters"), KEEP_REQUEST),
        "response": _compact(rec.get("responseElements"), KEEP_RESPONSE),
        "resources": resources[:8],
    }
    # EC2 RunInstances: which private address each new instance got (links instances to hosts)
    if fields["event_name"] == "RunInstances":
        fields["instances"] = _instances(rec.get("responseElements"))
    # an instance profile's credentials: the session name is the instance id
    sess_name = fields["arn"].rsplit("/", 1)[-1] if kind == "AssumedRole" else ""
    if sess_name.startswith("i-"):
        fields["instance"] = sess_name[:40]
    return CloudEvent(ts=parse_ts(rec.get("eventTime")), stream="cloudtrail", uid=fields["event_id"],
                      src_ip=ip, dst_ip=None, fields=fields)


def _instances(resp) -> list[list[str]]:
    out = []
    items = ((resp or {}).get("instancesSet") or {}).get("items") if isinstance(resp, dict) else None
    for it in items or []:
        if isinstance(it, dict) and it.get("instanceId"):
            out.append([text(it.get("instanceId"))[:40], clean_ip(it.get("privateIpAddress")) or ""])
    return out[:50]


# The console's "Download events" CSV: column -> CloudTrail field
CSV_COLUMNS = {"event time": "eventTime", "event name": "eventName", "event source": "eventSource",
               "aws region": "awsRegion", "source ip address": "sourceIPAddress", "error code": "errorCode",
               "aws access key": "accessKeyId", "user name": "userName", "event id": "eventID",
               "read-only": "readOnly"}


def _csv_events(fh, stats: ParseStats):
    reader = csv.reader(fh)
    header = [h.strip().lower() for h in next(reader, [])]
    full = header.index("cloudtrail event") if "cloudtrail event" in header else -1
    for row in reader:
        stats.read += 1
        rec = None
        if full >= 0 and full < len(row) and row[full].strip().startswith("{"):
            try:
                rec = json.loads(row[full])
            except ValueError:
                rec = None
        if rec is None:
            cells = dict(zip(header, row))
            rec = {CSV_COLUMNS[k]: v for k, v in cells.items() if k in CSV_COLUMNS and v}
            name = rec.pop("userName", "")
            key = rec.pop("accessKeyId", "")
            rec["userIdentity"] = {"type": "IAMUser" if name and name != "root" else "Root" if name == "root" else "",
                                   "userName": name, "accessKeyId": key}
            rec["readOnly"] = str(rec.get("readOnly", "")).lower() == "true"
        yield rec


def parse(path: str, stats: ParseStats):
    with open_text(path, newline="") as fh:
        head = fh.read(4096)
    first = next((l for l in head.splitlines() if l.strip()), "")
    with open_text(path, newline="") as fh:
        if not first.lstrip().startswith(("{", "[")):
            records = _csv_events(fh, stats)
        else:
            records = _json_events(fh, stats)
        for rec in records:
            ev = to_event(rec)
            if ev is None:
                stats.drop("not a CloudTrail event")
                continue
            if ev.ts is None:
                stats.drop("no event time")
                continue
            yield ev


def _json_events(fh, stats: ParseStats):
    for value in _objects(fh):
        stats.read += 1
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                stats.drop("line is not JSON")
                continue
        # one CloudTrail file inside an NDJSON line, as some exports write them
        if isinstance(value, dict) and isinstance(value.get("Records"), list):
            stats.read += len(value["Records"]) - 1
            yield from value["Records"]
            continue
        # CloudWatch Logs export: the event is the "message" text
        if isinstance(value, dict) and isinstance(value.get("message"), str) and "eventName" in value["message"]:
            try:
                value = json.loads(value["message"])
            except ValueError:
                stats.drop("line is not JSON")
                continue
        yield value
