"""Microsoft Defender for Endpoint network telemetry: DeviceNetworkEvents and DeviceNetworkInfo.

Built to Microsoft's documented layout (read 2026-12-03):

* DeviceNetworkEvents, Defender XDR advanced hunting schema (learn.microsoft.com
  defender-xdr/advanced-hunting-devicenetworkevents-table, updated 2026-06-22), and the Microsoft
  Sentinel / Log Analytics copy of the table (azure-monitor/reference/tables/devicenetworkevents,
  updated 2026-07-27: ``TimeGenerated`` instead of ``Timestamp``, ``AdditionalFields`` dynamic);
* DeviceNetworkInfo (defender-xdr/advanced-hunting-devicenetworkinfo-table, updated 2025-06-11):
  which addresses and MACs each device's adapters had;
* the streaming API to Event Hubs or a storage account (defender-xdr/streaming-api-event-hub,
  updated 2026-08-08): ``{"records": [{"time", "tenantId", "category":
  "AdvancedHunting-<Table>", "properties": {...row...}}]}``;
* Graph ``runHuntingQuery`` results (graph/api/security-security-runhuntingquery, updated
  2026-08-18): ``{"schema": [...], "results": [...rows...]}``.

The tables page does not list ActionType values (they are only in the portal's schema reference),
so direction follows Microsoft's own Sentinel ASIM parser (ASimNetworkSessionMicrosoft365Defender,
version 0.4.1, Sep 24 2026): ConnectionSuccess, ConnectionFailed and ConnectionRequest are the
device connecting out (LocalIP -> RemoteIP); InboundConnectionAccepted and ConnectionAttempt are
the remote side connecting in (RemoteIP -> LocalIP); ConnectionFound has no direction (here: the
side on the well-known port is the server); ListeningConnectionCreated is a port opened for
listening, not a connection. ``*ConnectionInspected`` rows (Defender's built-in Zeek signals: HTTP,
DNS, TLS, SSH, ICMP...) describe a connection already logged, so they are kept as events with their
``AdditionalFields`` and not counted again as sessions.

MDE logs no byte counts, and one connection can be logged twice (a request, then its outcome), so
rows of the same connection (device, protocol, both endpoints and ports) within ``JOIN_SECONDS``
are joined into one session, keeping the most informative outcome.

Inputs recognised (``.gz`` too): CSV from the Defender portal or a Sentinel/Log Analytics export
(``TimeGenerated [UTC]`` style headers), JSON arrays of rows, NDJSON, Graph ``runHuntingQuery``
results, and Event Hub / storage export records. Rows of other tables are skipped and counted.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
from datetime import datetime, timezone

from ..schema import Flow, ParseStats, ZeekEvent
from ._util import clean_ip, clean_port, open_text, text

# ActionType -> (direction, completed). Direction "out": the device (LocalIP) is the client.
ACTIONS = {
    "connectionsuccess": ("out", True),
    "connectionfailed": ("out", False),
    "connectionrequest": ("out", True),       # ASIM counts it as a success; a later outcome row wins
    "inboundconnectionaccepted": ("in", True),
    "connectionattempt": ("in", False),
    "connectionfound": ("any", True),
    "connectionacknowledged": ("any", True),
}
# Which row of a joined connection describes it best (higher wins).
RANK = {"connectionsuccess": 5, "inboundconnectionaccepted": 5, "connectionfailed": 4,
        "connectionattempt": 3, "connectionfound": 2, "connectionacknowledged": 2, "connectionrequest": 1}
LISTEN = "listeningconnectioncreated"
JOIN_SECONDS = 120
MAX_OPEN = 250_000
# a whole-file JSON document (array, Graph results, one Event Hub message) is read in one go
MAX_JSON_BYTES = 1 << 30
EPHEMERAL = 32768

NET_EVENT_COLS = ("actiontype", "remoteip", "localip")
NET_INFO_COLS = ("ipaddresses", "networkadaptername", "macaddress")
_TS_SUFFIX = re.compile(r"\s*\[(utc|local)\]$", re.I)
_FRACTION = re.compile(r"\.(\d+)")
_TS_TEXT = ("%m/%d/%Y, %I:%M:%S.%f %p", "%m/%d/%Y, %I:%M:%S %p", "%m/%d/%Y %I:%M:%S %p",
            "%b %d, %Y %I:%M:%S %p", "%b %d, %Y %I:%M:%S.%f %p")


def looks_like(head: str, first: str) -> bool:
    """A Defender export: the DeviceNetworkEvents / DeviceNetworkInfo column names, or streaming
    records of those tables."""
    if '"AdvancedHunting-DeviceNetwork' in head or "Microsoft.Graph.Security.Hunting" in head:
        return True
    low = head[:8192].lower()
    has_events = all(c in low for c in NET_EVENT_COLS) and ("initiatingprocess" in low or "devicename" in low)
    has_info = all(c in low for c in NET_INFO_COLS) and "devicename" in low
    return has_events or has_info


def _key(name: str) -> str:
    return _TS_SUFFIX.sub("", (name or "").strip().strip('"').strip()).lower()


def _ts(value) -> datetime | None:
    if value is None or value == "":
        return None
    s = str(value).strip()
    try:
        # Defender writes 7 fractional digits ("...50.7688641Z"); Python 3.10 takes exactly 3 or 6
        s6 = _FRACTION.sub(lambda m: "." + m.group(1)[:6].ljust(6, "0"), s, count=1)
        dt = datetime.fromisoformat(s6.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in _TS_TEXT:                      # portal / Log Analytics CSV downloads, shown in UTC
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _proto(value) -> str:
    s = text(value).strip().lower()
    if s.startswith("tcp"):
        return "tcp"
    if s.startswith("udp"):
        return "udp"
    if s.startswith("icmp"):
        return "icmp"
    return "other" if s and s != "unknown" else "other"


def _json_value(value):
    """AdditionalFields and DeviceNetworkInfo's address columns: JSON in a string, or already parsed."""
    if isinstance(value, (dict, list)):
        return value
    s = text(value).strip()
    if not s or s[0] not in "[{":
        return None
    try:
        return json.loads(s)
    except ValueError:
        return None


# ------------------------------------------------------------------------------- reading rows
def _rows(path: str, stats: ParseStats):
    """(table or None, row with lower-case keys) for every row in the file."""
    with open_text(path, newline="") as fh:
        head = fh.read(4096)
        fh.seek(0)
        start = head.lstrip()[:1]
        if start not in ("{", "["):
            reader = csv.reader(fh)
            header = [_key(h) for h in next(reader, [])]
            for cells in reader:
                if not any(c.strip() for c in cells):
                    continue
                yield None, dict(zip(header, cells))
            return
        if start == "{":
            # NDJSON: every line a whole object (an Event Hub capture writes one message per line)
            first = fh.readline()
            try:
                one = json.loads(first)
            except ValueError:
                one = None
            if isinstance(one, dict) and fh.readline().strip().startswith("{"):
                fh.seek(0)
                for n, line in enumerate(fh, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        doc = json.loads(line)
                    except ValueError:
                        stats.drop("line is not valid JSON")
                        continue
                    yield from _doc(doc)
                return
            fh.seek(0)
        if os.path.getsize(path) > MAX_JSON_BYTES and not path.lower().endswith(".gz"):
            stats.note("JSON document larger than 1 GB: export it as NDJSON (one row per line) instead")
            return
        try:
            doc = json.load(fh)
        except ValueError as exc:
            stats.note(f"file is not valid JSON: {exc}")
            return
        yield from _doc(doc)


def _doc(doc):
    if isinstance(doc, list):
        for item in doc:
            yield from _doc(item)
        return
    if not isinstance(doc, dict):
        return
    low = {k.lower(): v for k, v in doc.items() if isinstance(k, str)}
    if isinstance(low.get("records"), list):                         # Event Hub / storage message
        for rec in low["records"]:
            yield from _doc(rec)
        return
    if isinstance(low.get("results"), list):                         # Graph runHuntingQuery
        for rec in low["results"]:
            yield from _doc(rec)
        return
    props = low.get("properties")
    if isinstance(props, dict):                                      # one streaming record
        cat = text(low.get("category"))
        table = cat.split("-", 1)[1] if cat.lower().startswith("advancedhunting-") else None
        row = {k.lower(): v for k, v in props.items() if isinstance(k, str)}
        row.setdefault("timestamp", low.get("time"))
        yield table, row
        return
    yield None, low


def _table(table: str | None, row: dict) -> str:
    t = (table or text(row.get("type")) or "").strip().lower()
    if t in ("devicenetworkevents", "devicenetworkinfo"):
        return t
    if all(c in row for c in NET_INFO_COLS[:2]):
        return "devicenetworkinfo"
    if "actiontype" in row and ("remoteip" in row or "localip" in row):
        return "devicenetworkevents"
    return t or "unknown"


# ------------------------------------------------------------------------------- one row
def _account(row) -> str:
    dom, name = text(row.get("initiatingprocessaccountdomain")).strip(), text(row.get("initiatingprocessaccountname")).strip()
    if name:
        return f"{dom}\\{name}" if dom else name
    return text(row.get("initiatingprocessaccountupn")).strip()


def _url_fields(url: str) -> dict:
    """RemoteUrl is usually a bare host name, sometimes a full URL: either is matched against IOCs."""
    url = url.strip()
    if not url:
        return {}
    if "/" in url or "?" in url:
        host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", url, flags=re.I).split("/", 1)[0].split("?", 1)[0]
        return {"url": url, "domain": host.rsplit(":", 1)[0] if host.count(":") == 1 else host}
    return {"domain": url}


def _fields(row: dict, action: str) -> dict:
    """What the Explorer shows and the IOC matcher reads. Field names follow the matcher's
    (domain/url/sha1/md5/sha256), so a known-bad host name or process hash is found."""
    get = lambda k: text(row.get(k)).strip()
    f = {"device": get("devicename"), "device_id": get("deviceid"), "action": action,
         "process": get("initiatingprocessfilename"), "command_line": get("initiatingprocesscommandline"),
         "folder": get("initiatingprocessfolderpath"), "pid": get("initiatingprocessid"),
         "parent": get("initiatingprocessparentfilename"), "user": _account(row),
         "integrity": get("initiatingprocessintegritylevel"),
         "sha1": get("initiatingprocesssha1"), "sha256": get("initiatingprocesssha256"),
         "md5": get("initiatingprocessmd5"),
         "rdp_from": get("initiatingprocessremotesessionip") or get("initiatingprocessremotesessiondevicename"),
         "local_ip_type": get("localiptype"), "remote_ip_type": get("remoteiptype"),
         "report_id": get("reportid")}
    f.update(_url_fields(get("remoteurl")))
    extra = _json_value(row.get("additionalfields"))
    if isinstance(extra, dict) and extra:
        f["additional"] = extra
        # the Zeek-signal keys the IOC matcher knows (host, query, server_name, uri) count too
        for k in ("host", "query", "server_name", "uri"):
            if isinstance(extra.get(k), str) and extra[k]:
                f[k] = extra[k]
    return {k: v for k, v in f.items() if v not in ("", None)}


class _Join:
    """Rows of one connection, logged within JOIN_SECONDS of each other, become one session."""

    def __init__(self):
        self.open: dict[tuple, list] = {}

    def add(self, key, ts, rank, flow, event):
        cur = self.open.get(key)
        if cur and (ts is None or cur[0] is None or abs((ts - cur[0]).total_seconds()) <= JOIN_SECONDS):
            if rank > cur[1]:
                flow.ts = min(t for t in (cur[2].ts, flow.ts) if t) if (cur[2].ts or flow.ts) else None
                cur[1], cur[2], cur[3] = rank, flow, event
            elif flow.ts and (cur[2].ts is None or flow.ts < cur[2].ts):
                cur[2].ts = flow.ts             # the session started at its first row
            return []
        out = [self._emit(key)] if cur else []
        self.open[key] = [ts, rank, flow, event]
        if len(self.open) > MAX_OPEN:
            out.append(self._emit(next(iter(self.open))))
        return out

    def _emit(self, key):
        _, _, flow, event = self.open.pop(key)
        return flow, event

    def drain(self):
        while self.open:
            yield self._emit(next(iter(self.open)))


def _server_side(lport, rport) -> str:
    """For rows with no direction: the side on the well-known (or lower) port is the server."""
    if lport is None or rport is None:
        return "remote"
    if (lport < 1024) != (rport < 1024):
        return "local" if lport < 1024 else "remote"
    if (lport >= EPHEMERAL) != (rport >= EPHEMERAL):
        return "remote" if lport >= EPHEMERAL else "local"
    return "local" if lport < rport else "remote"


def _loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _network_event(row: dict, stats: ParseStats, join: _Join):
    action_raw = text(row.get("actiontype")).strip()
    action = action_raw.lower()
    ts = _ts(row.get("timestamp") or row.get("timegenerated"))
    local, remote = clean_ip(row.get("localip")), clean_ip(row.get("remoteip"))
    lport, rport = clean_port(row.get("localport")), clean_port(row.get("remoteport"))
    proto = _proto(row.get("protocol"))
    fields = _fields(row, action_raw)
    for k, v in (("local_ip", local), ("local_port", lport), ("remote_ip", remote), ("remote_port", rport),
                 ("protocol", text(row.get("protocol")).strip())):
        if v not in (None, ""):
            fields[k] = v
    uid = f"mde:{fields.get('device_id') or fields.get('device', '')}:{fields.get('report_id', '')}"
    if action == LISTEN:
        if not local:
            stats.drop("listening port with no local address")
            return []
        return [(None, ZeekEvent(ts=ts, stream="mde_listen", uid=uid, src_ip=None, dst_ip=local, fields=fields))]
    if action.endswith("inspected"):
        # Defender's protocol signals describe a connection that has its own row: event only
        return [(None, ZeekEvent(ts=ts, stream="mde_inspected", uid=uid, src_ip=local, dst_ip=remote, fields=fields))]
    if action not in ACTIONS:
        stats.drop(f"ActionType not a connection ({action_raw or 'empty'})")
        return []
    if not local or not remote:
        stats.drop("connection with no local or remote address")
        return []
    if _loopback(local) or _loopback(remote) or fields.get("remote_ip_type") == "Loopback":
        stats.drop("loopback connection (on the device itself)")
        return []
    direction, done = ACTIONS[action]
    if direction == "any":
        direction = "in" if _server_side(lport, rport) == "local" else "out"
    if direction == "out":
        src, sport, dst, dport = local, lport, remote, rport
    else:
        src, sport, dst, dport = remote, rport, local, lport
    fields["direction"] = "outbound" if direction == "out" else "inbound"
    flow = Flow(ts=ts, src_ip=src, dst_ip=dst, dst_port=dport, proto=proto, src_port=sport,
                action="allow", established=done)
    event = ZeekEvent(ts=ts, stream="mde_network", uid=uid, src_ip=src, dst_ip=dst, fields=fields)
    key = (fields.get("device_id") or fields.get("device", ""), proto, local, lport, remote, rport)
    return join.add(key, ts, RANK.get(action, 0), flow, event)


def _addresses(value) -> list[str]:
    """DeviceNetworkInfo.IPAddresses: a JSON array of {IPAddress, SubnetPrefix, AddressType}
    objects (or plain strings)."""
    got = _json_value(value)
    out = []
    for item in got if isinstance(got, list) else []:
        if isinstance(item, dict):
            item = next((v for k, v in item.items() if k.lower() in ("ipaddress", "ip", "address")), None)
        ip = clean_ip(item)
        if ip and not _loopback(ip) and not ipaddress.ip_address(ip).is_link_local:
            out.append(ip)
    return out


def _network_info(row: dict, stats: ParseStats):
    ips = _addresses(row.get("ipaddresses"))
    if not ips:
        stats.drop("network adapter with no address")
        return []
    get = lambda k: text(row.get(k)).strip()
    fields = {k: v for k, v in {
        "device": get("devicename"), "device_id": get("deviceid"), "adapter": get("networkadaptername"),
        "mac": get("macaddress"), "adapter_type": get("networkadaptertype"),
        "status": get("networkadapterstatus"), "ips": ips,
        "gateways": _json_value(row.get("defaultgateways")) or [],
        "dns_servers": _json_value(row.get("dnsaddresses")) or [],
        "networks": _json_value(row.get("connectednetworks")) or []}.items() if v not in ("", None, [])}
    ts = _ts(row.get("timestamp") or row.get("timegenerated"))
    uid = f"mde:{fields.get('device_id') or fields.get('device', '')}:{get('reportid')}"
    return [(None, ZeekEvent(ts=ts, stream="mde_device", uid=uid, src_ip=None, dst_ip=ip, fields=fields))
            for ip in ips]


def parse(path: str, stats: ParseStats):
    """Flow records (one per connection) and ZeekEvent records (stream ``mde_network`` with the
    process, command line and account of each connection; ``mde_listen``, ``mde_inspected`` and
    ``mde_device`` for listening ports, protocol signals and adapter addresses)."""
    join = _Join()
    other = {}
    flows = 0
    for table, row in _rows(path, stats):
        stats.read += 1
        kind = _table(table, row)
        if kind == "devicenetworkevents":
            got = _network_event(row, stats, join)
        elif kind == "devicenetworkinfo":
            got = _network_info(row, stats)
        else:
            other[kind] = other.get(kind, 0) + 1
            stats.drop("row from another Defender table")
            continue
        for flow, event in got:
            if flow is not None:
                flows += 1
                yield flow
            yield event
    for flow, event in join.drain():
        flows += 1
        yield flow
        yield event
    if other:
        stats.note("rows of other tables skipped: " + ", ".join(f"{k} ({n})" for k, n in sorted(other.items())))
    if flows:
        stats.note(f"{flows} connection(s) from Defender for Endpoint (times in UTC; Defender logs no byte "
                   "counts, so sessions show 0 bytes)")
