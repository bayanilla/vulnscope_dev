"""F5 BIG-IP Advanced Firewall Manager (AFM) network firewall event logs.

Read from F5's "Remote High-Speed Logging with the Network Firewall" manual (BIG-IP 15.1.0, which
F5 marks as applying to 15.1.0 through 21.1.0; read 2026-12-05):

* the default storage format ("None", what a Remote Syslog publisher sends) is quoted,
  comma-separated values in this order: management_ip_address, bigip_hostname, context_type,
  context_name, src_ip, dest_ip, src_port, dest_port, vlan, protocol, route_domain, acl_rule_name,
  action, drop_reason. The time is in the syslog header in front. When a release adds columns in
  front, the reader finds the two address columns followed by two port columns instead;
* the Splunk publisher format: ``key="value"`` pairs with the same names (plus date_time and
  others), read by name.

A "Field-List" or "User-Defined" storage format has the columns the administrator chose; such a
file goes to the general reader (parsers/generic.py), which works the columns out by name.

F5 BIG-IP Telemetry Streaming (1.42.0, "Event Listener" and "Example Output" pages, read 2026-12-05)
forwards the same publisher events as one JSON object per line, tagged with
``telemetryEventCategory`` (AFM, ASM, LTM, APM, AVR). TS does not rename keys, so the names are
the publisher's: AFM ``source_ip``/``src_ip``, ``dest_ip``, ``source_port``, ``dest_port``,
``ip_protocol``, ``action``, ``date_time``; ASM ``ip_client``, ``src_port``, ``dest_ip``,
``dest_port``, ``request_status``, ``violations``, ``attack_type``, ``uri``; LTM request logging
``client_ip`` and ``server_ip`` (or a template's ``src_ip``, ``vip``, ``node``, ``node_port``);
APM ``Client_IP`` and ``Virtual_IP``. The same names also come as ``key="value"`` lines from the
Splunk publisher (ASM and DoS/bot events use ``client_ip``/``ip_client``). AVR (per-interval
statistics) and system/iHealth records are not connections and are skipped.

AFM logs a rule match, not a session's outcome, and carries no byte counts: an accepted event is
recorded as an allowed session, a drop or reject as a denied one. LTM request logs (templates of
$CLIENT_IP, $VIRTUAL_IP, $SERVER_IP, ...) are also free-form and go to the general reader.
"""
from __future__ import annotations

import csv
import json
import re

from ..schema import Flow, ParseStats, ThreatEvent, ZeekEvent
from ._util import clean_ip, clean_port, clean_proto, open_text
from .layout import stamp
from .juniper import syslog_time, unwrap

DEFAULT_ORDER = ["management_ip_address", "bigip_hostname", "context_type", "context_name", "src_ip", "dest_ip",
                 "src_port", "dest_port", "vlan", "protocol", "route_domain", "acl_rule_name", "action",
                 "drop_reason"]
CONTEXTS = ("Virtual Server", "Global", "Route Domain", "Self IP", "Management Port")
_CONTEXT = re.compile(r'"(?:' + "|".join(CONTEXTS) + r')"')
_KV = re.compile(r'([A-Za-z_][\w]*)=("(?:[^"\\]|\\.)*"|\S*)')
DENY = ("drop", "reject", "deny", "block")


TS_CATEGORIES = ("AFM", "ASM", "LTM", "APM")
_TS = re.compile(r'"telemetryEventCategory"\s*:\s*"(\w+)"')
_KV_MARKS = ("acl_rule_name=", "acl_policy_name=", "ip_client=", "bigip_mgmt_ip=", 'device_vendor="F5"')
# Source and destination names per module, first match wins.
SRC = ("src_ip", "source_ip", "ip_client", "client_ip", "Client_IP")
SRC_PORT = ("src_port", "source_port", "client_port")
DST = ("dest_ip", "dst_ip", "server_ip", "node", "vip", "Virtual_IP")
DST_PORT = ("dest_port", "dst_port", "node_port", "server_port")
TIME = ("date_time", "event_timestamp", "f5telemetry_timestamp", "timestamp", "req_start_time", "request_date_time")


def looks_like(head: str) -> bool:
    lines = [ln for ln in head.splitlines() if ln.strip()][:50]
    if not lines:
        return False
    kv = sum(1 for ln in lines if any(k in ln for k in _KV_MARKS))
    csvish = sum(1 for ln in lines if _CONTEXT.search(ln) and ln.count('","') >= 8)
    ts = sum(1 for ln in lines if (m := _TS.search(ln)) and m.group(1) in TS_CATEGORIES + ("AVR", "syslog"))
    return max(kv, csvish, ts) >= max(1, len(lines) * 0.5)


def _first(rec: dict, names) -> str:
    return next((str(rec[n]).strip() for n in names if str(rec.get(n, "")).strip()), "")


def _kv(line: str) -> dict:
    return {k: v[1:-1] if len(v) > 1 and v[0] == '"' == v[-1] else v for k, v in _KV.findall(line)}


def _csv(line: str) -> dict | None:
    start = line.find('"')
    if start < 0:
        return None
    cells = next(csv.reader([line[start:].strip()]), [])
    if len(cells) >= len(DEFAULT_ORDER) and clean_ip(cells[4]) and clean_ip(cells[5]):
        return dict(zip(DEFAULT_ORDER, cells))
    for i in range(len(cells) - 3):          # columns added in front: find src, dst, sport, dport
        if clean_ip(cells[i]) and clean_ip(cells[i + 1]) and cells[i + 2].isdigit() and cells[i + 3].isdigit():
            rec = dict(zip(DEFAULT_ORDER[4:], cells[i:]))
            rec["action"] = next((c for c in cells[i + 4:] if c.lower().startswith(("accept", "allow") + DENY)), "")
            return rec
    return None


def _record(line: str) -> dict | None:
    text = line.strip()
    if text.startswith("{"):
        try:
            rec = json.loads(text)
        except ValueError:
            return None
        return rec if isinstance(rec, dict) else None
    if any(k in line for k in _KV_MARKS) or re.search(r'\b(?:client_ip|dest_ip)="', line):
        return _kv(line)
    return _csv(line)


def _kind(rec: dict) -> str:
    cat = str(rec.get("telemetryEventCategory", "")).upper()
    if cat:
        return cat
    if "acl_rule_name" in rec or "acl_policy_name" in rec or "management_ip_address" in rec:
        return "AFM"
    if "ip_client" in rec or "violations" in rec:
        return "ASM"
    return "OTHER"


def parse(path: str, stats: ParseStats):
    with open_text(path) as fh:
        for line in fh:
            if not line.strip():
                continue
            stats.read += 1
            if '"telemetryEventCategory"' not in line:
                line = unwrap(line)
            rec = _record(line)
            if not rec:
                stats.drop("not an F5 event")
                continue
            kind = _kind(rec)
            if kind not in TS_CATEGORIES + ("OTHER",):
                stats.drop(f"F5 {kind} record (statistics, not a connection)")
                continue
            src, dst = clean_ip(_first(rec, SRC)), clean_ip(_first(rec, DST))
            if not src or not dst:
                stats.drop("missing or invalid IP")
                continue
            when = _first(rec, TIME)
            ts = (stamp(when) if when else None) or syslog_time(line)
            if ts is None:
                stats.note("some events had no time (kept, untimed)")
            sport, dport = clean_port(_first(rec, SRC_PORT)), clean_port(_first(rec, DST_PORT))
            verdict = (_first(rec, ("action", "request_status")) or "").lower()
            deny = verdict.startswith(DENY) or verdict == "blocked"
            proto = clean_proto(_first(rec, ("ip_protocol", "protocol")))
            if kind in ("ASM", "LTM", "APM") and proto not in ("tcp", "udp"):
                proto = "tcp"                   # web and access events ride on TCP
            flow = Flow(ts=ts, src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport, proto=proto,
                        action="deny" if deny else "allow", established=not deny,
                        app=_first(rec, ("context_name", "virtual_name", "virtual_server", "policy_name",
                                         "Access_Profile")),
                        src_zone=_first(rec, ("vlan",)).lower())
            yield flow
            host = _first(rec, ("http_host",))
            uri = _first(rec, ("http_url", "http_uri", "uri", "client_request_uri"))
            marks = {}
            if uri.upper() in ("N/A", "-"):
                uri = ""
            if uri:
                marks["url"] = (host + uri) if host and uri.startswith("/") else uri
            if host:
                marks["domain"] = host.split(":")[0]
            if marks:
                yield ZeekEvent(ts=ts, stream="mapped", uid="", src_ip=src, dst_ip=dst, fields=marks)
            attack = _first(rec, ("attack_type", "violations", "sig_names"))
            if kind == "ASM" and attack:
                yield ThreatEvent(ts=ts, src_ip=src, dst_ip=dst, dst_port=dport, name=f"F5 ASM: {attack}",
                                  severity=_first(rec, ("severity",)), action="block" if deny else "alert")
    if stats.read:
        stats.note("F5 logs carry no byte counts: allowed events count as sessions that went through, dropped, "
                   "rejected or blocked ones as denied")
