"""Juniper SRX firewall session logs (RT_FLOW).

Read from Juniper's "Security Flow Session and Error Handling" documentation (Junos, read
2026-12-05), which gives the RT_FLOW_SESSION_CREATE, RT_FLOW_SESSION_CLOSE and
RT_FLOW_SESSION_DENY messages and their fields:

* structured-data syslog (``set security log format sd-syslog``): ``key="value"`` pairs inside
  ``[junos@2636... ]``: source-address, source-port, destination-address, destination-port,
  service-name, nat-source-address/-port, nat-destination-address/-port, protocol-id, policy-name,
  source-zone-name, destination-zone-name, session-id-32, and on CLOSE also reason,
  packets-from-client, bytes-from-client, packets-from-server, bytes-from-server, elapsed-time;
* the plain text form (default ``syslog`` format), e.g. ``session closed TCP FIN:
  10.0.0.1/52000->203.0.113.5/443 0x0 junos-https ... 6 policy trust untrust 4211 5(500) 4(3000) 2``.
  Its word order varies between Junos releases, so only the parts that can be found reliably are
  read: the first address pair, the ``packets(bytes) packets(bytes)`` counters and the protocol.
  The structured-data form is exact and preferred.

One session is one CLOSE record (it carries the bytes); a CREATE with no CLOSE in the file is kept
as a session that was still open. A DENY is a session the firewall refused. When destination NAT
was applied (nat-destination-address differs), the session is recorded to the real, translated
server, since that is the host vulnScope can tie to scan findings; the public address is kept in
a note. Times come from the syslog header (RFC 5424 ISO time, or the BSD form without a year, read
as the most recent such date).
"""
from __future__ import annotations

import re
import json
from datetime import datetime, timedelta, timezone

from ..schema import Flow, ParseStats
from ._util import clean_ip, clean_port, clean_proto, count, open_text, parse_ts

# "_LS" marks a message from a logical system; AppTrack (application tracking) sends its own session messages.
EVENT = re.compile(r"(RT_FLOW|APPTRACK)_SESSION_(CREATE|CLOSE|DENY|VOL_UPDATE|ROUTE_UPDATE)(?:_LS)?\b")
APPTRACK_RANK = {"CLOSE": 3, "VOL_UPDATE": 2, "CREATE": 1, "ROUTE_UPDATE": 1}
SD_PAIR = re.compile(r'([a-z0-9][a-z0-9\-]*)=["“”]([^"“”]*)["“”]')
PAIR = re.compile(r"(\S+?)/(\d+)-{1,2}>(\S+?)/(\d+)")
COUNTERS = re.compile(r"\b(\d+)\((\d+)\)\s+(\d+)\((\d+)\)")
ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
BSD_TIME = re.compile(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b")
YEAR_TIME = re.compile(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4})\s+(\d{2}:\d{2}:\d{2})\b")   # Cisco "logging timestamp"
PROTO_IDS = {"1", "6", "17", "47", "50", "58", "132"}


def unwrap(line: str) -> str:
    """The syslog text of a line. Filebeat/Logstash/Elastic Agent ship the raw line inside a JSON
    document (``message``, or ``event.original`` once an ingest pipeline has parsed it)."""
    if not line.lstrip().startswith("{"):
        return line
    try:
        doc = json.loads(line)
    except ValueError:
        return line
    if not isinstance(doc, dict):
        return line
    event = doc.get("event") if isinstance(doc.get("event"), dict) else {}
    for value in (doc.get("message"), event.get("original"), doc.get("event.original"), doc.get("log")):
        if isinstance(value, str) and value.strip():
            stamp = doc.get("@timestamp")
            # keep the shipper's time in front when the syslog text has none of its own
            return value if syslog_time(value) or not isinstance(stamp, str) else f"{stamp} {value}"
    return line


def looks_like(head: str) -> bool:
    return bool(EVENT.search(head))


def syslog_time(line: str, now: datetime | None = None) -> datetime | None:
    """The time in a syslog header: ISO (RFC 5424) first, else BSD ``Mmm d hh:mm:ss`` (no year: the
    latest such date not more than two days ahead of now)."""
    m = ISO_TIME.search(line[:160])
    if m:
        return parse_ts(m.group(0))
    m = YEAR_TIME.search(line[:120])
    if m:
        try:
            return datetime.strptime(" ".join(m.groups()), "%b %d %Y %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    m = BSD_TIME.search(line[:80])
    if not m:
        return None
    now = now or datetime.now(timezone.utc)
    try:
        t = datetime.strptime(f"{now.year} {m.group(1)} {m.group(2)} {m.group(3)}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    t = t.replace(tzinfo=timezone.utc)
    return t.replace(year=t.year - 1) if t - now > timedelta(days=2) else t


def _from_sd(line: str) -> dict | None:
    start = line.find("[junos@")
    if start < 0:
        return None
    end = line.find("]", start)
    pairs = dict(SD_PAIR.findall(line[start:end if end > 0 else None]))
    return pairs if "source-address" in pairs else None


def _from_text(line: str, kind: str) -> dict | None:
    m = PAIR.search(line[max(line.find("_SESSION_"), 0):])
    if not m:
        return None
    rec = {"source-address": m.group(1), "source-port": m.group(2),
           "destination-address": m.group(3), "destination-port": m.group(4)}
    rest = line[line.find(m.group(0)) + len(m.group(0)):].split()
    if rest and rest[0].startswith("0x"):
        rest = rest[1:]
    if rest:
        rec["service-name"] = rest[0]
    proto = next((w for w in rest[1:] if w in PROTO_IDS), None)
    if proto:
        rec["protocol-id"] = proto
    c = COUNTERS.search(line)
    if kind == "CLOSE" and c:
        rec.update({"packets-from-client": c.group(1), "bytes-from-client": c.group(2),
                    "packets-from-server": c.group(3), "bytes-from-server": c.group(4)})
    return rec


def _proto(rec: dict) -> str:
    p = clean_proto(rec.get("protocol-id"))
    if p in ("tcp", "udp", "icmp"):
        return p
    service = str(rec.get("service-name", "")).lower()
    return "icmp" if service.startswith("icmp") else p


def _flow(rec: dict, kind: str, ts, stats: ParseStats) -> Flow | None:
    src = clean_ip(rec.get("source-address"))
    dst = clean_ip(rec.get("destination-address"))
    if not src or not dst:
        stats.drop("missing or invalid IP")
        return None
    dport = clean_port(rec.get("destination-port"))
    real = clean_ip(rec.get("nat-destination-address"))
    if real and real != dst:
        stats.note("destination NAT: sessions are recorded to the translated (real) server address, "
                   "not the public address the client used")
        dst, dport = real, clean_port(rec.get("nat-destination-port")) or dport
    b_out, b_in = count(rec.get("bytes-from-client")), count(rec.get("bytes-from-server"))
    if kind == "DENY":
        established, action = False, "deny"
    elif kind == "CLOSE":
        action = "allow"
        packets_back = count(rec.get("packets-from-server"))
        established = b_in > 0 or packets_back > 0
    else:
        action, established = "allow", True      # created and never closed in this file: assume open
    return Flow(ts=ts, src_ip=src, dst_ip=dst, src_port=clean_port(rec.get("source-port")), dst_port=dport,
                proto=_proto(rec), action=action, established=established, bytes_out=b_out, bytes_in=b_in,
                app=str(rec.get("application") or rec.get("service-name") or "").strip(),
                src_zone=str(rec.get("source-zone-name", "")).strip().lower(),
                dst_zone=str(rec.get("destination-zone-name", "")).strip().lower())


def parse(path: str, stats: ParseStats):
    open_sessions: dict[str, Flow] = {}
    closed: set[str] = set()
    unkeyed: list[Flow] = []          # CREATEs without a session id (plain text form)
    saw_close = False
    seen: set[tuple] = set()          # (src, sport, dst, dport, proto) of every RT_FLOW session
    apptrack: dict[tuple, tuple] = {}  # the same key -> (rank, flow): AppTrack's latest word on a session
    with open_text(path) as fh:
        for line in fh:
            line = unwrap(line)
            m = EVENT.search(line)
            if not m:
                if line.strip():
                    stats.read += 1
                    stats.drop("not an RT_FLOW session message")
                continue
            stats.read += 1
            family, kind = m.group(1), m.group(2)
            if family == "RT_FLOW" and kind not in ("CREATE", "CLOSE", "DENY"):
                stats.drop(f"RT_FLOW_SESSION_{kind} (not a session start or end)")
                continue
            rec = _from_sd(line) or _from_text(line, kind)
            if rec is None:
                stats.drop("session message without addresses")
                continue
            ts = syslog_time(line)
            if ts is None:
                stats.note("some messages had no syslog time (kept, untimed)")
            flow = _flow(rec, "CREATE" if kind == "ROUTE_UPDATE" else "CLOSE" if kind == "VOL_UPDATE" else kind,
                         ts, stats)
            if flow is None:
                continue
            five = (flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.proto)
            if family == "APPTRACK":
                rank = APPTRACK_RANK[kind]
                if five not in apptrack or rank >= apptrack[five][0]:
                    if kind != "CLOSE":
                        flow.established = True     # still open when this update was sent
                    apptrack[five] = (rank, flow)
                continue
            seen.add(five)
            sid = rec.get("session-id-32") or rec.get("session-id")
            key = f"{sid}|{flow.src_ip}|{flow.src_port}|{flow.dst_ip}" if sid else ""
            if kind == "CREATE":
                if not key:
                    unkeyed.append(flow)
                elif key not in closed:
                    open_sessions[key] = flow
                continue
            if kind == "CLOSE":
                saw_close = True
                if key:
                    open_sessions.pop(key, None)
                    closed.add(key)
            yield flow
    extra = [f for five, (_r, f) in apptrack.items() if five not in seen]
    if extra:
        stats.note(f"{len(extra)} session(s) known only from AppTrack messages (no RT_FLOW session log for them)")
        yield from extra
    if apptrack and len(extra) < len(apptrack):
        stats.note(f"{len(apptrack) - len(extra)} AppTrack session(s) not counted again: the RT_FLOW session log "
                   "has them")
    if open_sessions:
        stats.note(f"{len(open_sessions)} session(s) were created but not closed in this file; "
                   "kept as open sessions without byte counts")
    yield from open_sessions.values()
    if unkeyed and not saw_close:     # only CREATEs were logged: each one is a session
        yield from unkeyed
    elif unkeyed:
        stats.note(f"{len(unkeyed)} session-create message(s) without a session id were not counted: "
                   "the file has close messages, which carry the same sessions with their bytes")
