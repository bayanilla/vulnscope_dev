"""Cisco Secure Firewall ASA and Threat Defense (FTD) syslog: connection and access-list messages.

Read from Cisco's syslog references (read 2026-12-05):

* "Cisco ASA Series Syslog Messages", 302003 to 342008: 302013/302015 ``Built {inbound|outbound}
  TCP|UDP connection <id> for <if>:<real addr>/<port> (<mapped>/<port>) to <if>:<real>/<port>
  (<mapped>/<port>)``; 302014/302016 ``Teardown TCP|UDP connection <id> for ... to ... duration
  h:mm:ss bytes <n> [reason]``; 302020 ``Built {in|out}bound ICMP connection for faddr ... gaddr ...
  laddr ...``. "Inbound" means the connection was started from the outside ("for") side,
  "outbound" from the inside ("to") side. Real (untranslated) addresses are used, so the inside
  server behind NAT is the one recorded.
* ASA ACL logging (106023 ``Deny <proto> src <if>:<addr>/<port> dst <if>:<addr>/<port> ... by
  access-group``, 106100 ``access-list <acl> {permitted|denied} <proto> <if>/<addr>(<port>) ->
  <if>/<addr>(<port>) hit-cnt <n>``) and 106001 ``Inbound TCP connection denied from <addr>/<port>
  to <addr>/<port>``.
* "Cisco Secure Firewall Threat Defense Syslog Messages" (updated 2026-09-22): connection events
  430002 (start) and 430003 (end) as ``Key: value`` pairs: SrcIP, DstIP, SrcPort, DstPort,
  Protocol, AccessControlRuleAction, InitiatorBytes, ResponderBytes, IngressZone, EgressZone, URL,
  DNSQuery, FirstPacketSecond. Empty fields are left out (6.3 and later). FTD also sends the ASA
  messages above with a ``%FTD-`` prefix; both are read here.

Also read (Cisco "Syslog Messages 101001 to 199027" and "302003 to 342008", updated 2026-11-26; FTD
guide "Security Event Syslog Messages", updated 2026-09-22):

* denies: 106006/106007 (inbound UDP), 106010/106014 (inbound protocol), 106012, 106015 (TCP with no
  connection: the stray packet's client is put first), 106016 (spoof), 106017 (land), 106021
  (reverse path), 106102/106103 (per-user access lists), 313004/313009 (ICMP), 710003/710005
  (traffic to the firewall itself);
* 302303/302304 (state-bypass connections), 302018 (GRE teardown), 302021 (ICMP teardown when the
  Built message is not in the file);
* 338xxx Dynamic Filter (botnet traffic filter): the connection plus an alert, and the listed domain
  as an indicator; 304001/304002 URLs as indicators;
* FTD 430001 (intrusion event) as an alert; 430004/430005 (file and malware events): FileSHA256 and
  URI as indicators, 430005 also as an alert.

Forms seen in real exports are accepted too: a logging-class tag (``%ASA-session-6-106100``),
``Probe`` connections, interface names with spaces or a context prefix, access-list user tags
after a port, ``message repeated N times: [...]``, and the raw line inside a Filebeat/Elastic Agent
JSON document (``message`` or ``event.original``). NAT slot messages (305011/305012), cluster stub
connections (302022/302023) and flow offload notices (805001/805002) repeat a connection already
logged and are skipped; VPN, login and system messages are not connections.

One session is a Built message joined to its Teardown by connection id (the Teardown carries the
bytes; ASA logs one total for both directions, recorded as bytes sent). FTD: a start event (430002)
is joined to its end event (430003) by connection id and 5-tuple; starts without an end are kept.
106100 reports a count of matching packets per interval; each message is recorded as one session.
"""
from __future__ import annotations

import re

from ..schema import Flow, ParseStats, ThreatEvent, ZeekEvent
from ._util import clean_ip, clean_port, clean_proto, count, open_text, parse_ts
from .juniper import syslog_time, unwrap

# "%ASA-6-302013:", "%ASA-session-5-106100:" (logging class tag), "%ASA-3-430005 " (no colon seen in the wild)
MSG = re.compile(r"%(?:ASA|FTD|FWSM|PIX|NGIPS)-(?:[a-z]+-)?\d-(\d{6}):?\s*(.*)")
REPEATED = re.compile(r"^message repeated \d+ times: \[\s*(.*?)\]?\s*$")
IP = r"([0-9a-fA-F.:]*[0-9a-fA-F])"
# interface:address/port. Interface names may hold spaces ("NP Identity Ifc") or a context prefix
# ("v1:outside"); the shortest name that leaves a valid address wins, so IPv6 colons stay with the address.
IFACE = r"([\w\-.:]+?(?: [\w\-.]+)*?)"
ADDR = IFACE + ":" + IP + r"/(\d+)"
ADDR_OPT = IFACE + ":" + IP + r"(?:/(\d+))?"
MAPPED = r"(?: \([^)]*\))?(?:\([^)]*\))?"
BUILT = re.compile(r"Built (inbound|outbound) (?:Probe )?(TCP|UDP|SCTP)\S* connection (\d+) for " + ADDR
                   + MAPPED + " to " + ADDR)
TEARDOWN = re.compile(r"Teardown (?:Probe )?(TCP|UDP|SCTP)\S* connection (\d+) for " + ADDR + r".*? to " + ADDR
                      + r".*?duration\s+(\d+):(\d+):(\d+) bytes (\d+)\s*(.*)")
BYPASS = re.compile(r"Built (TCP|UDP) state-bypass connection (\d+) from " + ADDR + MAPPED + " to " + ADDR)
BYPASS_END = re.compile(r"Teardown (TCP|UDP) state-bypass connection (\d+) from " + ADDR + r"\S*? to " + ADDR
                        + r".*?bytes (\d+)\s*(.*)")
GRE_BUILT = re.compile(r"Built (?:inbound|outbound) GRE connection (\d+) from " + IFACE + ":" + IP + r".*? to "
                       + IFACE + ":" + IP)
GRE_END = re.compile(r"Teardown GRE connection (\d+) from " + IFACE + ":" + IP + r".*? to " + IFACE + ":" + IP
                     + r".*?bytes (\d+)")
NAMED_IF = r"(?:[\w\-.]*[g-zG-Z_\-][\w\-.]*:)?"       # an interface name has a letter that is not hex
ICMP = re.compile(r"Built (in|out)bound ICMP connection for faddr " + NAMED_IF + IP + r"/\S+ .*?laddr "
                  + NAMED_IF + IP + "/")
ICMP_END = re.compile(r"Teardown ICMP connection for faddr " + NAMED_IF + IP + r"/\S+ .*?laddr " + NAMED_IF + IP + "/")
DENY_SRC_DST = re.compile(r"Deny (?:inbound )?(protocol \d+|\w+) src " + ADDR_OPT + r"(?:\([^)]*\))? dst " + ADDR_OPT)
ACL = re.compile(r"access-list \S+ (permitted|denied|est-allowed) (\w+)(?: for user (?:'[^']*'|\S+))? "
                 r"[\w\-. ]+?/" + IP + r"\((\d+)\)(?:\([^)]*\))* -> [\w\-. ]+?/" + IP + r"\((\d+)\)")
DENY_FROM_TO = re.compile(r"Deny inbound (TCP|UDP) (?:connection )?from " + IP + r"/(\d+) to " + IP + r"/(\d+)")
DENY_01 = re.compile(r"Inbound (TCP|UDP) connection denied from " + IP + r"/(\d+) to " + IP + r"/(\d+)")
NO_CONN = re.compile(r"Deny (TCP|UDP) \(no connection\) from " + IP + r"/(\d+) to " + IP + r"/(\d+)")
DENY_IP = re.compile(r"Deny (\w+) (?:reverse path check |IP spoof |due to Land Attack |)from \(?" + IP
                     + r"\)? to " + IP)
ICMP_DENIED = re.compile(r"Denied ICMP type=\d+, from (?:laddr )?" + IP + r" on interface .*? to " + IP)
ICMP_BAD = re.compile(r"Denied invalid ICMP code \d+, for " + ADDR + MAPPED + " to " + ADDR)
TO_DEVICE = re.compile(r"(TCP|UDP|ICMP) (?:access denied by ACL|request discarded) from " + IP + r"/(\d+) to "
                       + ADDR)
DYN_FILTER = re.compile(r"Dynamic [Ff]ilter (permitted|monitored|dropped|blocked) (?:black ?listed|grey ?listed|"
                        r"gray ?listed) (\w+) traffic from " + ADDR + MAPPED + " to " + ADDR + MAPPED
                        + r", (?:source|destination) .*?resolved from \w+ list: ([^,\s]+)")
URL_SEEN = re.compile(r"(\S+) Accessed (?:JAVA )?URL (?:\S+@)?" + IP + r":(\S+)")
URL_DENIED = re.compile(r"Access denied URL (\S+) SRC " + IP + r" DEST " + IP)
KV = re.compile(r"(\w+): ([^,]*?)(?=, \w+: |,?\s*$)")
FTD_DENY = ("block", "deny", "drop", "reset")
NOT_ESTABLISHED = ("syn timeout", "deny", "denied", "unknown", "reset-o")
# Messages that repeat a connection already logged by its Built/Teardown pair (cluster stubs, flow
# offload) or that are not about a connection at all (NAT slots, VPN, logins).
SKIP = {"302017": "GRE start (the teardown is read)", "302022": "cluster stub connection",
        "302023": "cluster stub connection", "805001": "flow offload notice", "805002": "flow offload notice",
        "305011": "NAT translation (the connection is logged separately)",
        "305012": "NAT translation (the connection is logged separately)"}
CONNECTION_IDS = ("302013", "302014", "302015", "302016", "302020", "302021", "302018", "302303", "302304", "106001", "106006",
                  "106007", "106010", "106012", "106014", "106015", "106016", "106017", "106021", "106023", "106100",
                  "106102", "106103", "313004", "313009", "710003", "710005", "304001", "304002",
                  "430001", "430002", "430003", "430004", "430005")
FILE_IDS = ("430004", "430005")


def looks_like(head: str) -> bool:
    return bool(re.search(r"%(?:ASA|FTD|FWSM|PIX|NGIPS)-(?:[a-z]+-)?\d-(?:" + "|".join(CONNECTION_IDS) + r")\b", head))


def _flow(ts, src, sport, dst, dport, proto, action="allow", established=True, b_out=0, b_in=0, app="",
          src_zone="", dst_zone=""):
    s, d = clean_ip(src), clean_ip(dst)
    if not s or not d:
        return None
    proto = str(proto or "")
    if proto.startswith("protocol "):
        proto = proto.split()[1]
    return Flow(ts=ts, src_ip=s, dst_ip=d, src_port=clean_port(sport), dst_port=clean_port(dport),
                proto=clean_proto(proto), action=action, established=established, bytes_out=b_out, bytes_in=b_in,
                app=app, src_zone=(src_zone or "").lower(), dst_zone=(dst_zone or "").lower())


def _server_side(a_port, b_port) -> bool:
    """True when the first endpoint looks like the server (the lower, well-known port)."""
    try:
        a, b = int(a_port), int(b_port)
    except (TypeError, ValueError):
        return False
    return a < b and a < 49152


def _marks(ts, flow_or_ips, fields):
    src, dst = flow_or_ips
    return ZeekEvent(ts=ts, stream="mapped", uid="", src_ip=src, dst_ip=dst, fields=fields)


def _connection(msg_id, text, ts, built, state):
    """Built/Teardown style messages. Returns a Flow, None (not in the documented form) or "held"."""
    if msg_id in ("302013", "302015"):
        b = BUILT.search(text)
        if b:
            way, proto, cid, f_if, f_ip, f_port, t_if, t_ip, t_port = b.groups()
            if cid in built:               # id reused before its teardown: keep the earlier one as open
                state["reopened"].append(built.pop(cid))
            if way == "inbound":
                built[cid] = (ts, f_ip, f_port, t_ip, t_port, proto, f_if, t_if)
            else:
                built[cid] = (ts, t_ip, t_port, f_ip, f_port, proto, t_if, f_if)
            return "held"
        return None
    if msg_id in ("302014", "302016"):
        t = TEARDOWN.search(text)
        if not t:
            return None
        proto, cid, f_if, f_ip, f_port, t_if, t_ip, t_port, _h, _m, _s, nbytes, reason = t.groups()
        state["teardowns"] += 1
        start = built.pop(cid, None)
        if start is None:          # no Built in this file: the lower port is the server
            if _server_side(f_port, t_port):
                start = (ts, t_ip, t_port, f_ip, f_port, proto, t_if, f_if)
            else:
                start = (ts, f_ip, f_port, t_ip, t_port, proto, f_if, t_if)
        b_ts, src, sport, dst, dport, proto, s_if, d_if = start
        total = count(nbytes)
        est = total > 0 and not any(w in reason.lower() for w in NOT_ESTABLISHED)
        return _flow(b_ts or ts, src, sport, dst, dport, proto, "allow", est, total, 0, src_zone=s_if, dst_zone=d_if)
    if msg_id == "302303":
        b = BYPASS.search(text)
        if b:
            proto, cid, s_if, src, sport, d_if, dst, dport = b.groups()
            built["bypass" + cid] = (ts, src, sport, dst, dport, proto, s_if, d_if)
            return "held"
        return None
    if msg_id == "302304":
        t = BYPASS_END.search(text)
        if not t:
            return None
        proto, cid, s_if, src, sport, d_if, dst, dport, nbytes, _reason = t.groups()
        state["teardowns"] += 1
        start = built.pop("bypass" + cid, None) or (ts, src, sport, dst, dport, proto, s_if, d_if)
        total = count(nbytes)
        return _flow(start[0] or ts, *start[1:6], "allow", total > 0, total, 0, src_zone=start[6], dst_zone=start[7])
    if msg_id == "302018":
        t = GRE_END.search(text)
        if not t:
            return None
        _cid, s_if, src, d_if, dst, nbytes = t.groups()
        total = count(nbytes)
        return _flow(ts, src, None, dst, None, "47", "allow", total > 0, total, 0, src_zone=s_if, dst_zone=d_if)
    if msg_id == "302020":
        c = ICMP.search(text)
        if not c:
            return None
        way, faddr, laddr = c.groups()
        state["icmp"].add((faddr, laddr))
        src, dst = (faddr, laddr) if way == "in" else (laddr, faddr)
        return _flow(ts, src, None, dst, None, "icmp")
    if msg_id == "302021":
        c = ICMP_END.search(text)
        if not c:
            return None
        faddr, laddr = c.groups()
        if (faddr, laddr) in state["icmp"]:
            return "held"          # the Built message already gave this session
        state["icmp"].add((faddr, laddr))
        return _flow(ts, laddr, None, faddr, None, "icmp")
    return None


def _deny(msg_id, text, ts):
    """Access-list hits and the deny messages: Flow or None."""
    if msg_id in ("106023", "106010", "106014"):
        d = DENY_SRC_DST.search(text)
        if d:
            proto, s_if, src, sport, d_if, dst, dport = d.groups()
            return _flow(ts, src, sport, dst, dport, proto, "deny", False, src_zone=s_if, dst_zone=d_if)
    elif msg_id in ("106100", "106102", "106103"):
        a = ACL.search(text)
        if a:
            verdict, proto, src, sport, dst, dport = a.groups()
            deny = verdict == "denied"
            return _flow(ts, src, sport, dst, dport, proto, "deny" if deny else "allow", not deny)
    elif msg_id == "106001":
        d = DENY_01.search(text)
        if d:
            proto, src, sport, dst, dport = d.groups()
            return _flow(ts, src, sport, dst, dport, proto, "deny", False)
    elif msg_id in ("106006", "106007"):
        d = DENY_FROM_TO.search(text)
        if d:
            proto, src, sport, dst, dport = d.groups()
            return _flow(ts, src, sport, dst, dport, proto, "deny", False)
    elif msg_id == "106015":
        d = NO_CONN.search(text)
        if d:                      # a stray packet of a closed session: put the client first
            proto, src, sport, dst, dport = d.groups()
            if _server_side(sport, dport):
                src, sport, dst, dport = dst, dport, src, sport
            return _flow(ts, src, sport, dst, dport, proto, "deny", False)
    elif msg_id in ("106012", "106016", "106017", "106021"):
        d = DENY_IP.search(text)
        if d:
            proto, src, dst = d.groups()
            return _flow(ts, src, None, dst, None, "other" if proto.upper() == "IP" else proto, "deny", False)
    elif msg_id == "313004":
        d = ICMP_DENIED.search(text)
        if d:
            return _flow(ts, d.group(1), None, d.group(2), None, "icmp", "deny", False)
    elif msg_id == "313009":
        d = ICMP_BAD.search(text)
        if d:
            s_if, src, _sp, d_if, dst, _dp = d.groups()
            return _flow(ts, src, None, dst, None, "icmp", "deny", False, src_zone=s_if, dst_zone=d_if)
    elif msg_id in ("710003", "710005"):
        d = TO_DEVICE.search(text)
        if d:
            proto, src, sport, d_if, dst, dport = d.groups()
            return _flow(ts, src, sport, dst, dport, proto, "deny", False, dst_zone=d_if)
    return None


def _kv_record(text):
    return {k: v.strip() for k, v in KV.findall(text)}


def parse(path: str, stats: ParseStats):
    built: dict[str, tuple] = {}            # connection id -> (ts, src, sport, dst, dport, proto, zones)
    state: dict = {"teardowns": 0, "icmp": set(), "reopened": []}
    ftd_start: dict = {}                    # connection key -> (flow, marks) until its end event
    ftd_joined = 0
    with open_text(path) as fh:
        for line in fh:
            if not line.strip():
                continue
            stats.read += 1
            line = unwrap(line)
            m = MSG.search(line)
            if not m:
                stats.drop("not a Cisco firewall message")
                continue
            msg_id, text = m.group(1), m.group(2)
            r = REPEATED.match(text)
            if r:
                text = r.group(1)
            ts = syslog_time(line)
            out: list = []
            if msg_id in ("302013", "302014", "302015", "302016", "302018", "302020", "302021", "302303", "302304"):
                flow = _connection(msg_id, text, ts, built, state)
                if flow == "held":
                    continue
            elif msg_id.startswith("338"):
                d = DYN_FILTER.search(text)
                flow = None
                if d:
                    verdict, proto, s_if, src, sport, d_if, dst, dport, entry = d.groups()
                    listed = "grey-listed" if "grey" in text.lower() or "gray" in text.lower() else "black-listed"
                    deny = verdict in ("dropped", "blocked")
                    flow = _flow(ts, src, sport, dst, dport, proto, "deny" if deny else "allow", not deny,
                                 src_zone=s_if, dst_zone=d_if)
                    if flow is not None:
                        out.append(ThreatEvent(ts=ts, src_ip=flow.src_ip, dst_ip=flow.dst_ip, dst_port=flow.dst_port,
                                               name=f"Cisco Dynamic Filter: {listed} address ({entry})",
                                               severity="", action="block" if deny else "alert"))
                        if re.search(r"[a-zA-Z]", entry) and "/" not in entry:
                            out.append(_marks(ts, (flow.src_ip, flow.dst_ip), {"domain": entry}))
            elif msg_id == "304001":
                u = URL_SEEN.search(text)
                if u:
                    who, dst, url = u.groups()
                    src = clean_ip(who.split("@")[-1])
                    if src and clean_ip(dst):
                        yield _marks(ts, (src, clean_ip(dst)), {"url": url})
                        continue
                flow = None
            elif msg_id == "304002":
                u = URL_DENIED.search(text)
                flow = None
                if u:
                    url, src, dst = u.groups()
                    flow = _flow(ts, src, None, dst, None, "tcp", "deny", False)
                    if flow is not None:
                        out.append(_marks(ts, (flow.src_ip, flow.dst_ip), {"url": url}))
            elif msg_id in ("430002", "430003"):
                rec = _kv_record(text)
                flow = None
                if "SrcIP" in rec and "DstIP" in rec:
                    when = parse_ts(rec.get("FirstPacketSecond")) or ts
                    act = rec.get("AccessControlRuleAction", "").lower()
                    deny = act.startswith(FTD_DENY)
                    b_out, b_in = count(rec.get("InitiatorBytes")), count(rec.get("ResponderBytes"))
                    flow = _flow(when, rec["SrcIP"], rec.get("SrcPort"), rec["DstIP"], rec.get("DstPort"),
                                 rec.get("Protocol"), "deny" if deny else "allow",
                                 not deny and (msg_id == "430002" or b_in > 0), b_out, b_in,
                                 app=rec.get("ApplicationProtocol", ""),
                                 src_zone=rec.get("IngressZone", ""), dst_zone=rec.get("EgressZone", ""))
                    marks = {k: rec[n] for k, n in (("url", "URL"), ("domain", "DNSQuery")) if rec.get(n)}
                    key = (rec.get("ConnectionID"), rec["SrcIP"], rec.get("SrcPort"), rec["DstIP"],
                           rec.get("DstPort"), rec.get("Protocol"))
                    if flow is not None and msg_id == "430002":
                        if key in ftd_start:
                            out_flow, out_marks = ftd_start.pop(key)
                            yield out_flow
                            if out_marks:
                                yield _marks(out_flow.ts, (out_flow.src_ip, out_flow.dst_ip), out_marks)
                        ftd_start[key] = (flow, marks)
                        continue
                    if ftd_start.pop(key, None) is not None:
                        ftd_joined += 1
                    if flow is not None and marks:
                        out.append(_marks(when, (flow.src_ip, flow.dst_ip), marks))
            elif msg_id in ("430001", "430004", "430005"):
                rec = _kv_record(text)
                src, dst = clean_ip(rec.get("SrcIP")), clean_ip(rec.get("DstIP"))
                if not (src and dst):
                    stats.drop(f"Cisco message {msg_id} not in the documented form")
                    continue
                when = parse_ts(rec.get("FirstPacketSecond")) or ts
                dport = clean_port(rec.get("DstPort"))
                if msg_id == "430001":
                    name = rec.get("Message") or "FTD intrusion event"
                    sig = ":".join(rec[k] for k in ("GID", "SID", "Revision") if rec.get(k))
                    if sig and sig not in name:
                        name = f"{name} ({sig})"
                    blocked = rec.get("InlineResult", "").lower().startswith(("block", "drop", "would block"))
                    yield ThreatEvent(ts=when, src_ip=src, dst_ip=dst, dst_port=dport, name=name,
                                      severity=rec.get("Priority", ""), action="block" if blocked else "alert")
                    continue
                fields = {}
                if rec.get("FileSHA256"):
                    fields["hash"] = rec["FileSHA256"]
                if rec.get("URI"):
                    fields["url"] = rec["URI"]
                if rec.get("FileName"):
                    fields["file"] = rec["FileName"]
                if fields:
                    yield _marks(when, (src, dst), fields)
                if msg_id == "430005":
                    blocked = "block" in rec.get("FileAction", "").lower()
                    name = rec.get("ThreatName") or rec.get("SHA_Disposition") or "malware"
                    yield ThreatEvent(ts=when, src_ip=src, dst_ip=dst, dst_port=dport,
                                      name=f"FTD malware file: {name} ({rec.get('FileName', 'file')})",
                                      severity=rec.get("ThreatScore", ""), action="block" if blocked else "alert")
                continue
            elif msg_id in SKIP:
                stats.drop(f"Cisco message {msg_id}: {SKIP[msg_id]}")
                continue
            elif msg_id.startswith("106") or msg_id in ("313004", "313009", "710003", "710005"):
                flow = _deny(msg_id, text, ts)
            else:
                stats.drop(f"Cisco message {msg_id} (not a connection message)")
                continue
            if flow is None:
                stats.drop(f"Cisco message {msg_id} not in the documented form")
                continue
            if ts is None and flow.ts is None:
                stats.note("some messages had no syslog time (kept, untimed)")
            yield flow
            yield from out
    for b_ts, src, sport, dst, dport, proto, s_if, d_if in [*state["reopened"], *built.values()]:
        flow = _flow(b_ts, src, sport, dst, dport, proto, src_zone=s_if, dst_zone=d_if)
        if flow is not None:
            yield flow
    if built or state["reopened"]:
        stats.note(f"{len(built) + len(state['reopened'])} connection(s) were built but not torn down in this "
                   "file; kept as open sessions")
    for flow, marks in ftd_start.values():
        yield flow
        if marks:
            yield _marks(flow.ts, (flow.src_ip, flow.dst_ip), marks)
    if ftd_joined:
        stats.note(f"{ftd_joined} connection-start event(s) (430002) joined to their end events (430003), which "
                   "carry the bytes")
    if state["teardowns"]:
        stats.note("ASA logs one byte total for both directions of a connection: it is shown as bytes sent")
