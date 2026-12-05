"""Working out the layout of a network log no named reader recognises.

Ported from Garita's general reader (bayanilla/garita, garita/parsers/generic.py) and adapted to
vulnScope's records. Three steps, kept apart on purpose:

``shape(path)``
    How the lines are written: one JSON object per line, ``key=value`` pairs, or a delimited table
    (with or without a header row, with title lines above it). The shape gives the layout's
    *fingerprint*: the same export from the same product gives the same fingerprint, so an approved
    mapping (vulnflow/mappings.py) is found again for every later file.

``plan(path)``
    Shape plus a *draft* mapping: which column holds which field. Fields are matched by name first
    (vendor, Elastic ECS, OCSF and Splunk CIM names, read 2026-12-05) and, for a table, by what the
    values look like for whatever is still missing (two columns of addresses, port-like columns next
    to them, a column of times). Domain, URL and hash columns are matched by name only.

``read(path, layout, stats)``
    Reads every row with a mapping (a draft the analyst approved, or a saved one) and yields Flows,
    plus an event for each row that carries a domain, URL or hash, so IOC matching sees them.

Nothing here reads a row's values into results: a draft holds column names and positions only.

Field names checked against (2026-12-05): Elastic Common Schema 9.5.0 field list
(elastic/ecs generated/csv/fields.csv: source.ip/port/bytes, destination.ip/port/bytes,
network.transport, event.action, @timestamp, url.full, dns.question.name, tls.client.server_name,
file.hash.*, observer.ingress/egress.zone); OCSF schema main (1.11.0-dev) network_endpoint
ip/port, network_traffic bytes_in/bytes_out, network_connection_info protocol_name; Splunk CIM 6.0
Network Traffic (src, dest, src_ip, dest_ip, src_port, dest_port, transport, bytes_in, bytes_out,
action, app, src_zone, dest_zone); Microsoft Sentinel ASIM Network Session schema 1.0.0 (page updated
2026-09-17: SrcIpAddr, DstIpAddr, SrcPortNumber, DstPortNumber, NetworkProtocol, DvcAction,
EventResult, SrcBytes = source to destination, DstBytes = back, NetworkApplicationProtocol, SrcZone,
DstZone, DstDomain, EventStartTime); ArcSight CEF Implementation Standard extension dictionary
(src, dst, spt, dpt, proto, act, rt, start, app, request, dhost, fileHash; "in" = bytes from source
to destination, "out" = back); IBM QRadar LEEF predefined attributes (src, dst, srcPort, dstPort,
proto, srcBytes, dstBytes, devTime, url); Microsoft Defender for Endpoint DeviceNetworkEvents
(LocalIP, LocalPort, RemoteIP, RemotePort, RemoteUrl, ActionType, InitiatingProcessSHA256; read
2026-12-03 for parsers/mde.py, which handles real MDE exports before this reader is reached).
Google SecOps UDM names could not be read from Google's pages here, so none are listed.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone

from ..schema import Flow, ParseStats, ZeekEvent
from ._util import clean_ip, clean_port, clean_proto, count, open_text, parse_ts

DOC_LIMIT = 512 * 1024 * 1024   # a whole-file JSON document is loaded at once: no bigger than this
SAMPLE = 400                     # lines read to work out a layout
MAX_COLUMNS = 200                # column names kept in a layout (and offered in the mapping form)
STREAM = "mapped"                # event stream of the indicator rows (domain / URL / hash)

# Field -> names products really use, canonical (lower case, letters and digits only). Most
# specific first: the first one present wins. vulnScope's earlier generic aliases come first so
# a file the generic reader already read keeps the same columns.
ALIASES = {
    "src_ip": ["srcip", "src", "source", "sourceip", "sa", "srcaddr", "srcaddress", "idorigh", "sourceaddress",
               "clientip", "srcendpointip", "srcipaddr", "localip", "saddr", "sip", "ipsrc", "sourceipaddress", "cip", "origh", "client"],
    "dst_ip": ["dstip", "dst", "dest", "destination", "destinationip", "da", "dstaddr", "dstaddress", "destip",
               "idresph", "destinationaddress", "virtualip", "serverip", "dstendpointip", "dstipaddr", "remoteip", "daddr", "dip", "ipdst", "destaddr",
               "destinationipaddress", "resph", "server"],
    "src_port": ["srcport", "sport", "sp", "idorigp", "sourceport", "srcendpointport", "srcportnumber", "localport", "spt", "srcpt",
                 "clientport", "origp"],
    "dst_port": ["dstport", "dport", "dp", "destport", "idrespp", "destinationport", "dstendpointport",
                 "dstportnumber", "remoteport", "virtualport", "port",
                 "dpt", "dstpt", "serverport", "respp", "serviceport"],
    "proto": ["proto", "protocol", "pr", "transport", "ipprotocol", "networktransport",
              "connectioninfoprotocolname", "l4protocol", "protocolid", "protocolname", "networkprotocol"],
    "ts": ["ts", "timestamp", "time", "start", "starttime", "eventstarttime", "tsstart", "devtime", "firstseen", "eventtime", "date",
           "flowstart", "datetime", "timegenerated", "generatetime", "generatedtime", "receivetime", "timelogged",
           "logtime", "rt", "end", "endtime"],
    "action": ["action", "disposition", "verdict", "eventaction", "act", "deviceaction", "ruleaction",
               "policyaction", "dvcaction", "decision", "eventoutcome", "eventresult", "flowstatus"],
    "bytes_out": ["bytesout", "origbytes", "outbytes", "ibyt", "bytessent", "sentbytes", "sourcebytes",
                  "trafficbytesout", "sentbyte", "srcbytes", "bytessrctodest", "bytes"],
    "bytes_in": ["bytesin", "respbytes", "inbytes", "obyt", "bytesreceived", "rcvdbytes", "destinationbytes",
                 "trafficbytesin", "receivedbytes", "rcvdbyte", "dstbytes", "bytesdesttosrc", "bytesback"],
    "app": ["app", "application", "service", "appname", "networkapplicationprotocol", "networkprotocol",
            "networkapplication"],
    "src_zone": ["srczone", "sourcezone", "fromzone", "observeringresszone", "srcintf"],
    "dst_zone": ["dstzone", "destzone", "destinationzone", "tozone", "observeregresszone", "dstintf"],
    # indicators: by name only, never guessed from values
    "domain": ["query", "qname", "dnsquery", "dnsquestionname", "domain", "destinationdomain", "dstdomain", "dhost",
               "urldomain",
               "servername", "tlsclientservername", "sni", "httphost"],
    "url": ["url", "urlfull", "urloriginal", "uri", "requesturl", "request", "httpurl", "httpuri", "fullurl", "remoteurl"],
    "hash": ["sha256", "filehashsha256", "initiatingprocesssha256", "sha1", "filehashsha1", "initiatingprocesssha1",
             "md5", "filehashmd5", "initiatingprocessmd5", "hash", "filehash"],
    # which way the connection went, where the addresses are "local" and "remote" (MDE)
    "direction": ["actiontype", "direction", "networkdirection", "connectioninfodirection"],
}
FIELDS = list(ALIASES)
INDICATORS = ("domain", "url", "hash")
# CEF (ArcSight CEF Implementation Standard, extension dictionary): "in" is bytes from source to
# destination, "out" bytes from destination to source; only meant this way inside a CEF record.
CEF_ALIASES = {"bytes_out": ["in"], "bytes_in": ["out"]}
LOCAL_REMOTE = {"localip", "remoteip"}
REQUIRED = ("src_ip", "dst_ip")
LABELS = {"src_ip": "Source address", "dst_ip": "Destination address", "src_port": "Source port",
          "dst_port": "Destination port", "proto": "Protocol", "ts": "Time", "action": "Action",
          "bytes_out": "Bytes sent", "bytes_in": "Bytes back", "app": "Application", "src_zone": "Source zone",
          "dst_zone": "Destination zone", "domain": "Domain", "url": "URL", "hash": "File hash",
          "direction": "Direction (inbound/outbound)"}
DENY = ("deny", "denied", "drop", "dropped", "reject", "rejected", "block", "blocked", "reset", "refuse",
        "discard", "failure")
ALLOW = ("allow", "accept", "permit", "pass", "success", "close", "built", "start", "end")
PROTOS = {"tcp", "udp", "icmp", "icmpv6", "sctp", "gre", "6", "17", "1", "58"}
_KV = re.compile(r'([A-Za-z_@][\w.\-@]*)=("(?:[^"\\]|\\.)*"|\S*)')
# Kibana Discover's CSV default ("Dec 5, 2025 @ 12:00:05.000", in the browser's time zone) comes first
_STAMPS = ("%b %d, %Y @ %H:%M:%S.%f", "%b %d, %Y @ %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S", "%b %d %Y %H:%M:%S",
           "%Y%m%d %H:%M:%S", "%Y%m%d%H%M%S", "%d-%b-%Y %H:%M:%S")
WELL_KNOWN_HIGH = {1433, 1521, 2049, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8000, 8080, 8443, 9200, 27017}
_EPOCH_LOW, _EPOCH_HIGH = 9.4e8, 4.2e9      # 1999 .. 2103: a number outside is not a time


def canon(name) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def stamp(value) -> datetime | None:
    """A UTC time from the formats logs really use (epoch s/ms/us/ns, ISO, vendor text), or None."""
    if value is None:
        return None
    text = str(value).strip().strip("[]")
    if not text or text == "-":
        return None
    try:
        number = float(text)
    except ValueError:
        number = None
    if number is not None:
        for scale in (1, 1e3, 1e6, 1e9):    # seconds, then milli-, micro- and nanoseconds
            if _EPOCH_LOW <= number / scale <= _EPOCH_HIGH:
                return datetime.fromtimestamp(number / scale, tz=timezone.utc)
        return None
    t = parse_ts(text)
    if t is not None:
        return t if _EPOCH_LOW <= t.timestamp() <= _EPOCH_HIGH else None
    for fmt in _STAMPS:
        for cut in (None, 20, 19, 14):
            try:
                return datetime.strptime(text[:cut], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def denied(action) -> bool:
    return str(action or "").strip().lower().startswith(DENY)


def _is_port(value) -> bool:
    text = str(value or "").strip()
    return text.isdigit() and int(text) <= 65535


def _strip(line: str) -> str:
    return line.lstrip("﻿").rstrip("\r\n")


# ---- one line as a record -------------------------------------------------------------------

def _flat(obj: dict, prefix: str = "", out: dict | None = None) -> dict:
    out = {} if out is None else out
    for k, v in obj.items():
        name = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            _flat(v, name, out)
        elif not isinstance(v, list):
            out[name] = v
    return out


def _unwrap(obj: dict) -> dict:
    """An Elasticsearch hit (elasticdump, _search, Kibana export) holds the event under ``_source``."""
    src = obj.get("_source")
    return src if isinstance(src, dict) else obj


def _json(line: str) -> dict | None:
    i = line.find("{")
    if i < 0:
        return None
    try:
        obj = json.loads(line[i:])
    except ValueError:
        return None
    return _flat(_unwrap(obj)) if isinstance(obj, dict) else None


def _doc_records(path: str) -> list[dict] | None:
    """A whole-file JSON document: an array of events, or an Elasticsearch ``_search`` response
    (``hits.hits``). Only for files up to ``DOC_LIMIT``; bigger ones should be NDJSON."""
    try:
        if os.path.getsize(path) > DOC_LIMIT:
            return None
        with open_text(path) as fh:
            doc = json.load(fh)
    except (OSError, ValueError, UnicodeError, EOFError):
        return None
    if isinstance(doc, dict):
        hits = doc.get("hits")
        doc = hits.get("hits") if isinstance(hits, dict) else None
    if not isinstance(doc, list):
        return None
    return [_flat(_unwrap(item)) for item in doc if isinstance(item, dict)]


def _kv(line: str) -> dict | None:
    pairs = _KV.findall(line)
    if len(pairs) < 4:
        return None
    rec = {k: v[1:-1] if len(v) > 1 and v[0] == '"' == v[-1] else v for k, v in pairs}
    if "date" in rec and "time" in rec and stamp(rec["time"]) is None:   # FortiGate: date=... time=...
        rec["time"] = f'{rec["date"]} {rec["time"]}'
    return rec


# ---- shape ----------------------------------------------------------------------------------

def _sample(path: str) -> list[str] | None:
    try:
        with open_text(path) as fh:
            lines = []
            for line in fh:
                line = _strip(line)
                if line.strip():
                    lines.append(line)
                if len(lines) >= SAMPLE:
                    break
    except (OSError, UnicodeError, EOFError, ValueError):
        return None
    text = "".join(lines[:50])
    if not text or sum(1 for c in text if c in "\x00�") > len(text) * 0.05:
        return None                       # binary (a PDF, an image, a Parquet file): not a text log
    return lines


def _delimiter(lines: list[str]) -> tuple[str, int] | None:
    best = None
    for d in (",", "\t", "|", ";", " "):
        counts = Counter(len(next(csv.reader([ln], delimiter=d), [])) for ln in lines)
        width, n = counts.most_common(1)[0]
        near = sum(c for w, c in counts.items() if abs(w - width) <= 3)
        if width >= 3 and near >= len(lines) * 0.6 and (best is None or n > best[2]):
            best = (d, width, n)
    return (best[0], best[1]) if best else None


def _header(rows: list[list[str]], width: int) -> int | None:
    """Index of the header row: the first with three known names, or a row of words (no address,
    not all numbers) of the table's width straight above a row with an address."""
    known = {n for names in ALIASES.values() for n in names}
    for i, cells in enumerate(rows[:40]):
        if any(clean_ip(c) for c in cells):
            return None                    # data has started: there is no header
        if sum(1 for c in cells if canon(c) in known) >= 3:
            return i
        words = [c for c in cells if c.strip()]
        if (abs(len(cells) - width) <= 1 and len(words) >= max(3, len(cells) * 0.7)
                and all(not re.fullmatch(r"[\d.:\-/ ]+", c.strip()) for c in words)
                and i + 1 < len(rows) and any(clean_ip(c) for c in rows[i + 1])):
            return i
    return None


def _fingerprint(parts: list) -> str:
    return hashlib.sha256(json.dumps(parts, ensure_ascii=True).encode()).hexdigest()[:16]


def _with_known(common: list[str], seen: Counter) -> list[str]:
    """The keys most records carry, plus any rarer key whose name is a known field (ports, URLs,
    hashes ... that only some event types fill in). The fingerprint uses the common keys only."""
    known = {a for aliases in ALIASES.values() for a in aliases} | {a for a in ALIASES}
    rare = sorted(k for k in seen if k not in common and (canon(k) in known or canon(k.rsplit(".", 1)[-1]) in known
                                                          and "." not in k))
    return (common + rare)[:MAX_COLUMNS]


def shape(path: str) -> dict | None:
    """How the file's lines are written, with its fingerprint; None when it is not a text log."""
    lines = _sample(path)
    if not lines:
        return None
    doc_like = lines[0].lstrip()[:1] in ("[", "{")
    if len(lines) < 2 and not doc_like:
        return None
    for mode, parse in (("json", _json), ("key=value", _kv)) if len(lines) >= 2 else ():
        recs = [r for r in map(parse, lines) if r]
        if len(recs) >= len(lines) * 0.6:
            seen = Counter(k for r in recs for k in r)
            common = sorted(k for k, n in seen.items() if n >= len(recs) * 0.5)[:MAX_COLUMNS]
            keys = _with_known(common, seen)
            out = {"mode": mode, "keys": keys, "fingerprint": _fingerprint([mode, [canon(k) for k in common]]),
                   "_records": recs}
            if mode == "key=value" and sum("CEF:" in ln for ln in lines) >= len(lines) * 0.5:
                out["cef"] = True
            return out
    if doc_like:                       # one JSON document: an array, or an Elasticsearch search response
        recs = _doc_records(path)
        if recs and len(recs) >= 2:
            seen = Counter(k for r in recs[:SAMPLE] for k in r)
            common = sorted(k for k, n in seen.items() if n >= min(len(recs), SAMPLE) * 0.5)[:MAX_COLUMNS]
            return {"mode": "json-doc", "keys": _with_known(common, seen),
                    "fingerprint": _fingerprint(["json-doc", [canon(k) for k in common]]), "_records": recs[:SAMPLE]}
    found = _delimiter(lines) if len(lines) >= 2 else None
    if not found:
        return None
    delim, width = found
    rows = [next(csv.reader([ln], delimiter=delim), []) for ln in lines]
    head = _header(rows, width)
    titles: list[str] = []
    if head is not None:
        titles = [c.strip()[:80] for c in rows[head]][:MAX_COLUMNS]
        width = len(rows[head])
    parts = ["table", delim, [canon(t) for t in titles] if titles else width]
    return {"mode": "table", "delimiter": delim, "width": width, "header": head is not None,
            "titles": titles, "fingerprint": _fingerprint(parts),
            "_rows": rows[head + 1:] if head is not None else rows}


def columns(layout: dict) -> list[str]:
    """The names a mapping can point at: JSON / key=value keys, or a table's columns."""
    if layout["mode"] != "table":
        return list(layout.get("keys", []))
    titles = layout.get("titles") or []
    return [titles[i] if i < len(titles) and titles[i] else f"column {i + 1}" for i in range(layout["width"])]


# ---- draft mapping --------------------------------------------------------------------------

def _by_name(names: list[str], extra: dict | None = None) -> dict[str, int]:
    """field -> position in ``names``, from the names alone; ``extra`` names are tried first."""
    by_canon: dict[str, int] = {}
    for i, n in enumerate(names):
        by_canon.setdefault(canon(n), i)
    found: dict[str, int] = {}
    for field, aliases in ALIASES.items():
        for a in (extra or {}).get(field, []) + aliases:
            if a in by_canon and by_canon[a] not in found.values():
                found[field] = by_canon[a]
                break
    return found


def _by_shape(rows: list[list[str]], width: int, index: dict[str, int]) -> None:
    """Fill in what the names did not give, from what the values look like (tables only)."""
    rows = [r for r in rows if len(r) == width][:200]
    if not rows:
        return
    named_addresses = "src_ip" in index or "dst_ip" in index

    def share(col, test):
        return sum(1 for r in rows if test(r[col])) / len(rows)
    free = [c for c in range(width) if c not in index.values()]
    ips = [c for c in free if share(c, clean_ip) >= 0.8]
    for field in ("src_ip", "dst_ip"):
        if field not in index and ips:
            index[field] = ips.pop(0)
    free = [c for c in free if c not in index.values()]
    if "ts" not in index:
        for c in free:
            if share(c, lambda v: stamp(v) is not None) >= 0.8:
                index["ts"] = c
                break
    if "proto" not in index:
        for c in free:
            if c != index.get("ts") and share(c, lambda v: str(v).strip().lower() in PROTOS) >= 0.8:
                index["proto"] = c
                break
    if "action" not in index:
        for c in free:
            if share(c, lambda v: denied(v) or str(v).strip().lower().startswith(ALLOW)) >= 0.8:
                index["action"] = c
                break
    ports = [c for c in free if c not in index.values() and share(c, _is_port) >= 0.95]
    if "dst_port" not in index and "src_ip" in index and "dst_ip" in index:
        s, d = index["src_ip"], index["dst_ip"]
        if d + 1 in ports and ("src_port" in index or s + 1 in ports):      # src, sport, dst, dport
            index.setdefault("src_port", s + 1)
            index["dst_port"] = d + 1
        else:                       # src, dst, sport, dport: the first port-like columns after the addresses
            after = [c for c in ports if c > max(s, d)]
            if "src_port" in index:
                after = [c for c in after if c != index["src_port"]]
                if after:
                    index["dst_port"] = after[0]
            elif len(after) >= 2:
                index["src_port"], index["dst_port"] = after[0], after[1]
            elif after:
                index["dst_port"] = after[0]
    if not named_addresses:
        _orient(rows, index)


def _server_side(values: list[str]) -> float:
    """How much a port column looks like the server side: few distinct ports, mostly below 1024 or
    a well-known high service port. A client's ports are ephemeral: many, high, changing."""
    ports = [int(v) for v in (str(x).strip() for x in values) if v.isdigit() and int(v) <= 65535]
    if not ports:
        return 0.0
    low = sum(1 for p in ports if p < 1024 or p in WELL_KNOWN_HIGH) / len(ports)
    repeat = 1 - len(set(ports)) / len(ports)
    return low + repeat


def _orient(rows: list[list[str]], index: dict[str, int]) -> None:
    """With the addresses taken from their values (no names), the first column is only assumed to
    be the source. When both port columns are known and the "source" port looks like a server's
    while the "destination" port looks like a client's, the two sides are swapped."""
    if not all(f in index for f in ("src_ip", "dst_ip", "src_port", "dst_port")):
        return
    src_side = _server_side([r[index["src_port"]] for r in rows])
    dst_side = _server_side([r[index["dst_port"]] for r in rows])
    if src_side > dst_side + 0.3:
        index["src_ip"], index["dst_ip"] = index["dst_ip"], index["src_ip"]
        index["src_port"], index["dst_port"] = index["dst_port"], index["src_port"]
        if "bytes_out" in index and "bytes_in" in index:
            index["bytes_out"], index["bytes_in"] = index["bytes_in"], index["bytes_out"]


def plan(path: str) -> dict | None:
    """The file's shape plus a draft mapping, or None when no source and destination address could
    be found in most sample rows. The draft is a plain dict (kept in results.json): ``fields`` maps a
    field to a column position (tables) or a key (JSON, key=value); ``guessed`` lists the fields
    taken from the values rather than the names."""
    s = shape(path)
    if s is None:
        return None
    if s["mode"] != "table":
        keys = s["keys"]
        cef = s["mode"] == "key=value" and s.get("cef")
        fields = {f: keys[i] for f, i in _by_name(keys, CEF_ALIASES if cef else None).items()}
        layout = _public(s, fields, [])
        recs = s["_records"]
    else:
        names = s["titles"] if s["header"] else []
        index = _by_name(names)
        named = set(index)
        _by_shape(s["_rows"], s["width"], index)
        if not all(f in index for f in REQUIRED):
            return None
        layout = _public(s, dict(index), sorted(set(index) - named))
        recs = [r for r in (_row(c, layout) for c in s["_rows"]) if r]
    return layout if _works(layout, recs) else None


def _public(s: dict, fields: dict, guessed: list[str]) -> dict:
    return {**{k: v for k, v in s.items() if not k.startswith("_")}, "fields": fields, "guessed": guessed}


def _works(layout: dict, recs: list[dict]) -> bool:
    if not all(f in layout["fields"] for f in REQUIRED):
        return False
    good = sum(1 for r in recs if clean_ip(_get(layout, r, "src_ip")) and clean_ip(_get(layout, r, "dst_ip")))
    return good >= max(2, len(recs) * 0.5)


def _get(layout: dict, rec: dict, field: str):
    """A field's raw value from a record: ``rec`` is keyed by field for tables, by key otherwise."""
    if layout["mode"] == "table":
        return rec.get(field)
    key = layout["fields"].get(field)
    return rec.get(key) if key is not None else None


def _shift(cells: list[str], index: dict[str, int], width: int) -> int | None:
    """A row with a field too many or too few: how far the addresses moved, if they can be found."""
    first = len(cells) - width
    for d in ([first] if first else []) + [x for x in (1, -1, 2, -2, 3, -3) if x != first]:
        s, t = index["src_ip"] + d, index["dst_ip"] + d
        if min(s, t) >= 0 and max(s, t) < len(cells) and clean_ip(cells[s]) and clean_ip(cells[t]):
            p = index.get("dst_port")
            if p is None or (0 <= p + d < len(cells) and _is_port(cells[p + d])):
                return d
    return None


def _row(cells: list[str], layout: dict, stats: ParseStats | None = None) -> dict | None:
    """A table row as {field: raw value}, realigned when a field too many or too few moved it."""
    index, d = layout["fields"], 0
    s, t = index["src_ip"], index["dst_ip"]
    if len(cells) != layout["width"] or max(s, t) >= len(cells) or not clean_ip(cells[s]) \
            or not clean_ip(cells[t]):
        if layout.get("titles") and [c.strip()[:80] for c in cells][:MAX_COLUMNS] == layout["titles"]:
            return None                    # the header again, from files joined together
        if not (max(s, t) < len(cells) and clean_ip(cells[s]) and clean_ip(cells[t])):
            found = _shift(cells, index, layout["width"])
            if found is None:
                return None
            d = found
            if stats is not None:
                stats.note("some rows had a field too many or too few and were realigned by their addresses")
    rec = {}
    for field, i in index.items():
        j = i + d
        rec[field] = cells[j] if 0 <= j < len(cells) else None
    if d and stamp(rec.get("ts")) is None and "ts" in index and index["ts"] < len(cells):
        rec["ts"] = cells[index["ts"]]     # the extra field came after the time
    return rec


# ---- reading --------------------------------------------------------------------------------

def _text(value) -> str:
    return "" if value is None else str(value).strip()


def read(path: str, layout: dict, stats: ParseStats):
    """Flows (and indicator events) from every row, read with ``layout``'s mapping."""
    fields = layout["fields"]
    table = layout["mode"] == "table"
    parse = _json if layout["mode"] == "json" else _kv
    has_back = "bytes_in" in fields
    indicators = [f for f in INDICATORS if f in fields]
    if "ts" not in fields:
        stats.note("no time column in the mapping: sessions are kept without a time")
    cols = columns(layout)
    ref = fields["src_ip"]
    src_name = cols[ref] if isinstance(ref, int) and 0 <= ref < len(cols) else str(ref)
    # MDE-style "local" and "remote" addresses: the remote side started an inbound connection
    local_remote = canon(src_name) in LOCAL_REMOTE and "direction" in fields
    with open_text(path, newline="") as fh:
        if layout["mode"] == "json-doc":
            source = _doc_records(path) or []
        else:
            source = csv.reader(fh, delimiter=layout["delimiter"]) if table else fh
        first = True
        for item in source:
            if table:
                if not item or not any(c.strip() for c in item):
                    continue
                if first:
                    item[0] = item[0].lstrip("﻿")
                    first = False
                if layout.get("titles") and [c.strip()[:80] for c in item][:MAX_COLUMNS] == layout["titles"]:
                    continue               # the header row (again)
                rec = _row(item, layout, stats)
                get = (lambda r: (lambda f: r.get(f)))(rec or {})
            else:
                if isinstance(item, dict):
                    raw = item
                elif not item.strip():
                    continue
                else:
                    raw = parse(_strip(item))
                rec = raw
                get = (lambda r: (lambda f: r.get(fields[f]) if f in fields else None))(raw or {})
            stats.read += 1
            if rec is None:
                stats.drop("row did not fit the mapping")
                continue
            src, dst = clean_ip(get("src_ip")), clean_ip(get("dst_ip"))
            if not src or not dst:
                stats.drop("missing or invalid IP")
                continue
            sport, dport = clean_port(get("src_port")), clean_port(get("dst_port"))
            b_out, b_in = count(get("bytes_out")), count(get("bytes_in"))
            if local_remote:
                way = _text(get("direction")).lower()
                if "listening" in way:
                    stats.drop("listening socket, not a connection")
                    continue
                if "inbound" in way or way == "connectionattempt":
                    src, dst, sport, dport, b_out, b_in = dst, src, dport, sport, b_in, b_out
            ts = stamp(get("ts")) if "ts" in fields else None
            if ts is not None and " @ " in _text(get("ts")):
                stats.note("times look like a Kibana CSV export, which writes them in the exporting "
                           "browser's time zone; they were read as UTC")
            if ts is None and "ts" in fields:
                stats.note("some rows had no parseable timestamp (kept, untimed)")
            action = "deny" if denied(get("action")) else "allow"
            yield Flow(
                ts=ts, src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                proto=clean_proto(get("proto")), action=action,
                established=action == "allow" and (not has_back or b_in > 0),
                bytes_out=b_out, bytes_in=b_in, app=_text(get("app")),
                src_zone=_text(get("src_zone")), dst_zone=_text(get("dst_zone")),
            )
            seen = {f: _text(get(f)) for f in indicators}
            seen = {f: v for f, v in seen.items() if v and v != "-"}
            if "url" in seen and "domain" not in seen and "/" not in seen["url"]:
                seen["domain"] = seen.pop("url")      # a bare host name (MDE RemoteUrl often is one)
            if seen:
                yield ZeekEvent(ts=ts, stream=STREAM, uid="", src_ip=src, dst_ip=dst, fields=seen)
