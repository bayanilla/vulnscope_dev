"""The fallback reader: any network log no named reader recognised.

In this order:

1. a column mapping the analyst approved for this file's layout (vulnflow/mappings.py);
2. a delimited file whose header names the source and destination columns (NetFlow/nfdump CSV,
   SIEM exports, etc.), read as before, plus any domain, URL or hash column for IOC matching;
3. a mapping worked out from the file itself (parsers/layout.py: JSON lines, key=value such as
   CEF/LEEF/FortiGate, tables with odd or no headers). It is used straight away and flagged as a
   guess in the report, so the analyst can approve or correct it for later files.

A file none of these can read is counted as "unmapped columns", as before."""
from __future__ import annotations

import csv

from .. import mappings
from ..schema import Flow, ParseStats, ZeekEvent
from . import layout
from ._util import clean_ip, clean_port, clean_proto, count, norm_header, open_text, parse_ts

ALIASES = {
    "src_ip": ["src_ip", "src", "source", "source_ip", "sa", "srcaddr", "src_addr",
               "id.orig_h", "source_address", "client_ip"],
    "dst_ip": ["dst_ip", "dst", "dest", "destination", "destination_ip", "da", "dstaddr",
               "dst_addr", "dest_ip", "id.resp_h", "destination_address", "server_ip"],
    "src_port": ["src_port", "sport", "sp", "srcport", "id.orig_p", "source_port"],
    "dst_port": ["dst_port", "dport", "dp", "dstport", "dest_port", "id.resp_p",
                 "destination_port", "port"],
    "proto": ["proto", "protocol", "pr", "transport", "ip_protocol"],
    "ts": ["ts", "timestamp", "time", "start", "start_time", "_time", "ts_start",
           "first_seen", "event_time", "date"],
    "action": ["action", "disposition", "verdict"],
    "bytes_out": ["bytes_out", "orig_bytes", "out_bytes", "ibyt", "bytes_sent",
                  "sent_bytes", "bytes"],
    "bytes_in": ["bytes_in", "resp_bytes", "in_bytes", "obyt", "bytes_received", "rcvd_bytes"],
    "app": ["app", "application", "service", "app_name"],
}
DENY = ("deny", "denied", "drop", "dropped", "reject", "rejected", "block", "blocked", "reset")


def parse(path: str, stats: ParseStats):
    shape = layout.shape(path)
    saved = mappings.find(shape["fingerprint"]) if shape else None
    if saved is not None:
        lay = mappings.as_layout(saved)
        stats.layout = {"status": "approved", "mode": lay["mode"], "fingerprint": saved["fingerprint"],
                        "fields": lay["fields"], "labels": mappings.describe(lay), "mapping": saved["id"],
                        "name": saved.get("name", ""), "version": saved.get("version", 1)}
        stats.note(f"read with the approved column mapping \"{saved.get('name', '')}\" "
                   f"(version {saved.get('version', 1)})")
        yield from layout.read(path, lay, stats)
        return
    if _named(path):
        yield from _by_header(path, stats)
        return
    draft = layout.plan(path)
    if draft is not None:
        stats.layout = {"status": "guessed", **draft, "columns": layout.columns(draft),
                        "labels": mappings.describe(draft)}
        how = ("from the column names" if not draft.get("guessed")
               else "partly from what the values look like (" +
               ", ".join(layout.LABELS[f].lower() for f in draft["guessed"]) + ")")
        stats.note(f"no reader knows this layout: columns were worked out {how}. This is a guess; "
                   "check it, then approve or correct it on the results page")
        yield from layout.read(path, draft, stats)
        return
    yield from _by_header(path, stats)


def _header_index(header: list[str]) -> dict[str, int]:
    idx = {}
    for key, aliases in ALIASES.items():
        for a in aliases:
            if a in header:
                idx[key] = header.index(a)
                break
    return idx


def _named(path: str) -> bool:
    """True when the first line is a header that names the source and destination columns."""
    try:
        with open_text(path, newline="") as fh:
            first = fh.readline()
    except (OSError, UnicodeError, EOFError, ValueError):
        return False
    try:
        dialect = csv.Sniffer().sniff(first, delimiters=",\t;| ")
    except csv.Error:
        dialect = csv.excel
    header = [norm_header(h) for h in next(csv.reader([first], dialect), [])]
    idx = _header_index(header)
    return "src_ip" in idx and "dst_ip" in idx


def _by_header(path: str, stats: ParseStats):
    with open_text(path, newline="") as fh:
        sample = fh.read(8192)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample.splitlines()[0], delimiters=",\t;| ")
        except (csv.Error, IndexError):
            dialect = csv.excel
        reader = csv.reader(fh, dialect)
        header = [norm_header(h) for h in next(reader, [])]
        idx = _header_index(header)
        # domain, URL and hash columns, by name, so IOC matching sees them too
        marks = {f: i for f, i in layout._by_name(header).items()
                 if f in layout.INDICATORS and i not in idx.values()}
        if "src_ip" not in idx or "dst_ip" not in idx:
            stats.note("could not find source/destination IP columns; header was: "
                       + ", ".join(header[:15]))
            for row in reader:
                stats.read += 1
                stats.drop("unmapped columns")
            return
        for row in reader:
            if not any(c.strip() for c in row):
                continue
            stats.read += 1
            get = lambda k: row[idx[k]] if k in idx and idx[k] < len(row) else None
            src, dst = clean_ip(get("src_ip")), clean_ip(get("dst_ip"))
            if not src or not dst:
                stats.drop("missing or invalid IP")
                continue
            action = "deny" if (get("action") or "").strip().lower().startswith(DENY) else "allow"
            b_out, b_in = count(get("bytes_out")), count(get("bytes_in"))
            ts = parse_ts(get("ts"))
            if ts is None:
                stats.note("some rows had no parseable timestamp (kept, untimed)")
            yield Flow(
                ts=ts, src_ip=src, dst_ip=dst,
                src_port=clean_port(get("src_port")), dst_port=clean_port(get("dst_port")),
                proto=clean_proto(get("proto")), action=action,
                # without response bytes we can only assume allowed == established
                established=action == "allow" and ("bytes_in" not in idx or b_in > 0),
                bytes_out=b_out, bytes_in=b_in, app=(get("app") or "").strip(),
            )
            seen = {f: row[i].strip() for f, i in marks.items() if i < len(row) and row[i].strip() not in ("", "-")}
            if seen:
                yield ZeekEvent(ts=ts, stream=layout.STREAM, uid="", src_ip=src, dst_ip=dst, fields=seen)
