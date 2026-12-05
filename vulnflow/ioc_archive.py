"""Import typed IOC CSV files and retain optional source provenance."""
from __future__ import annotations

import csv
import html
import ipaddress
import json
import os
import re
import threading
from collections import Counter, defaultdict
from urllib.parse import urlsplit

from .branding import brand_html
from .errors import UserError
from .schema import ParseStats

TYPES = {"ip", "domain", "url", "hash", "cve", "package"}
KIND_COLUMNS = ("indicatorType", "type", "ioc_type")
VALUE_COLUMNS = ("indicator", "value", "ioc")
ARTICLE_COLUMNS = ("articleUrls", "sourceUrls", "source_url", "sourceUrl")


def _column(fieldnames, choices):
    names = {name.strip().lower(): name for name in fieldnames or [] if name}
    return next((names[choice.lower()] for choice in choices if choice.lower() in names), None)


def _open_text(path: str, errors: str = "strict"):
    """A text file for reading: UTF-8 (with or without a byte-order mark) or, with its mark, UTF-16.
    Bytes that aren't text stop the reading (UnicodeError) unless errors is "replace"."""
    with open(path, "rb") as fh:
        mark = fh.read(2)
    encoding = "utf-16" if mark in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return open(path, newline="", encoding=encoding, errors=errors)


def _typed(path: str) -> bool:
    """A CSV whose header names a type column and an indicator column."""
    try:
        with _open_text(path, "replace") as fh:
            header = next(csv.reader(fh), [])
            return bool(_column(header, KIND_COLUMNS) and _column(header, VALUE_COLUMNS))
    except (OSError, UnicodeError, csv.Error):
        return False


# A plain list (one indicator per line, header optional) is taken as the IOC list when it is chosen
# as one (--ioc-csv, or the IOC list under Options on the Analyze page), or when its file name has
# "ioc" in it: a list of the network's own hosts in the same folder is then not mistaken for one.
LIST_SUFFIXES = (".csv", ".txt")
_HEADER = re.compile(r"[A-Za-z][\w .-]{0,40}")


def is_list(path: str, sample: int = 50) -> bool:
    """Mostly indicators, one per line (the first line may be a header such as "ip")."""
    try:
        values = []
        for value in _list_values(path):
            values.append(value)
            if len(values) >= sample:
                break
    except (OSError, UnicodeError):
        return False
    if values and not guess_kind(values[0])[0] and _HEADER.fullmatch(values[0]):
        values = values[1:]
    return bool(values) and sum(1 for v in values if guess_kind(v)[0]) >= 0.8 * len(values)


def is_archive(path: str) -> bool:
    """An IOC list found among the input files: a CSV with type and indicator columns, or a plain
    list of indicators whose file name has "ioc" in it."""
    name = os.path.basename(path).lower()
    if name.endswith(".csv") and _typed(path):
        return True
    return "ioc" in name and name.endswith(LIST_SUFFIXES) and is_list(path)


# Indicators copied from reports are often "defanged" so they can't be clicked: 203.0.113[.]66,
# hxxp://bad[.]example. They are compared in their usual form.
_DEFANG = ((re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."), (re.compile(r"\[:\]"), ":"),
           (re.compile(r"^hxxp", re.I), "http"))
_IP_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}|\[([0-9A-Fa-f:.]+(?:%\w+)?)\](?::\d{1,5})?")


def refang(value: str) -> str:
    for rx, plain in _DEFANG:
        value = rx.sub(plain, value)
    return value


def indicator_value(kind: str, value: str) -> str:
    """The form an indicator is compared in ("" when it is not a valid one of its kind)."""
    value = value.strip()
    if kind in ("ip", "domain", "url"):
        value = refang(value)
    if kind == "ip":
        port = _IP_PORT.fullmatch(value)          # 203.0.113.66:443, [2001:db8::66]:443
        if port:
            value = port.group(1) or port.group(2)
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return ""
    if kind == "cve":
        return value.upper() if value.upper().startswith("CVE-") else ""
    if kind == "domain":
        return value.lower().rstrip(".")
    if kind in ("hash", "package"):
        return value.lower()
    return value


_HASH = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_DOMAIN = re.compile(r"(?=.{4,253}\.?$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{1,62}\.?")


def guess_kind(raw: str) -> tuple[str, str]:
    """(type, compared form) of an indicator written on its own line, or ("", "")."""
    value = refang(raw.strip())
    for kind, ok in (("ip", True), ("cve", _CVE.fullmatch(value)), ("hash", _HASH.fullmatch(value)),
                     ("url", re.match(r"https?://\S+$", value, re.I)), ("domain", _DOMAIN.fullmatch(value))):
        if ok:
            compared = indicator_value(kind, value)
            if compared:
                return kind, compared
    return "", ""


def _is_range(value: str) -> bool:
    try:
        return "/" in value and bool(ipaddress.ip_network(refang(value.strip()), strict=False))
    except ValueError:
        return False


def _list_values(path: str):
    """The first word of each line that is not empty or a comment (#, //, ;). A stray byte that
    isn't text (in a comment, say) doesn't stop the list: indicators are plain ASCII."""
    with _open_text(path, "replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith(("#", "//", ";")):
                continue
            cell = re.split(r"[,\t;|\s]", line, maxsplit=1)[0].strip().strip("\"'")
            if cell:
                yield cell


def _urls(value: str) -> list[str]:
    urls = []
    for raw in value.split(";"):
        url = raw.strip()
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme not in ("https", "http") or not parts.netloc or parts.username or parts.password:
            continue
        if url not in urls:
            urls.append(url)
    return urls


def _item(archive: dict, kind: str, value: str) -> dict:
    return archive.setdefault((kind, value), {"id": f"{kind}:{value}", "type": kind, "value": value,
                                              "articles": [], "sources": [], "first_seen": "",
                                              "last_seen": "", "disposition": ""})


def _read_list(path: str, archive: dict, stat: ParseStats) -> None:
    """One indicator per line; its type is worked out from how it is written."""
    first = True
    for value in _list_values(path):
        kind, compared = guess_kind(value)
        if not kind and first and _HEADER.fullmatch(value):
            first = False
            continue                            # a header such as "ip" or "indicator"
        first = False
        stat.read += 1
        if not kind:
            stat.drop("address range (only single addresses are matched)" if _is_range(value)
                      else "not an indicator")
            continue
        stat.kept += 1
        _item(archive, kind, compared)


def read_archives(paths: list[str]) -> tuple[dict, list[ParseStats]]:
    """The indicators in IOC lists: CSVs with type and indicator columns (and optional source
    links, first/last seen and disposition), or plain lists with one indicator per line."""
    archive: dict[tuple[str, str], dict] = {}
    stats = []
    for path in paths:
        stat = ParseStats(file=path.rsplit("/", 1)[-1], fmt="ioc_csv")
        if not _typed(path):
            stat.fmt = "ioc_list"
            _read_list(path, archive, stat)
            if not stat.kept:
                raise UserError(f"No indicators found in {os.path.basename(path)}: an IOC list is a CSV with "
                                "type and indicator columns, or one IP address (or domain, URL, hash, CVE) per line.")
            stats.append(stat)
            continue
        with _open_text(path) as fh:          # strict: a broken file is refused, not half read
            reader = csv.DictReader(fh)
            kind_column = _column(reader.fieldnames, KIND_COLUMNS)
            value_column = _column(reader.fieldnames, VALUE_COLUMNS)
            article_column = _column(reader.fieldnames, ARTICLE_COLUMNS)
            for row in reader:
                stat.read += 1
                kind = (row.get(kind_column) or "").strip().lower()
                value = indicator_value(kind, row.get(value_column) or "") if kind in TYPES else ""
                links = _urls(row.get(article_column) or "") if article_column else []
                if not value:
                    stat.drop("missing or invalid indicator")
                    continue
                stat.kept += 1
                item = _item(archive, kind, value)
                for link in links:
                    if link not in item["articles"]:
                        item["articles"].append(link)
                for source in (row.get("sources") or "").split(";"):
                    source = source.strip()
                    if source and source not in item["sources"]:
                        item["sources"].append(source)
                first, last = (row.get("firstSeenAt") or ""), (row.get("lastSeenAt") or "")
                if first and (not item["first_seen"] or first < item["first_seen"]):
                    item["first_seen"] = first
                if last and last > item["last_seen"]:
                    item["last_seen"] = last
                item["disposition"] = item["disposition"] or (row.get("disposition") or "")
        stats.append(stat)
    return archive, stats


# Zeek fields whose values are compared with each indicator type (by the field name's last part,
# so "dns.query" and "tls.client.server_name" count too).
FIELD_TYPES = {
    "domain": {"query", "domain", "hostname", "host", "server_name", "dns_name"},
    "url": {"url", "uri"},
    "hash": {"hash", "md5", "sha1", "sha256"},
    "package": {"package", "package_name"},
}
FIELD_KINDS = {name: kind for kind, names in FIELD_TYPES.items() for name in names}


class Matcher:
    """Exact matches of an IOC archive, fed one observation at a time.

    The analysis feeds it a run's own data (``match_archive``); Compare reports feeds it the
    normalized data saved with a finished report (compare.py), so both find the same things."""

    def __init__(self, archive: dict, scanned: set[str]):
        self.archive = archive
        self.scanned = scanned          # related hosts are only ever these (scanned or observed hosts)
        self.seen: dict[tuple[str, str], dict] = {}

    def _record(self, key, hosts, label, n=1, also=lambda host: False):
        """``also``: hosts that count as related even when not scanned or observed (internal
        addresses written next to a listed one in a file no reader understood)."""
        if key not in self.archive:
            return
        row = self.seen.setdefault(key, {**self.archive[key], "hosts": set(), "observed": defaultdict(int)})
        row["hosts"].update(h for h in hosts if h in self.scanned or also(h))
        row["observed"][label] += n

    def flow(self, src: str, dst: str, n: int = 1, label: str = "network session"):
        """``n`` sessions (or IPS/IDS alerts, with that label) between two addresses."""
        for value, other in ((src, dst), (dst, src)):
            key = ("ip", indicator_value("ip", value))
            if key in self.archive:
                self._record(key, (value, other), label, n)

    def finding(self, host: str, cves):
        for cve in cves:
            self._record(("cve", indicator_value("cve", cve)), (host,), "scan finding")

    def event(self, stream: str, src: str, dst: str, fields: dict):
        """A Zeek event: its domain, URL, hash and package fields."""
        for field, raw in fields.items():
            kind = FIELD_KINDS.get(field.lower().rsplit(".", 1)[-1])
            if kind is None:
                continue
            for value in (raw if isinstance(raw, list) else [raw]):
                if isinstance(value, str):
                    self._record((kind, indicator_value(kind, value)), (src, dst), f"{stream} event")

    def matches(self) -> list[dict]:
        return [{**row, "hosts": sorted(row["hosts"]),
                 "observed": dict(sorted(row["observed"].items()))}
                for _, row in sorted(self.seen.items())]


# Anything that looks like an address in a file's text. IPv4 is checked with the octets' leading
# zeros dropped (010.0.0.1 is 10.0.0.1); an IPv6 candidate is checked only when the list has IPv6
# entries. Inside binary files the same is looked for in UTF-16 text (a zero byte after each letter).
# Each pattern starts with a plain character class (its "not part of a longer number" check comes
# after the first character), which lets the regex engine skip quickly to candidates.
_IPV4 = re.compile(rb"\d(?<![\d.]\d)\d{0,2}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?!\d|\.\d)")
_IPV6 = re.compile(rb"(?:[0-9A-Fa-f](?<![0-9A-Za-z:].)[0-9A-Fa-f]{0,3}:|:(?<![0-9A-Za-z:].))(?:[0-9A-Fa-f]{0,4}:){1,6}"
                   rb"[0-9A-Fa-f]{0,4}(?:%\w+)?(?![0-9A-Za-z:])")
_IPV4_WIDE = re.compile(rb"[0-9]\x00(?<![0-9.]\x00[0-9]\x00)(?:[0-9]\x00){0,2}(?:\.\x00(?:[0-9]\x00){1,3}){3}"
                        rb"(?![0-9]\x00|\.\x00[0-9]\x00)")
_WIDE_RUN = re.compile(rb"(?:[\t\x20-\x7e]\x00){4,}")
_ZERO_LED = re.compile(rb"^(?:\d+\.)*0\d[\d.]*$", re.M)     # an IPv4 token with leading zeros in an octet
_RUNS = bytes(b if b == 9 or 32 <= b < 127 else 10 for b in range(256))   # text bytes kept, others end a run
SWEEP_LINE = 1 << 20                     # longest line kept for related hosts (longer ones are cut)
SWEEP_LINES = 200_000                    # hit lines looked at for related hosts, per piece of a file


def _ipv4(token: bytes) -> str:
    parts = token.split(b".")
    if any(len(p) > 3 or int(p) > 255 for p in parts):
        return ""
    return ".".join(str(int(p)) for p in parts)


def _ipv6(token: bytes) -> str:
    try:
        return str(ipaddress.IPv6Address(token.split(b"%")[0].decode()))
    except ValueError:
        return ""


def _canon(token: bytes) -> str:
    token = token.replace(b"\x00", b"")
    return _ipv6(token) if b":" in token else _ipv4(token)


def _line_hits(line: bytes, v4: set, v6: set) -> tuple[set, set]:
    """(listed addresses on the line, every address on the line), in their compared form."""
    found = set()
    if v4 and b"." in line:
        found.update(a for a in map(_ipv4, _IPV4.findall(line)) if a)
    if v6 and b":" in line:
        found.update(a for a in map(_ipv6, _IPV6.findall(line)) if a)
    return found & (v4 | v6), found


# -- read by DuckDB: plain and UTF-16 text files (also gzip-compressed) and Parquet files, in place --

_V4 = r"[0-9]+(?:\.[0-9]+){3,}"
_V6 = r"[0-9a-f]*:[0-9a-f:]+"
_NO_ZEROS = (r"CASE WHEN contains(v, ':') OR NOT (v LIKE '0%' OR contains(v, '.0')) THEN v "
             r"ELSE regexp_replace(v, '(^|\.)0+([0-9])', '\1\2', 'g') END")


def _duck_source(piece) -> str:
    if piece.parquet:
        return "(SELECT CAST(t AS VARCHAR) AS line FROM read_parquet($p) t)"
    return ("read_csv($p, columns={'line': 'VARCHAR'}, delim=chr(30), quote='', escape='', header=false, "
            f"auto_detect=false, strict_mode=false, null_padding=true, encoding='{piece.encoding}', "
            f"compression='{piece.compression}')")


def _duck_sweep(piece, v4: set, v6: set, time_limit: float | None = None) -> tuple[int, list[bytes], dict]:
    """DuckDB reads the file on all cores: first which listed addresses occur at all (and how often),
    then only the lines holding one of those, for Python to read. Returns (lines read, hit lines,
    {address: occurrences}). Past ``time_limit`` seconds the query is stopped (a file that keeps
    expanding is then read by the Python path, which counts what it decompresses)."""
    import duckdb
    src, path = _duck_source(piece), piece.disk
    forms: dict[str, str] = {}
    rx = _V4 + ("|" + _V6 if v6 else "")
    text = "lower(line)" if v6 else "line"
    con = duckdb.connect()
    timer = threading.Timer(time_limit, con.interrupt) if time_limit else None
    try:
        con.execute("SET memory_limit = '1GB'")
        if timer:
            timer.start()
        if v6:      # IPv6 is written many ways: every distinct IPv6-looking token is checked in Python
            for (token,) in con.execute(f"SELECT DISTINCT unnest(regexp_extract_all(lower(line), $rx)) FROM {src}",
                                        {"p": path, "rx": _V6}).fetchall():
                canon = _ipv6(token.encode())
                if canon in v6:
                    forms[token] = canon
        con.execute("CREATE TEMP TABLE ioc AS SELECT unnest($forms) AS v", {"forms": sorted(v4 | set(forms)) or [""]})
        total, = con.execute(f"SELECT count(*) FROM {src}", {"p": path}).fetchone()
        seen = con.execute(f"SELECT v, count(*) FROM (SELECT v, {_NO_ZEROS} AS n FROM "
                           f"(SELECT unnest(regexp_extract_all({text}, $rx)) AS v FROM {src})) "
                           "SEMI JOIN ioc ON n = ioc.v GROUP BY v", {"p": path, "rx": rx}).fetchall()
        if not seen:
            return total, [], {}
        alt = "(?i)(?:^|[^0-9a-f.:])(?:" + "|".join(re.escape(v) for v, _ in seen) + ")(?:$|[^0-9a-f:.]|\\.[^0-9]|\\.$)"
        rows = con.execute(f"SELECT line FROM {src} WHERE regexp_matches(line, $alt) LIMIT {SWEEP_LINES}",
                           {"p": path, "alt": alt}).fetchall()
    finally:
        if timer:
            timer.cancel()
        con.close()
    counts: dict = defaultdict(int)
    for v, n in seen:
        counts[forms.get(v) or _ipv4(v.encode())] += n
    return total, [r[0].encode("utf-8", "replace")[:SWEEP_LINE] for r in rows if r[0]], counts


# -- read here: everything else (inside archives, compressed, decoded, or the text in binary files) --

class _Scan:
    """What the sweep found in one piece so far (kept when reading stops part way)."""

    def __init__(self, v4: set, v6: set):
        self.v4, self.v6 = v4, v6
        self.v4b = {v.encode() for v in v4}
        self.units = 0
        self.lines: list[bytes] = []
        self.counts: dict = defaultdict(int)
        self.cache: dict = {}

    def listed(self, tokens: list[bytes], plain_v4: bool) -> dict:
        """{token as written: compared form} for the tokens that are listed addresses."""
        distinct = set(tokens)
        if plain_v4:        # most are written as compared: only leading zeros need a closer look
            hits = {t: t.decode() for t in distinct & self.v4b}
            for t in _ZERO_LED.findall(b"\n".join(distinct)):
                canon = _ipv4(t)
                if canon in self.v4:
                    hits[t] = canon
            return hits
        hits = {}
        for t in distinct:
            canon = self.cache.get(t)
            if canon is None:
                canon = _canon(t)
                if len(self.cache) < 1_000_000:
                    self.cache[t] = canon
            if canon and (canon in self.v4 or canon in self.v6):
                hits[t] = canon
        return hits


def _text_bounds(buf: bytes, start: int, end: int) -> tuple[int, int]:
    s = buf.rfind(b"\n", 0, start) + 1
    e = buf.find(b"\n", end)
    return s, (len(buf) if e < 0 else e)


def _tokens(buf: bytes, rx, scan: _Scan, bounds, plain_v4: bool = False, wide: bool = False) -> None:
    """Count the listed addresses ``rx`` finds in ``buf``; keep the lines (``bounds``) they are on."""
    tokens = rx.findall(buf)
    if not tokens:
        return
    hits = scan.listed(tokens, plain_v4)
    if not hits:
        return
    if len(hits) <= 20:
        for token, canon in hits.items():
            scan.counts[canon] += tokens.count(token)
    else:
        for token, n in Counter(tokens).items():
            if token in hits:
                scan.counts[hits[token]] += n
    room = SWEEP_LINES - len(scan.lines)
    if room <= 0:
        return
    finder = rx if len(hits) > 40 else re.compile(b"|".join(re.escape(t) for t in sorted(hits, key=len, reverse=True)))
    spans: dict[int, int] = {}
    for m in finder.finditer(buf):
        if m.group() in hits:
            s, e = bounds(buf, m.start(), m.end())
            spans.setdefault(s, e)
    for s in sorted(spans)[:room]:
        line = buf[s:spans[s]]
        scan.lines.append((line.replace(b"\x00", b"") if wide else line)[:SWEEP_LINE])


def _scan_text(buf: bytes, scan: _Scan) -> None:
    if scan.v4 and b"." in buf:
        _tokens(buf, _IPV4, scan, _text_bounds, plain_v4=True)
    if scan.v6 and b":" in buf:
        _tokens(buf, _IPV6, scan, _text_bounds)


def _scan_binary(buf: bytes, scan: _Scan) -> None:
    """Addresses written as text anywhere in raw bytes: a "line" is the run of printable characters
    around one (plain, or UTF-16 with a zero byte after each character)."""
    runs = None

    def run_bounds(b, start, end):
        nonlocal runs
        if runs is None:
            runs = buf.translate(_RUNS)
        return _text_bounds(runs, start, end)

    def wide_bounds(b, start, end):
        for r in _WIDE_RUN.finditer(b, max(0, start - 2048), min(len(b), end + 2048)):
            if r.start() <= start < r.end():
                return r.span()
        return start, end

    if scan.v4:
        _tokens(buf, _IPV4, scan, run_bounds, plain_v4=True)
        if b"\x00" in buf:
            _tokens(buf, _IPV4_WIDE, scan, wide_bounds, wide=True)
    if scan.v6:
        _tokens(buf, _IPV6, scan, run_bounds)
        wide = [r.replace(b"\x00", b"") for r in _WIDE_RUN.findall(buf) if b":\x00" in r]
        if wide:
            v4, scan.v4 = scan.v4, set()
            try:
                _scan_text(b"\n".join(wide), scan)
            finally:
                scan.v4 = v4


def _py_sweep(piece, scan: _Scan) -> None:
    last = b""
    for block in piece.blocks:
        if piece.binary:
            scan.units += len(block)
            _scan_binary(block, scan)
        else:
            scan.units += block.count(b"\n")
            last = block
            _scan_text(block, scan)
    if last and not last.endswith(b"\n"):
        scan.units += 1


def _record_piece(m: "Matcher", piece, total: int, lines: list[bytes], counts: dict, v4: set, v6: set,
                  internal, entry: dict) -> None:
    label = f"{piece.unit}(s) in {piece.name}"
    hits = 0
    lines_per: dict = defaultdict(int)
    for line in lines:
        bad, found = _line_hits(line, v4, v6)
        if not bad:
            continue
        hits += 1
        for value in bad:
            lines_per[value] += 1
            m._record(("ip", value), found - {value}, label, 1, also=internal)
    if len(lines) >= SWEEP_LINES:       # more lines than were looked at: count the rest as well
        for value, n in counts.items():
            if n > lines_per.get(value, 0):
                m._record(("ip", value), (), label, n - lines_per.get(value, 0))
        entry["note"] = f"related hosts taken from the first {SWEEP_LINES:,} matching {piece.unit}s"
    entry["bytes" if piece.binary else "lines"] = total
    entry["hits"] = hits


def _why(exc: BaseException) -> str:
    text = str(exc).strip() or type(exc).__name__
    return text if len(text) <= 160 else text[:157] + "..."


def _sweep_piece(m: "Matcher", piece, v4: set, v6: set, internal, entry: dict, budget) -> bool:
    """Read one piece and record its hits. True when the rest of the file is not to be read."""
    from . import anyfile
    if piece.disk:
        limit = 30 + budget.limit / (20 << 20) if piece.compression != "none" else None
        try:
            total, lines, counts = _duck_sweep(piece, v4, v6, limit)
            _record_piece(m, piece, total, lines, counts, v4, v6, internal, entry)
            return False
        except Exception:               # DuckDB could not read it (or took too long): read it here
            piece = anyfile.fallback(piece, budget)
            if piece.binary:
                entry["unit"] = piece.unit
    got = _Scan(v4, v6)
    stop = False
    try:
        _py_sweep(piece, got)
    except anyfile.TooBig as exc:
        entry["skipped"] = f"stopped early: {exc}"
        stop = True
    except Exception as exc:            # a damaged or truncated file: keep what was read
        entry["skipped"] = f"stopped early: {_why(exc)}"
    _record_piece(m, piece, got.units, got.lines, got.counts, v4, v6, internal, entry)
    return stop


def sweep_files(m: "Matcher", paths: list[str], internal=lambda host: False) -> list[dict]:
    """Every address written anywhere in the input files, whatever their format and whether a reader
    understood them or not (``anyfile``: text, compressed files, archives, Office documents, Parquet,
    and the text in binary files), compared with the list's IP indicators. Each hit is counted once
    per line (row, paragraph or string), labelled with the file it was in; the other addresses on
    that line that are scanned or observed hosts become its related hosts, and so do internal
    addresses (``internal``) on that line. Returns what was read, per file, for the report."""
    from . import anyfile
    from .parsers._util import gz_limit
    v4 = {v for (k, v) in m.archive if k == "ip" and ":" not in v}
    v6 = {v for (k, v) in m.archive if k == "ip" and ":" in v}
    done: list[dict] = []
    if not v4 and not v6:
        return done
    for path in paths:
        try:
            budget = anyfile.Budget(gz_limit(path))
        except OSError as exc:
            done.append({"file": os.path.basename(path), "skipped": f"could not be opened ({_why(exc)})"})
            continue
        gen = anyfile.pieces(path, budget)
        try:
            for piece in gen:
                entry: dict = {"file": piece.name}
                if piece.unit != "line":
                    entry["unit"] = piece.unit
                done.append(entry)
                if piece.skipped:
                    entry["skipped"] = piece.skipped
                elif _sweep_piece(m, piece, v4, v6, internal, entry, budget):
                    break
        except anyfile.TooBig as exc:   # found while opening the next file inside
            done.append({"file": os.path.basename(path), "skipped": f"stopped early: {exc}"})
        except Exception as exc:        # a damaged archive: what was read so far stays
            done.append({"file": os.path.basename(path), "skipped": f"stopped early: {_why(exc)}"})
        finally:
            gen.close()
    return done


def match_archive(ds, archive: dict, observed_hosts: set[str] | None = None,
                  files: list[str] | None = None, sweep: list | None = None,
                  internal=lambda host: False) -> list[dict]:
    """Exact matches in normalized traffic, findings, and named Zeek fields; with ``files``, also
    every address written in those files' text (``sweep`` collects what was read, per file)."""
    m = Matcher(archive, set(ds.scanned_hosts) or (observed_hosts or set()))
    _match_flows(ds, m)
    for event in ds.threats:
        m.flow(event.src_ip, event.dst_ip, label="IDS/IPS alert")
    for finding in ds.findings:
        m.finding(finding.host_ip, finding.cves)
    for event in ds.zeek_events:
        m.event(event.stream, event.src_ip, event.dst_ip, event.fields)
    if files:
        read = sweep_files(m, files, internal)
        if sweep is not None:
            sweep.extend(read)
    return m.matches()


def _match_flows(ds, m: Matcher) -> None:
    """Sessions to or from an address in the archive.

    Asked of DuckDB instead of walking every session in Python: each distinct address in the
    traffic is compared with the archive once (the same comparison as before), then one query
    counts the sessions per address pair for the addresses that matched. The Python work now
    grows with the number of matching pairs, not with the number of sessions."""
    store = ds.flow_store()
    hits = [ip for ip in store.flow_ips() if ("ip", indicator_value("ip", ip)) in m.archive]
    for src, dst, n in store.pair_counts(hits):
        m.flow(src, dst, n)


def markdown_section(matches: list[dict]) -> str:
    lines = ["## IOC matches", "",
             "Exact matches to the imported IOC CSV are leads for review, not proof of malicious activity.", ""]
    if not matches:
        return "\n".join(lines + ["No imported indicators matched the supplied telemetry or scan findings.", ""])
    lines += ["| Indicator | Type | Related hosts | Observed in | Source links |",
              "|---|---|---|---|---|"]
    for row in matches:
        observed = ", ".join(f"{count} {label}" for label, count in row["observed"].items())
        articles = "; ".join(row["articles"][:3]) or "—"
        cells = [row["value"], row["type"], ", ".join(row["hosts"]) or "network",
                 observed, articles]
        lines.append("| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in cells) + " |")
    return "\n".join(lines + [""])


def table_html(matches: list[dict]) -> str:
    rows = []
    for row in matches:
        key = html.escape(row["id"], quote=True)
        value = html.escape(row["value"])
        observed = ", ".join(f"{count} {label}" for label, count in row["observed"].items())
        rows.append("<tr><td><button type=\"button\" class=\"ioc-link\" data-ioc-key=\"" + key +
                    "\">" + value + "</button></td><td>" + html.escape(row["type"]) +
                    "</td><td>" + html.escape(", ".join(row["hosts"]) or "network") +
                    "</td><td>" + html.escape(observed) + "</td><td>" +
                    f"{len(row['articles'])} source link(s)</td></tr>")
    return ("<table><thead><tr><th>Indicator</th><th>Type</th><th>Related hosts</th>"
            "<th>Observed in</th><th>Sources</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


CSS = """
.ioc-link{font:inherit;color:#2da8b7;background:transparent;border:0;padding:0;text-align:left;
text-decoration:underline;text-underline-offset:3px;cursor:pointer;overflow-wrap:anywhere}
.ioc-link:hover,.ioc-link:focus-visible{color:#7ce7ef}
.ioc-shade[hidden],.ioc-drawer[hidden]{display:none!important}
.ioc-shade{position:fixed;inset:0;background:#0009;z-index:1000}
.ioc-drawer{position:fixed;right:0;top:0;bottom:0;width:min(460px,100vw);padding:24px;
overflow:auto;background:#101c2b;color:#eef7ff;border-left:1px solid #42637c;z-index:1001;
box-shadow:-16px 0 45px #0009;font:14px/1.5 system-ui,sans-serif}
.ioc-drawer h2{margin:0 0 8px;font-size:20px}.ioc-drawer p{margin:8px 0;color:#b9cadb}
.ioc-drawer-brand{display:flex;align-items:center;gap:8px;margin:0 0 18px;font-weight:800;letter-spacing:.03em}
.ioc-drawer-brand .brand-logo{height:28px;width:auto;max-width:140px;object-fit:contain}
.ioc-drawer-brand .brand-logo.logo-small{height:20px;max-width:80px}
.ioc-drawer-brand span{font-size:11px;font-weight:500;color:#b9cadb}
.ioc-drawer .ioc-close{float:right;background:#253a4d;color:#fff;border:1px solid #54728d;
border-radius:6px;padding:5px 10px;cursor:pointer}
.ioc-drawer a{color:#79dce7;overflow-wrap:anywhere}.ioc-drawer li{margin:8px 0}
.ioc-brief{margin:12px 0;padding:12px;border:1px solid #42637c;border-radius:8px;background:#172a3c}
.ioc-brief h4{margin:0 0 6px;color:#79dce7}.ioc-brief ol{padding-left:20px;margin:6px 0}
.ioc-brief details{margin-top:10px}.ioc-brief summary{cursor:pointer;color:#79dce7}
.ioc-radar{margin:14px 0;padding:12px;border:1px solid #42637c;border-radius:8px;background:#172a3c}
.ioc-radar button{padding:6px 10px;cursor:pointer}.ioc-radar p{margin:6px 0}
.ioc-radar strong{color:#eef7ff}
@media print{.ioc-shade,.ioc-drawer{display:none!important}}
"""

SCRIPT = r"""<script>
(() => {
  const data = JSON.parse(document.getElementById('ioc-provenance-data').textContent);
  const briefs = JSON.parse(document.getElementById('ioc-article-briefs').textContent);
  const byId = new Map(data.map(item => [item.id, item]));
  const shade = document.getElementById('ioc-shade');
  const drawer = document.getElementById('ioc-drawer');
  const body = document.getElementById('ioc-drawer-body');
  const runPath = location.pathname.match(/^\/runs\/[A-Za-z0-9][A-Za-z0-9_-]{0,120}\/(?:executive_summary|technical_report|explorer)\.html$/);
  const radarPath = runPath ? runPath[0].replace(/[^/]+$/, '') : null;
  let previous = null;
  function addRadar(item) {
    if (!radarPath || !['ip', 'domain'].includes(item.type)) return;
    const box = document.createElement('section'); box.className = 'ioc-radar';
    const heading = document.createElement('h3'); heading.textContent = 'Cloudflare Radar context';
    const button = document.createElement('button'); button.type = 'button';
    button.textContent = 'Check Cloudflare Radar';
    const result = document.createElement('div'); result.setAttribute('role', 'status');
    const row = (label, value) => {
      if (value === undefined || value === null || value === '') return;
      const p = document.createElement('p');
      const strong = document.createElement('strong'); strong.textContent = label + ': ';
      p.append(strong, document.createTextNode(String(value))); result.append(p);
    };
    button.addEventListener('click', async () => {
      button.disabled = true; result.textContent = 'Checking Cloudflare Radar…';
      try {
        const statusResponse = await fetch(radarPath + 'radar-status', {cache: 'no-store'});
        if (!statusResponse.ok) throw new Error('Radar configuration could not be checked.');
        const status = await statusResponse.json();
        if (!status.enabled) throw new Error('Set CLOUDFLARE_RADAR_API_TOKEN on the VulnScope server first.');
        const response = await fetch(radarPath + 'radar', {
          method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({csrf: status.csrf, type: item.type, value: item.value})
        });
        const info = await response.json();
        if (!response.ok) throw new Error(info.error || 'Radar lookup failed.');
        result.replaceChildren();
        if (info.type === 'ip') {
          row('Network', [info.asn && 'AS' + info.asn, info.asnOrgName || info.asnName].filter(Boolean).join(' · '));
          row('IP location', info.locationName);
          row('Network location', info.asnLocation);
        } else {
          if (info.rank) row('Popularity rank', info.rank);
          else if (info.bucket) row('Popularity bucket', 'Top ' + info.bucket);
          else row('Popularity ranking', 'Not available');
          row('Categories', (info.categories || []).join(', '));
        }
        row('Checked', info.retrieved_at);
        const caution = document.createElement('p');
        caution.textContent = 'Radar context is not proof of malicious activity.';
        result.append(caution);
      } catch (error) {
        result.textContent = error.message || 'Radar lookup failed.';
      } finally { button.disabled = false; }
    });
    box.append(heading, button, result); body.append(box);
  }
  function close() {
    drawer.hidden = shade.hidden = true;
    if (previous && previous.isConnected) previous.focus();
  }
  function open(item, trigger) {
    previous = trigger;
    body.replaceChildren();
    const heading = document.createElement('h2');
    heading.textContent = item.type.toUpperCase() + ' · ' + item.value;
    body.append(heading);
    const note = document.createElement('p');
    note.textContent = 'Exact IOC match. Review the source and surrounding telemetry before drawing a conclusion.';
    body.append(note);
    const context = document.createElement('p');
    context.textContent = 'Observed in: ' + Object.entries(item.observed).map(([k,v]) => v + ' ' + k).join(', ')
      + (item.hosts.length ? ' · Related hosts: ' + item.hosts.join(', ') : '');
    body.append(context);
    addRadar(item);
    if (item.sources && item.sources.length) {
      const sources = document.createElement('p');
      sources.textContent = 'Sources: ' + item.sources.join(', '); body.append(sources);
    }
    const label = document.createElement('h3'); label.textContent = 'Source links'; body.append(label);
    const list = document.createElement('ul');
    item.articles.forEach(url => {
      const li = document.createElement('li');
      const preview = item.article_previews && item.article_previews[url];
      const source = document.createElement('small');
      source.textContent = new URL(url).hostname; li.append(source);
      if (preview && preview.title) {
        const title = document.createElement('strong');
        title.textContent = ' · ' + preview.title; li.append(title);
      }
      const saved = briefs[url] && briefs[url].brief;
      if (saved) {
        const card = document.createElement('div'); card.className = 'ioc-brief';
        const label = document.createElement('h4');
        label.textContent = 'Múcaro AI Brief' + (saved.mobile_summary && saved.mobile_summary.priority
          ? ' · ' + saved.mobile_summary.priority : ''); card.append(label);
        const summary = document.createElement('p');
        summary.textContent = saved.executive_summary || ''; card.append(summary);
        const actions = saved.mobile_summary && saved.mobile_summary.what_to_do_now || [];
        if (actions.length) {
          const actionLabel = document.createElement('strong'); actionLabel.textContent = 'What to do now';
          card.append(actionLabel);
          const actionList = document.createElement('ol');
          actions.slice(0, 3).forEach(action => {
            const row = document.createElement('li'); row.textContent = action; actionList.append(row);
          });
          card.append(actionList);
        }
        const more = document.createElement('details');
        const moreLabel = document.createElement('summary'); moreLabel.textContent = 'More from AI Brief';
        more.append(moreLabel);
        (saved.key_takeaways || []).forEach(takeaway => {
          const row = document.createElement('p'); row.textContent = '• ' + takeaway; more.append(row);
        });
        const iocs = saved.iocs || {};
        const indicatorValues = ['ips', 'domains', 'urls', 'hashes', 'cves'].flatMap(k => iocs[k] || []);
        if (indicatorValues.length) {
          const row = document.createElement('p');
          row.textContent = 'Indicators reported in article: ' + indicatorValues.slice(0, 12).join(', ');
          more.append(row);
        }
        card.append(more);
        const caution = document.createElement('small');
        caution.textContent = 'AI-generated from the article. The IOC match is a lead, not proof of compromise.';
        card.append(caution);
        li.append(card);
      } else if (preview && preview.overview) {
        const summary = document.createElement('p');
        summary.textContent = preview.overview; li.append(summary);
      } else {
        const unavailable = document.createElement('p');
        unavailable.textContent = 'Short overview unavailable; the source link is still available.';
        li.append(unavailable);
      }
      const link = document.createElement('a'); link.href = url; link.target = '_blank';
      link.rel = 'noopener noreferrer'; link.textContent = 'Read full article ↗';
      li.append(link); list.append(li);
    });
    if (item.articles.length) body.append(list);
    else {
      const missing = document.createElement('p');
      missing.textContent = 'No source link was provided in the IOC CSV.';
      body.append(missing);
    }
    drawer.hidden = shade.hidden = false;
    document.getElementById('ioc-close').focus();
  }
  document.addEventListener('click', event => {
    const trigger = event.target.closest('[data-ioc-key]');
    if (!trigger) return;
    const item = byId.get(trigger.dataset.iocKey);
    if (!item) return;
    event.stopPropagation();
    open(item, trigger);
  }, true);
  document.addEventListener('ioc:open', event => {
    const item = byId.get(event.detail && event.detail.id);
    if (item) open(item, document.activeElement);
  });
  document.getElementById('ioc-close').addEventListener('click', close);
  shade.addEventListener('click', close);
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !drawer.hidden) { event.stopPropagation(); close(); }
  });
})();
</script>"""


def drawer_html(matches: list[dict], article_briefs: dict | None = None) -> str:
    if not matches:
        return ""
    blob = json.dumps(matches, separators=(",", ":")).replace("<", "\\u003c")
    brief_blob = json.dumps(article_briefs or {}, separators=(",", ":")).replace("<", "\\u003c")
    return (f'<script id="ioc-provenance-data" type="application/json">{blob}</script>'
            f'<script id="ioc-article-briefs" type="application/json">{brief_blob}</script>'
            '<div id="ioc-shade" class="ioc-shade" hidden></div>'
            '<aside id="ioc-drawer" class="ioc-drawer" role="dialog" aria-modal="true" '
            'aria-label="Indicator details" hidden>'
            '<button id="ioc-close" class="ioc-close" type="button">Close</button>'
            '<div class="ioc-drawer-brand">' + brand_html() + ' <span>Source intelligence</span></div>'
            '<div id="ioc-drawer-body"></div></aside>' + SCRIPT)
