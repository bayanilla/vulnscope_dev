"""Import typed IOC CSV files and retain optional source provenance."""
from __future__ import annotations

import csv
import gzip
import html
import ipaddress
import json
import os
import re
from collections import defaultdict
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


def is_archive(path: str) -> bool:
    if not path.lower().endswith(".csv"):
        return False
    try:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            header = next(csv.reader(fh), [])
            return bool(_column(header, KIND_COLUMNS) and _column(header, VALUE_COLUMNS))
    except (OSError, UnicodeError, csv.Error):
        return False


def indicator_value(kind: str, value: str) -> str:
    """The form an indicator is compared in ("" when it is not a valid one of its kind)."""
    value = value.strip()
    if kind == "ip":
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


def read_archives(paths: list[str]) -> tuple[dict, list[ParseStats]]:
    archive: dict[tuple[str, str], dict] = {}
    stats = []
    for path in paths:
        stat = ParseStats(file=path.rsplit("/", 1)[-1], fmt="ioc_csv")
        with open(path, newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            kind_column = _column(reader.fieldnames, KIND_COLUMNS)
            value_column = _column(reader.fieldnames, VALUE_COLUMNS)
            article_column = _column(reader.fieldnames, ARTICLE_COLUMNS)
            if not kind_column or not value_column:
                raise UserError(f"IOC CSV needs type and indicator columns: {path}")
            for row in reader:
                stat.read += 1
                kind = (row.get(kind_column) or "").strip().lower()
                value = indicator_value(kind, row.get(value_column) or "") if kind in TYPES else ""
                links = _urls(row.get(article_column) or "") if article_column else []
                if not value:
                    stat.drop("missing or invalid indicator")
                    continue
                stat.kept += 1
                key = (kind, value)
                item = archive.setdefault(key, {"id": f"{kind}:{value}", "type": kind,
                                                "value": value, "articles": [], "sources": [],
                                                "first_seen": "", "last_seen": "",
                                                "disposition": ""})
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


# Anything that looks like an address in a file's text. IPv4 is checked as written (with the
# octets' leading zeros dropped); an IPv6 candidate is checked only when the list has IPv6 entries.
_IPV4 = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_IPV6 = re.compile(rb"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%\w+)?(?![0-9A-Za-z:])")
SWEEP_LINE = 1 << 20                     # longest line the sweep reads at once (longer ones are split)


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


def _binary(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return True
    if head[:2] == b"\x1f\x8b":
        return False                    # gzip: the text inside is read
    return b"\x00" in head


def _lines(path: str):
    opener = gzip.open if path.lower().endswith(".gz") else open
    with opener(path, "rb") as fh:
        while True:
            line = fh.readline(SWEEP_LINE)
            if not line:
                return
            yield line


SWEEP_LINES = 200_000                    # hit lines looked at for related hosts, per file
_SRC = ("read_csv($p, columns={'line': 'VARCHAR'}, delim=chr(30), quote='', escape='', header=false, "
        "auto_detect=false, strict_mode=false, null_padding=true, encoding='latin-1')")
_V4 = r"[0-9]+(?:\.[0-9]+){3,}"
_V6 = r"[0-9a-f]*:[0-9a-f:]+"


def _line_hits(line: bytes, v4: set, v6: set) -> tuple[set, set]:
    """(listed addresses on the line, every address on the line), in their compared form."""
    found = set()
    if v4 and b"." in line:
        found.update(a for a in map(_ipv4, _IPV4.findall(line)) if a)
    if v6 and b":" in line:
        found.update(a for a in map(_ipv6, _IPV6.findall(line)) if a)
    return found & (v4 | v6), found


def _duck_sweep(path: str, v4: set, v6: set) -> tuple[int, list[bytes], dict]:
    """DuckDB reads the file on all cores: first which listed addresses occur at all (and how often),
    then only the lines holding one of those, for Python to read. Returns (lines read, hit lines,
    {address: occurrences}). Written forms with leading zeros (010.0.0.1) are not found here."""
    import duckdb
    forms = {v: v for v in v4}
    rx = _V4 + ("|" + _V6 if v6 else "")
    text = "lower(line)" if v6 else "line"
    con = duckdb.connect()
    try:
        con.execute("SET memory_limit = '1GB'")
        if v6:      # IPv6 is written many ways: every distinct IPv6-looking token is checked in Python
            for (token,) in con.execute(f"SELECT DISTINCT unnest(regexp_extract_all(lower(line), $rx)) FROM {_SRC}",
                                        {"p": path, "rx": _V6}).fetchall():
                canon = _ipv6(token.encode())
                if canon in v6:
                    forms[token] = canon
        con.execute("CREATE TEMP TABLE ioc AS SELECT unnest($forms) AS v", {"forms": sorted(forms) or [""]})
        total, = con.execute(f"SELECT count(*) FROM {_SRC}", {"p": path}).fetchone()
        seen = con.execute(f"SELECT v, count(*) FROM (SELECT unnest(regexp_extract_all({text}, $rx)) AS v FROM {_SRC}) "
                           "SEMI JOIN ioc USING (v) GROUP BY v", {"p": path, "rx": rx}).fetchall()
        if not seen:
            return total, [], {}
        alt = "(?i)(?:^|[^0-9a-f.:])(?:" + "|".join(re.escape(v) for v, _ in seen) + ")(?:$|[^0-9a-f:.]|\\.[^0-9]|\\.$)"
        rows = con.execute(f"SELECT line FROM {_SRC} WHERE regexp_matches(line, $alt) LIMIT {SWEEP_LINES}",
                           {"p": path, "alt": alt}).fetchall()
    finally:
        con.close()
    counts: dict = defaultdict(int)
    for v, n in seen:
        counts[forms[v]] += n
    return total, [r[0].encode("latin-1", "replace") for r in rows if r[0]], counts


def _py_sweep(path: str):
    lines = 0
    hit_lines = []
    for line in _lines(path):
        lines += 1
        hit_lines.append(line)
        if len(hit_lines) >= 4096:
            yield lines, hit_lines
            hit_lines = []
    yield lines, hit_lines


def sweep_files(m: "Matcher", paths: list[str], internal=lambda host: False) -> list[dict]:
    """Every address written anywhere in the input files, whether a reader understood the file or
    not, compared with the list's IP indicators. Each hit is counted once per line, labelled with
    the file it was in; the other addresses on that line that are scanned or observed hosts become
    its related hosts, and so do internal addresses (``internal``) on that line. Returns what was
    read, per file, for the report."""
    v4 = {v for (k, v) in m.archive if k == "ip" and ":" not in v}
    v6 = {v for (k, v) in m.archive if k == "ip" and ":" in v}
    done: list[dict] = []
    if not v4 and not v6:
        return done
    for path in paths:
        name = os.path.basename(path)
        if _binary(path):
            done.append({"file": name, "skipped": "not a text file"})
            continue
        label = f"line(s) in {name}"
        entry: dict = {"file": name}
        try:
            total, hit_lines, counts = _duck_sweep(path, v4, v6)
            per_line = [_line_hits(line, v4, v6) for line in hit_lines]
        except Exception:               # DuckDB could not read it: the slower line-by-line pass
            total, per_line, counts = 0, [], {}
            try:
                for total, chunk in _py_sweep(path):
                    per_line.extend(h for h in (_line_hits(line, v4, v6) for line in chunk) if h[0])
            except (OSError, EOFError, gzip.BadGzipFile) as exc:
                entry["skipped"] = f"stopped early: {exc}"
        hits = 0
        lines_per: dict = defaultdict(int)
        for bad, found in per_line:
            if not bad:
                continue
            hits += 1
            for value in bad:
                lines_per[value] += 1
                m._record(("ip", value), found - {value}, label, 1, also=internal)
        if len(per_line) >= SWEEP_LINES:   # more lines than were looked at: count the rest as well
            for value, n in counts.items():
                if n > lines_per.get(value, 0):
                    m._record(("ip", value), (), label, n - lines_per.get(value, 0))
            entry["note"] = f"related hosts taken from the first {SWEEP_LINES:,} matching lines"
        entry.update({"lines": total, "hits": hits})
        done.append(entry)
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
