"""The incident report of a case and its exports: the report (Markdown and HTML, in the look of the
analysis reports), the indicators as CSV and as a STIX 2.1 bundle, and the evidence manifest as CSV.

Everything is built from the case folder (case.json, timeline.jsonl, evidence/) and the results.json
of the case's analyses. Until the case is closed the report is a draft; on close the final versions
are saved into the case folder::

    <data_dir>/cases/<case id>/report/report.md, report.html, iocs.csv, iocs.stix.json, evidence-manifest.csv
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import uuid
from datetime import datetime, timezone

from . import cases
from .branding import product_name
from .report import csv_row, md_to_html
from .runname import RUN_ID

REPORT = "report"                      # folder inside the case folder for the final report
OUTPUTS = {"report.html": "Incident report", "report.md": "Report (Markdown)", "iocs.csv": "Indicators (CSV)",
           "iocs.stix.json": "Indicators (STIX 2.1)", "evidence-manifest.csv": "Evidence manifest (CSV)"}
TOP_LEADS = 10
DURATIONS = [("dwell", "Dwell time"), ("to_triage", "Time to triage"), ("to_contain", "Time to contain"),
             ("to_close", "Time to close")]


# -- reading the case's analyses ----------------------------------------------------------------
def _results(data_dir: str, run_id: str) -> dict:
    if not re.fullmatch(RUN_ID, run_id or ""):
        return {}
    try:
        with open(os.path.join(data_dir, run_id, "out", "results.json"), encoding="utf-8") as fh:
            res = json.load(fh)
    except (OSError, ValueError):
        return {}
    return res if isinstance(res, dict) else {}


def indicators(data_dir: str, case: dict) -> list[dict]:
    """The IOC matches of every analysis of the case, one per type and value: {type, value, hosts,
    runs}; the first analysis that matched it is ``runs[0]``."""
    seen: dict[tuple[str, str], dict] = {}
    for run_id in case.get("analyses") or []:
        for m in _results(data_dir, run_id).get("ioc_matches") or []:
            if not isinstance(m, dict) or not m.get("value"):
                continue
            key = (str(m.get("type") or ""), str(m["value"]))
            row = seen.setdefault(key, {"type": key[0], "value": key[1], "hosts": [], "runs": []})
            row["hosts"] += [h for h in m.get("hosts") or [] if h not in row["hosts"]]
            if run_id not in row["runs"]:
                row["runs"].append(run_id)
    return list(seen.values())


def techniques(data_dir: str, case: dict) -> list[dict]:
    """ATT&CK techniques the case's analyses found (results.json "attack"), merged: {id, name, hosts, count}."""
    seen: dict[str, dict] = {}
    for run_id in case.get("analyses") or []:
        attack = _results(data_dir, run_id).get("attack")
        if not isinstance(attack, dict):
            continue
        for tid, t in attack.items():
            t = t if isinstance(t, dict) else {}
            row = seen.setdefault(str(tid), {"id": str(tid), "name": str(t.get("name") or ""), "hosts": [], "count": 0})
            hosts = t.get("hosts")
            row["hosts"] += [h for h in (hosts if isinstance(hosts, list) else []) if h not in row["hosts"]]
            row["count"] += t.get("count") if isinstance(t.get("count"), int) else 0
    return sorted(seen.values(), key=lambda r: r["id"])


# -- formatting ---------------------------------------------------------------------------------
def _cell(v) -> str:
    return " ".join(str(v if v is not None else "").split()).replace("|", "\\|") or "—"


def _table(head: list[str], rows: list[list]) -> list[str]:
    return (["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
            + ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows] + [""])


def _stamp(s) -> str:
    t = cases._parse(s) if s else None
    return t.strftime("%Y-%m-%d %H:%M") if t else str(s or "")


def span(seconds: float) -> str:
    """A duration in words: 45 min, 6 h 28 min, 3 d 4 h."""
    m = int(seconds // 60)
    if m < 60:
        return f"{m} min"
    h, m = divmod(m, 60)
    if h < 48:
        return f"{h} h {m} min" if m else f"{h} h"
    d, h = divmod(h, 24)
    return f"{d} d {h} h" if h else f"{d} d"


def _size(n) -> str:
    if not isinstance(n, (int, float)):
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def _latest_leads(data_dir: str, case: dict) -> list[dict]:
    from .web.cases_page import leads                 # the same leads as the case page's Start here
    latest = next((r for r in reversed(case.get("analyses") or [])
                   if re.fullmatch(RUN_ID, r) and os.path.isdir(os.path.join(data_dir, r, "out"))), None)
    return leads(os.path.join(data_dir, latest, "out"), TOP_LEADS) if latest else []


# -- the report ---------------------------------------------------------------------------------
def build_markdown(data_dir: str, case: dict) -> str:
    """The incident report of ``case`` as Markdown: summary, scope, timeline, indicators, actions,
    evidence, analyses and the case's activity log. A draft until the case is closed."""
    cid = case["id"]
    closed = case.get("status") == "closed"
    out = [f"# Incident report: {case.get('title', '')}", ""]
    if not closed:
        out += ["> **Draft.** This case is not closed yet; the report changes as the case does.", ""]
    out += [f"{cid} · {product_name()} · generated {datetime.now().strftime('%Y-%m-%d %H:%M')}", ""]

    # 1 Summary
    times = case.get("times") or {}
    outcome = cases.OUTCOMES.get(case.get("outcome") or "", "")
    status = cases.STATUSES.get(case.get("status") or "", case.get("status") or "")
    rows = [["Case", cid], ["Title", case.get("title")], ["Severity", case.get("severity")],
            ["Status", status + (f": {outcome}" if outcome else "")],
            ["Phase", cases.phase_label(case.get("phase") or "")]]
    rows += [[label, case[k]] for k, label in (("owner", "Owner"), ("assignee", "Assignee"), ("ticket", "Ticket"),
                                                ("network", "Network")) if case.get(k)]
    rows += [["Opened", _stamp(case.get("opened"))]]
    if case.get("closed"):
        rows.append(["Closed", _stamp(case["closed"])])
    rows += [[label, _stamp(times[k])] for k, label in cases.KEY_TIMES if times.get(k)]
    spans = cases.durations(case)
    rows += [[label, span(spans[k])] for k, label in DURATIONS if k in spans]
    out += ["## 1. Summary", ""] + _table(["Field", "Value"], rows)
    if case.get("summary"):
        out += ["**Closing summary**", ""] + [p.replace("\n", " ") for p in case["summary"].split("\n\n") if p.strip()]
        out.append("")

    # 2 Scope and affected hosts
    out += ["## 2. Scope and affected hosts", ""]
    desc = [p.replace("\n", " ") for p in (case.get("description") or "").split("\n\n") if p.strip()]
    out += (desc or ["No scope was written for this case."]) + [""]
    hosts = [p for p in case.get("pins") or [] if cases.pin_key(p)[0] == "host"]
    if hosts:
        out += ["### Pinned hosts", ""] + _table(["Host", "Why"], [[cases.pin_key(p)[1], p.get("why")] for p in hosts])
    top = _latest_leads(data_dir, case)
    if top:
        out += ["### Top leads from the latest analysis", ""]
        out += _table(["Host", "Name", "Priority", "Score", "IOC matches", "Internet-facing"],
                      [[h["host"], h.get("hostname"), h.get("priority"), h.get("max_score"),
                        h.get("indicators") or 0, "yes" if h.get("internet_exposed") else "no"] for h in top])
    if not hosts and not top:
        out += ["No hosts were pinned and no host stands out in the latest analysis.", ""]

    # 3 Incident timeline
    events = [(times[k], label, "Key time") for k, label in cases.KEY_TIMES if times.get(k)]
    for p in case.get("pins") or []:
        if p.get("when"):
            kind, value = cases.pin_key(p)
            what = f"{cases.PIN_KINDS.get(kind, kind)}: {value}" + (f" ({p['why']})" if p.get("why") else "")
            events.append((p["when"], what, p.get("source") or ""))
    events.sort(key=lambda e: (cases._parse(e[0]) or datetime.max, e[1]))
    out += ["## 3. Incident timeline", ""]
    out += (_table(["When", "What", "Source"], [[_stamp(w), what, src] for w, what, src in events]) if events
            else ["No key times or timed events were recorded.", ""])

    # 4 Indicators
    iocs = indicators(data_dir, case)
    out += ["## 4. Indicators", ""]
    if iocs:
        out += ["Matches to the imported IOC lists are leads for review, not proof of malicious activity.", ""]
        out += _table(["Indicator", "Type", "Related hosts", "First seen in"],
                      [[i["value"], i["type"], ", ".join(i["hosts"][:8]) + (" …" if len(i["hosts"]) > 8 else ""),
                        i["runs"][0]] for i in iocs])
    else:
        out += ["No indicator matches in the case's analyses.", ""]
    attack = techniques(data_dir, case)
    if attack:
        out += ["### ATT&CK techniques", ""]
        out += _table(["Technique", "Name", "Hosts", "Count"],
                      [[t["id"], t["name"], ", ".join(t["hosts"][:8]) + (" …" if len(t["hosts"]) > 8 else ""), t["count"]]
                       for t in attack])

    # 5 Actions and tasks
    tasks = [t for t in case.get("tasks") or [] if isinstance(t, dict)]
    out += ["## 5. Actions and tasks", ""]
    out += (_table(["Task", "Owner", "Due", "Status"], [[t.get("text"), t.get("owner"), t.get("due"), t.get("status")]
                                                        for t in tasks]) if tasks else ["No tasks recorded.", ""])

    # 6 Evidence
    out += ["## 6. Evidence", ""]
    files = [(m, f) for m in cases.manifests(data_dir, cid) for f in m["files"] if isinstance(f, dict)]
    if files:
        out += ["SHA-256 of every file an analysis read, taken when it was read.", ""]
        runs = case.get("analyses") or []
        ref = lambda r: f"#{runs.index(r) + 1}" if r in runs else str(r or "")
        out += _table(["#", "File", "Size", "Analysis", "Note"],
                      [[str(i), f.get("path"), _size(f.get("size")), ref(m.get("run")),
                        "changed since an earlier analysis" if f.get("changed") else f.get("error") or ""]
                       for i, (m, f) in enumerate(files, 1)])
        out += _table(["#", "SHA-256"], [[str(i), f.get("sha256") or "unreadable"]
                                         for i, (_, f) in enumerate(files, 1)])
        n = sum(1 for _, f in files if f.get("changed"))
        if n:
            out += [f"**{n} evidence file{'s' if n != 1 else ''} changed** between analyses.", ""]
    else:
        out += ["No evidence hashes recorded.", ""]

    # 7 Analyses
    out += ["## 7. Analyses", ""]
    runs = case.get("analyses") or []
    out += ([f"{n}. `{r}`" for n, r in enumerate(runs, 1)] + [""]) if runs else ["No analysis yet.", ""]
    for c in case.get("comparisons") or []:
        out += [f"- Comparison `{c}`"]
    if case.get("comparisons"):
        out.append("")

    # 8 Case activity log
    log = cases.timeline(data_dir, cid)[::-1]
    out += ["## 8. Case activity log", ""]
    out += (_table(["When", "By", "Kind", "What"], [[_stamp(e.get("at")), e.get("by"), e.get("kind"), e["text"]]
                                                   for e in log]) if log else ["Nothing logged.", ""])
    return "\n".join(out)


def build_html(data_dir: str, case: dict) -> str:
    title = f"{case['id']} {case.get('title', '')}" + ("" if case.get("status") == "closed" else " (draft)")
    return md_to_html(build_markdown(data_dir, case), title)


# -- exports ------------------------------------------------------------------------------------
def iocs_csv(data_dir: str, case: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["type", "indicator", "source run"])
    for i in indicators(data_dir, case):
        w.writerow(csv_row([i["type"], i["value"], i["runs"][0]]))
    return buf.getvalue()


def evidence_csv(data_dir: str, case: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["file", "size", "sha256", "modified", "hashed", "analysis", "changed", "previous sha256", "error"])
    for m in cases.manifests(data_dir, case["id"]):
        for f in m["files"]:
            if isinstance(f, dict):
                w.writerow(csv_row([f.get("path"), f.get("size", ""), f.get("sha256", ""), f.get("mtime", ""),
                                    m.get("hashed", ""), m.get("run", ""), "yes" if f.get("changed") else "",
                                    f.get("previous_sha256", ""), f.get("error", "")]))
    return buf.getvalue()


_HASHES = {32: "MD5", 40: "'SHA-1'", 64: "'SHA-256'", 128: "'SHA-512'"}


def _quote(v: str) -> str:
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


def stix_pattern(kind: str, value: str) -> str | None:
    """The STIX 2.1 pattern of one indicator, or None for kinds STIX patterns don't cover here."""
    if kind == "ip":
        return f"[{'ipv6-addr' if ':' in value else 'ipv4-addr'}:value = {_quote(value)}]"
    if kind == "domain":
        return f"[domain-name:value = {_quote(value)}]"
    if kind == "url":
        return f"[url:value = {_quote(value)}]"
    if kind == "hash" and re.fullmatch(r"[0-9A-Fa-f]+", value) and len(value) in _HASHES:
        return f"[file:hashes.{_HASHES[len(value)]} = {_quote(value.lower())}]"
    return None


def _stix_time(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"


def stix_bundle(data_dir: str, case: dict) -> dict:
    """A STIX 2.1 bundle: an identity for this tool and one indicator per IP, domain, URL or file hash."""
    stamp = _stix_time(datetime.now())
    ident = f"identity--{uuid.uuid4()}"
    objects: list[dict] = [{"type": "identity", "spec_version": "2.1", "id": ident, "created": stamp,
                            "modified": stamp, "name": product_name(), "identity_class": "system"}]
    for i in indicators(data_dir, case):
        pattern = stix_pattern(i["type"], i["value"])
        if not pattern:
            continue
        objects.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
                        "created_by_ref": ident, "created": stamp, "modified": stamp,
                        "name": f"{i['type']} {i['value']}", "description": f"Matched in case {case['id']}, analysis {i['runs'][0]}",
                        "indicator_types": ["malicious-activity"], "pattern": pattern, "pattern_type": "stix",
                        "valid_from": stamp, "labels": [case["id"]]})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def build(data_dir: str, case: dict, name: str) -> str:
    """One output (a name in OUTPUTS) as text."""
    if name == "report.html":
        return build_html(data_dir, case)
    if name == "report.md":
        return build_markdown(data_dir, case)
    if name == "iocs.csv":
        return iocs_csv(data_dir, case)
    if name == "iocs.stix.json":
        return json.dumps(stix_bundle(data_dir, case), indent=2)
    if name == "evidence-manifest.csv":
        return evidence_csv(data_dir, case)
    raise KeyError(name)


def saved_path(data_dir: str, case_id: str, name: str) -> str:
    return os.path.join(cases.case_dir(data_dir, case_id), REPORT, name)


def save_final(data_dir: str, case_id: str) -> str | None:
    """Write every output of a closed case into ``cases/<id>/report/``; returns the folder (None if
    the case isn't closed). Called when the case is closed; a later close writes them again."""
    case = cases.load(data_dir, case_id)
    if case is None or case.get("status") != "closed":
        return None
    folder = os.path.join(cases.case_dir(data_dir, case_id), REPORT)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    for name in OUTPUTS:
        path = os.path.join(folder, name)
        with open(path + ".tmp", "w", encoding="utf-8", newline="") as fh:
            fh.write(build(data_dir, case, name))
        os.replace(path + ".tmp", path)
    cases.log(data_dir, case_id, "Final incident report saved")
    return folder
