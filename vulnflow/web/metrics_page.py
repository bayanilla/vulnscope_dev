"""Metrics: SOC figures over the investigations (GET /metrics, and the same as JSON at
/metrics.json). The figures are computed in vulnflow/metrics.py; this page only draws them, with
bars as plain HTML rows."""
from __future__ import annotations

import html
from datetime import datetime

from .. import cases, metrics
from .cases_page import CSS as CASES_CSS
from .pages import nav, page

CSS = CASES_CSS + """
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px;margin:14px 0}
.charts .card{margin:0}.charts .card h2{margin-bottom:4px}.charts .card>.hint{margin:0 0 10px}
.tile em{display:block;font-style:normal;color:var(--muted);font-size:.75rem;margin-top:4px}
.rows{display:grid;grid-template-columns:minmax(70px,max-content) 1fr minmax(36px,max-content);gap:6px 10px;align-items:center;font-size:.9rem}
.rows .lbl{overflow-wrap:anywhere}.rows .val{text-align:right;color:var(--muted);white-space:nowrap}
.hbar{height:10px;background:var(--line);border-radius:3px;overflow:hidden}
.hbar i{display:block;height:10px;border-radius:3px;background:var(--accent)}
.pair{display:flex;flex-direction:column;gap:2px}.pair .hbar{height:6px}.pair .hbar i{height:6px}
.hbar i.alt{background:var(--muted)}
.legend{display:flex;gap:14px;font-size:.8rem;color:var(--muted);margin:0 0 8px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;background:var(--accent);margin-right:5px;vertical-align:-1px}
.legend i.alt{background:var(--muted)}
"""

PERIOD_LABELS = {"7": "Last 7 days", "30": "Last 30 days", "90": "Last 90 days", "all": "All time"}


def _choice(req) -> tuple[str, dict]:
    q = req.query
    period = q.get("period", [metrics.DEFAULT_PERIOD])[0]
    period = period if period in metrics.PERIODS else metrics.DEFAULT_PERIOD
    filters = {k: (q.get(k, [""])[0] or "").strip() for k in ("network", "severity")}
    return period, {k: v for k, v in filters.items() if v}


def _figures(req) -> tuple[str, dict]:
    data_dir = req.app.data_dir
    period, filters = _choice(req)
    found = [c if (c.get("phase_times") or {}).get("triage")
             else metrics.with_triage_time(c, cases.timeline(data_dir, c["id"]))
             for c in cases.all_cases(data_dir)]
    sla = metrics.sla_module()
    targets = None
    if sla is not None:
        try:
            targets = sla.targets(data_dir)
        except Exception:                          # SLA figures are optional; never break the page
            targets = None
    return period, metrics.compute(found, datetime.now(), metrics.PERIODS[period], filters, targets)


def json_view(req):
    """GET /metrics.json: the figures of the Metrics page (same query)."""
    req.send_json(200, _figures(req)[1])


def _tile(value: str, label: str, hint: str) -> str:
    return (f'<div class="tile" title="{html.escape(hint)}"><b>{html.escape(value)}</b>'
            f'<span>{html.escape(label)}</span><em>{html.escape(hint)}</em></div>')


def _bars(rows: list[tuple[str, float, str]]) -> str:
    """Rows of label, bar (scaled to the largest value) and the value as text."""
    top = max((v for _, v, _ in rows), default=0) or 1
    return '<div class="rows">' + "".join(
        f'<span class="lbl">{html.escape(label)}</span><div class="hbar"><i style="width:{100 * v / top:.1f}%"></i></div>'
        f'<span class="val">{html.escape(text)}</span>' for label, v, text in rows) + "</div>"


def _card(title: str, hint: str, inner: str) -> str:
    return f'<section class="card"><h2>{html.escape(title)}</h2><p class="hint">{html.escape(hint)}</p>{inner}</section>'


def _none(text: str) -> str:
    return f'<p class="hint">{html.escape(text)}</p>'


def _weekly(weeks: list[dict]) -> str:
    top = max((max(w["opened"], w["closed"]) for w in weeks), default=0) or 1
    rows = "".join(
        f'<span class="lbl">{datetime.fromisoformat(w["week"]).strftime("%d %b")}</span>'
        f'<div class="pair"><div class="hbar"><i style="width:{100 * w["opened"] / top:.1f}%"></i></div>'
        f'<div class="hbar"><i class="alt" style="width:{100 * w["closed"] / top:.1f}%"></i></div></div>'
        f'<span class="val">{w["opened"]} / {w["closed"]}</span>' for w in weeks)
    return ('<div class="legend"><span><i></i>Opened</span><span><i class="alt"></i>Closed</span></div>'
            f'<div class="rows">{rows}</div>')


def _filters(period: str, m: dict) -> str:
    def options(values, chosen, everything):
        return f'<option value="">{everything}</option>' + "".join(
            f'<option value="{html.escape(v)}"{" selected" if v == chosen else ""}>{html.escape(v)}</option>' for v in values)
    periods = "".join(f'<option value="{k}"{" selected" if k == period else ""}>{v}</option>' for k, v in PERIOD_LABELS.items())
    f = m["filters"]
    return ('<form class="filters" method="get" action="/metrics">'
            f'<select name="period" aria-label="Period">{periods}</select>'
            f'<select name="network" aria-label="Network">{options(m["options"]["networks"], f.get("network", ""), "All networks")}</select>'
            f'<select name="severity" aria-label="Severity">{options(m["options"]["severities"], f.get("severity", ""), "All severities")}</select>'
            '<button type="submit" class="btn secondary">Show</button></form>')


def view(req):
    """GET /metrics: tiles and bar charts over the investigations."""
    period, m = _figures(req)
    query = "?" + req.path.split("?", 1)[1] if "?" in req.path else ""
    span = PERIOD_LABELS[period].lower()
    c, med = m["counts"], m["medians"]
    dur = metrics.duration_text
    rate = m["benign_rate"]
    tiles = [
        _tile(str(c["opened"]), "Opened", f"Cases opened, {span}"),
        _tile(str(c["closed"]), "Closed", f"Cases closed, {span}"),
        _tile(str(c["backlog"]), "Open backlog", "Cases not closed, now"),
        _tile(dur(med["to_triage"]["seconds"]), "Median time to triage",
              f'Opened to Triage, {med["to_triage"]["n"]} cases opened {span}'),
        _tile(dur(med["to_close"]["seconds"]), "Median time to close (MTTR)",
              f'Opened to closed, {med["to_close"]["n"]} cases closed {span}'),
    ]
    if med["dwell"]["n"]:
        tiles.append(_tile(dur(med["dwell"]["seconds"]), "Median dwell",
                           f'First activity to detected, {med["dwell"]["n"]} cases with key times'))
    tiles.append(_tile(dur(med["to_contain"]["seconds"]), "Median time to contain",
                       f'Detected to contained, {med["to_contain"]["n"]} cases with key times'))
    tiles.append(_tile("—" if rate["rate"] is None else f'{100 * rate["rate"]:.0f}%', "Benign rate",
                       f'{rate["benign"]} of {rate["closed"]} closed {span} were benign'))
    if c["over_sla"] is not None:
        tiles.append(_tile(str(c["over_sla"]), "Over SLA now", "Open cases with a breached triage or contain clock"))

    charts = [_card("Opened and closed per week", "Cases opened and closed in each of the last 12 weeks (from Monday)",
                    _weekly(m["weekly"]))]
    charts.append(_card("Open backlog by age", "Cases not closed, by time since opened",
                        _bars([(b["bucket"], b["count"], str(b["count"])) for b in m["backlog_age"]])
                        if c["backlog"] else _none("No open cases.")))
    sev = [s for s in m["close_by_severity"] if s["n"]]
    charts.append(_card("Median time to close by severity", f"Opened to closed, cases closed {span}",
                        _bars([(s["severity"], s["seconds"], f'{dur(s["seconds"])} ({s["n"]})') for s in sev])
                        if sev else _none("No cases closed in this period.")))
    charts.append(_card("Outcomes", f"How cases closed {span} ended",
                        _bars([(o["label"], o["count"], str(o["count"])) for o in m["outcomes"]])
                        if c["closed"] else _none("No cases closed in this period.")))
    charts.append(_card("Cases by network", f"Cases opened {span}, top {metrics.TOP_NETWORKS}",
                        _bars([(n["network"], n["count"], str(n["count"])) for n in m["networks"]])
                        if m["networks"] else _none("No cases opened in this period.")))
    if m["assignees"] is not None:
        charts.append(_card("Open load per assignee", "Cases not closed, by assignee",
                            _bars([(a["assignee"], a["open"], str(a["open"])) for a in m["assignees"]])
                            if m["assignees"] else _none("No open cases.")))

    if c["cases"] or m["filters"]:
        content = (f'{_filters(period, m)}<div class="tiles">{"".join(tiles)}</div>'
                   f'<div class="charts">{"".join(charts)}</div>')
        if not c["cases"]:
            content += '<p class="empty">No investigations match. <a href="/metrics">Show all</a></p>'
    else:
        content = ('<div class="empty"><p><b>No investigations yet.</b></p><p class="hint">Metrics appear once '
                   'there are cases.</p><p><a class="btn" href="/cases/new">New investigation</a></p></div>')
    body = (f'<style>{CSS}</style>{nav("metrics")}'
            '<div class="vs-head"><div><h1>Metrics</h1><p class="hint">How investigations come in, how long they '
            'take and how they end.</p></div><div class="btnrow">'
            f'<a class="btn secondary" href="/metrics.json{html.escape(query)}">JSON</a></div></div>'
            f'{content}')
    req.send(200, page("Metrics", body))
