"""Leads of every kind and the incident timeline on a case page.

Two main-column cards: "Leads" lists what was pinned beside hosts (addresses, domains, hashes,
identities, alerts, events...) with a small form to pin something by hand; "Incident timeline"
puts every pin that has a time next to the case's key times, oldest first. The pins themselves
are kept by vulnflow/cases.py (``pin``/``unpin``); the forms post to the case's pin routes.
"""
from __future__ import annotations

import html
from datetime import datetime

from .. import cases
from .cases_page import card

CSS = """<style>
.pinform{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;align-items:end;margin-top:10px}
.pinform label{display:flex;flex-direction:column;gap:4px;font-size:.85rem;color:var(--muted)}
.pinform input{padding:6px 8px;font:inherit;min-height:36px;box-sizing:border-box;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:var(--radius)}
.pinform .wide{grid-column:1/-1}
</style>"""
TIMELINE_CSS = """<style>
ul.incident li{display:flex;gap:10px;font-size:.9rem}ul.incident time{color:var(--muted);flex:0 0 140px;white-space:nowrap}
ul.incident span{min-width:0;overflow-wrap:anywhere}ul.incident li.milestone span b{color:var(--accent)}
</style>"""


def _sort_key(stamp: str) -> tuple:
    """Order by the moment a time names; times with a zone are compared in this computer's local
    time, like ``cases.durations``. Unreadable times go last."""
    try:
        t = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return (1, datetime.max, str(stamp))
    if t.tzinfo is not None:
        t = t.astimezone().replace(tzinfo=None)
    return (0, t, str(stamp))


def incident_timeline(case: dict) -> list[dict]:
    """The case's incident timeline, oldest first: every pin with a ``when`` and every key time
    (``case["times"]``) as a milestone. Each row: at, kind ("milestone" for key times, else the
    pin kind), label, text, why, source."""
    rows = []
    for p in case.get("pins") or []:
        if not isinstance(p, dict) or not p.get("when"):
            continue
        kind, value = cases.pin_key(p)
        rows.append({"at": str(p["when"]), "kind": kind, "label": cases.PIN_KINDS.get(kind, kind),
                     "text": value, "why": p.get("why") or "", "source": p.get("source") or ""})
    times = case.get("times") or {}
    for key, label in cases.KEY_TIMES:
        if times.get(key):
            rows.append({"at": str(times[key]), "kind": "milestone", "label": "Key time", "text": label,
                         "why": "", "source": ""})
    order = {k: n for n, (k, _) in enumerate(cases.KEY_TIMES)}
    return sorted(rows, key=lambda r: (_sort_key(r["at"]), r["kind"] != "milestone", order.get(r["text"], 0)))


def _show_time(stamp: str) -> str:
    return stamp.replace("T", " ")[:19]


def _source(case: dict, source: str) -> str:
    """Where a pin came from: the analysis's number and a link when the case lists it."""
    if not source:
        return ""
    analyses = case.get("analyses") or []
    if source in analyses:
        n = analyses.index(source) + 1
        return f'From <a href="/runs/{html.escape(source)}/">analysis #{n}</a>'
    return f"From {html.escape(source)}"


def _form(app, case_id: str) -> str:
    kinds = [(k, v) for k, v in cases.PIN_KINDS.items() if k != "host"] + [("host", cases.PIN_KINDS["host"])]
    options = "".join(f'<option value="{k}">{html.escape(v)}</option>' for k, v in kinds)
    return (f'<form class="pinform" method="post" action="/cases/{case_id}/pin">'
            f'<input type="hidden" name="csrf" value="{app.csrf}">'
            f'<label>Type<select name="kind">{options}</select></label>'
            '<label>Value<input name="value" required maxlength="300" placeholder="203.0.113.45"></label>'
            '<label>Time (optional)<input type="datetime-local" name="when"></label>'
            '<label class="wide">Reason<input name="why" maxlength="300" placeholder="Why it matters"></label>'
            '<div class="btnrow wide" style="justify-content:flex-end"><button type="submit" class="btn secondary">Pin</button></div>'
            '</form>')


def _unpin(app, case_id: str, kind: str, value: str) -> str:
    return (f'<form method="post" action="/cases/{case_id}/unpin"><input type="hidden" name="csrf" value="{app.csrf}">'
            f'<input type="hidden" name="kind" value="{html.escape(kind)}"><input type="hidden" name="value" value="{html.escape(value)}">'
            '<button type="submit" class="link">Unpin</button></form>')


@card("main", 45)
def leads_card(req, case: dict) -> str:
    """Leads: every pin that is not a host, and a form to pin something."""
    app, case_id = req.app, case["id"]
    closed = case.get("status") == "closed"
    rows = []
    for p in case.get("pins") or []:
        if not isinstance(p, dict):
            continue
        kind, value = cases.pin_key(p)
        if kind == "host":
            continue                               # hosts stay in Start here
        details = [html.escape(p.get("why") or "")] if p.get("why") else []
        if p.get("when"):
            details.append(f'At {html.escape(_show_time(str(p["when"])))}')
        if p.get("source"):
            details.append(_source(case, str(p["source"])))
        if p.get("by"):
            details.append(f'Pinned by {html.escape(str(p["by"]))}')
        rows.append(f'<tr><td><span class="tag">{html.escape(cases.PIN_KINDS.get(kind, kind))}</span> '
                    f'<b>{html.escape(value)}</b><div class="hint">{" · ".join(details)}</div></td>'
                    f'<td>{"" if closed else _unpin(app, case_id, kind, value)}</td></tr>')
    if closed and not rows:
        return ""
    table = (f'<table class="leads"><tbody>{"".join(rows)}</tbody></table>' if rows else
             '<p class="hint">No leads yet besides hosts. Pin an address, domain, hash, identity, alert or event.</p>')
    return (f'{CSS}<section class="card" id="leads"><h2>Leads</h2>{table}'
            + ("" if closed else _form(app, case_id)) + '</section>')


@card("main", 46)
def timeline_card(req, case: dict) -> str:
    """Incident timeline: pins with a time and the key times, oldest first."""
    rows = incident_timeline(case)
    if not rows:
        if not case.get("pins") and not case.get("times"):
            return ""
        return ('<section class="card" id="incident"><h2>Incident timeline</h2>'
                '<p class="hint">Events pinned with a time appear here.</p></section>')
    items = []
    for r in rows:
        milestone = r["kind"] == "milestone"
        tag = f'<span class="tag{" hot" if milestone else ""}">{html.escape(r["label"])}</span>'
        why = f'<div class="hint">{html.escape(r["why"])}</div>' if r["why"] else ""
        text = f'<b>{html.escape(r["text"])}</b>' if milestone else html.escape(r["text"])
        items.append(f'<li class="{"milestone" if milestone else "pin"}"><time datetime="{html.escape(r["at"])}">'
                     f'{html.escape(_show_time(r["at"]))}</time><span>{tag}{text}{why}</span></li>')
    return (f'{TIMELINE_CSS}<section class="card" id="incident"><h2>Incident timeline</h2>'
            f'<ul class="plain incident">{"".join(items)}</ul></section>')
