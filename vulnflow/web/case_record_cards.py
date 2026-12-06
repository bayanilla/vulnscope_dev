"""Case page cards for the incident record: Key times (first activity, detected, contained,
eradicated, and the dwell time between them) and Evidence (the SHA-256 of every file the case's
analyses read), with the small routes behind them: POST /cases/<id>/times and
GET /cases/<id>/evidence.json."""
from __future__ import annotations

import html
import json
import os
from datetime import datetime

from .. import cases
from .cases_page import _act, _size, analyst, card

CSS = """<style>
.ktimes{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;margin:0 0 8px}
.ktimes div{border:1px solid var(--line);border-radius:var(--radius);padding:8px 10px;min-width:0}
.ktimes span{display:block;color:var(--muted);font-size:.8rem}.ktimes b{display:block;font-weight:600;overflow-wrap:anywhere}
.ktimes div.dwell{border-color:var(--accent)}
.kform{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;margin-top:8px}
.kform input{width:100%;box-sizing:border-box;padding:6px 8px;font:inherit;min-height:36px;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:var(--radius)}
.card details summary{cursor:pointer}
table.evid code{font-size:.8rem;overflow-wrap:anywhere;white-space:nowrap}table.evid summary{white-space:nowrap}table.evid tr.warn td{color:#f59e0b}
</style>"""
EVIDENCE_SHOWN = 50


def _parse(stamp) -> datetime | None:
    """An ISO time as local time without a zone, as cases.durations reads it."""
    try:
        t = datetime.fromisoformat(str(stamp or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo is None else t.astimezone().replace(tzinfo=None)


def _input_value(stamp) -> str:
    t = _parse(stamp)
    return t.strftime("%Y-%m-%dT%H:%M") if t else ""


def _show(stamp) -> str:
    t = _parse(stamp)
    if not t:
        return ""
    return (f'<time datetime="{html.escape(str(stamp))}" title="{html.escape(str(stamp))}">'
            f'{t.strftime("%d %b %Y %H:%M")}</time>')


def human(seconds: float) -> str:
    """A duration as "28m", "6h 28m" or "2.1 days"."""
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes}m"
    if seconds < 2 * 86400:
        return f"{minutes // 60}h {minutes % 60}m"
    return f"{seconds / 86400:.1f} days"


def _earliest_pin(case: dict) -> str:
    """The time of the earliest pinned event or alert, as written on the pin."""
    timed = [(t, p["when"]) for p in case.get("pins") or [] if p.get("when") and (t := _parse(p["when"]))]
    return min(timed)[1] if timed else ""


@card("top", 40)
def key_times(req, case: dict) -> str:
    """Key times: the four incident times, dwell and time to contain; editable while the case is open."""
    app, case_id = req.app, case["id"]
    times = case.get("times") or {}
    spans = cases.durations(case)
    closed = case.get("status") == "closed"
    cells = [f'<div><span>{html.escape(label)}</span><b>{_show(times.get(key)) or "Not set"}</b></div>'
             for key, label in cases.KEY_TIMES]
    cells.append(f'<div class="dwell"><span>Dwell</span><b>{human(spans["dwell"]) if "dwell" in spans else "Not known"}</b></div>')
    contain = (f'<p class="hint">Detected to contained: {human(spans["to_contain"])}.</p>'
               if "to_contain" in spans else "")
    extra = ""
    if not closed:
        csrf = f'<input type="hidden" name="csrf" value="{app.csrf}">'
        first = _earliest_pin(case)
        if first and _parse(first) != _parse(times.get("first_activity")):
            extra += (f'<form method="post" action="/cases/{case_id}/times" class="btnrow" style="margin:6px 0">{csrf}'
                      f'<input type="hidden" name="first_activity" value="{html.escape(_input_value(first))}">'
                      f'<span class="hint">Earliest pinned event: {_show(first)}</span>'
                      '<button type="submit" class="link">Use as first malicious activity</button></form>')
        inputs = "".join(
            f'<div><label class="f" for="t-{key}">{html.escape(label)}</label>'
            f'<input type="datetime-local" id="t-{key}" name="{key}" value="{html.escape(_input_value(times.get(key)))}"></div>'
            for key, label in cases.KEY_TIMES)
        extra += (f'<details><summary>Edit times</summary>'
                  f'<form method="post" action="/cases/{case_id}/times">{csrf}<div class="kform">{inputs}</div>'
                  '<p class="hint">Local time on this computer. Clear a field to remove the time.</p>'
                  '<div class="btnrow" style="justify-content:flex-end"><button type="submit" class="btn secondary">Save times</button></div>'
                  '</form></details>')
    return (f'{CSS}<section class="card" id="times"><h2>Key times</h2><div class="ktimes">{"".join(cells)}</div>'
            f'{contain}{extra}</section>')


def times(req, case_id: str):
    """POST /cases/<id>/times: set or clear key times (form: first_activity, detected, contained,
    eradicated; each a date and time or empty; fields left out are kept)."""
    def do(form):
        case = cases.load(req.app.data_dir, case_id) or {}
        if case.get("status") == "closed":
            raise cases.CaseError("This case is closed.")
        stored = case.get("times") or {}
        values = {key: form[key].strip() for key, _ in cases.KEY_TIMES
                  if key in form and form[key].strip() != _input_value(stored.get(key))}
        if values:
            cases.set_times(req.app.data_dir, case_id, values, by=analyst(req))
    _act(req, case_id, do)


def _short(sha: str) -> str:
    return f"{sha[:12]}…{sha[-4:]}" if len(sha) > 16 else sha


def _evidence_row(e: dict, runs: dict[str, int]) -> str:
    path = str(e.get("path") or "")
    name = os.path.basename(path) or path
    sha = str(e.get("sha256") or "")
    run = str(e.get("run") or "")
    which = (f'<a href="/runs/{html.escape(run)}/">#{runs[run]}</a>' if run in runs
             else f'<span class="hint">{html.escape(run)}</span>')
    digest = (f'<details><summary><code title="{html.escape(sha)}">{_short(sha)}</code></summary>'
              f'<code>{html.escape(sha)}</code></details>' if sha else "")
    size = _size(int(e["size"])) if isinstance(e.get("size"), int) else ""
    row = (f'<tr><td title="{html.escape(path)}"><b>{html.escape(name)}</b><div class="hint">{html.escape(path)}</div></td>'
           f'<td>{size}</td><td>{digest}</td><td>{which}</td></tr>')
    if e.get("error"):
        row += (f'<tr class="warn"><td colspan="4">Could not be read when hashed: '
                f'{html.escape(str(e["error"]))}</td></tr>')
    if e.get("changed"):
        before = str(e.get("previous_sha256") or "")
        row += ('<tr class="warn"><td colspan="4">Changed since an earlier analysis'
                + (f' (was <code title="{html.escape(before)}">{_short(before)}</code>)' if before else "")
                + '</td></tr>')
    return row


@card("main", 55)
def evidence_card(req, case: dict) -> str:
    """Evidence: every file the case's analyses read, with size and SHA-256; changed and unreadable files first."""
    case_id = case["id"]
    found = cases.manifests(req.app.data_dir, case_id)
    items = cases.evidence(req.app.data_dir, case_id)
    if not items:
        return ""
    items.sort(key=lambda e: (not (e.get("changed") or e.get("error")), str(e.get("path"))))
    runs = {r: n for n, r in enumerate(case.get("analyses") or [], 1)}
    total = sum(e["size"] for e in items if isinstance(e.get("size"), int))
    hashed = max((m.get("hashed") or "" for m in found), default="")
    problems = sum(1 for e in items if e.get("changed") or e.get("error"))
    head = '<thead><tr><th>File</th><th>Size</th><th>SHA-256</th><th>Analysis</th></tr></thead>'
    shown = "".join(_evidence_row(e, runs) for e in items[:EVIDENCE_SHOWN])
    rest = items[EVIDENCE_SHOWN:]
    more = (f'<details><summary>Show {len(rest)} more file{"s" if len(rest) != 1 else ""}</summary>'
            f'<table class="leads evid"><tbody>{"".join(_evidence_row(e, runs) for e in rest)}</tbody></table></details>'
            if rest else "")
    warn = (f'<p class="alert" role="alert">{problems} file{"s" if problems != 1 else ""} changed or could not be read; '
            'see below.</p>' if problems else "")
    return (f'{CSS}<section class="card" id="evidence"><h2>Evidence</h2>'
            f'<p class="hint">{len(items)} file{"s" if len(items) != 1 else ""}, {_size(total)}, '
            f'hashed {_show(hashed) or "at analysis"}. '
            f'<a href="/cases/{case_id}/evidence.json" download>Download manifest</a></p>{warn}'
            f'<table class="leads evid">{head}<tbody>{shown}</tbody></table>{more}</section>')


def evidence_json(req, case_id: str):
    """GET /cases/<id>/evidence.json: every analysis's evidence manifest, as a download."""
    if cases.load(req.app.data_dir, case_id) is None:
        return req.send_text(404, "No such investigation")
    body = {"case": case_id, "exported": cases.now(), "manifests": cases.manifests(req.app.data_dir, case_id)}
    req.send(200, json.dumps(body, indent=2), "application/json",
             {"Content-Disposition": f'attachment; filename="{case_id}-evidence.json"', "Cache-Control": "no-store"})
