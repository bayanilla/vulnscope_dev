"""The queue: who is on the team, who is using this browser, who a case is assigned to, and the
SLA targets. GET/POST /team and POST /cases/<id>/assign; the Investigations list and the case
header read the same data (cases_page.py)."""
from __future__ import annotations

import html
import math
from urllib.parse import quote, unquote

from .. import cases, sla, team
from . import cases_page
from .pages import FORM_PAGE_CSS, NAV_CSS, error_html, nav, page

COOKIE = "vs_analyst"
HONOR = ("Choosing who you are is an honor system, not a sign-in: anyone who can open this page "
         "can pick any name.")

CSS = FORM_PAGE_CSS + NAV_CSS + """
.team-list{list-style:none;margin:8px 0;padding:0;max-width:520px}
.team-list li{display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--line)}
.team-list form{margin:0}.team-list button{margin:0;padding:4px 12px}
table.sla{display:table;border-collapse:collapse;margin:8px 0}table.sla th,table.sla td{padding:6px 10px;text-align:left;border-bottom:1px solid var(--line)}
table.sla input{width:7em;padding:6px;font:inherit}
section.team{margin:22px 0}"""


def current(req) -> str:
    """The analyst this browser says it is (the ``vs_analyst`` cookie), if they are on the team."""
    raw = req.cookie(COOKIE) if hasattr(req, "cookie") else None
    return team.known(req.app.data_dir, unquote(raw or ""))


cases_page.ANALYST = current


def _hidden(app) -> str:
    return f'<input type="hidden" name="csrf" value="{app.csrf}">'


def _hours(seconds: int) -> str:
    return f"{seconds / sla.HOUR:g}"


def view(req, error: str = "", code: int = 200):
    """GET /team: who you are, the analysts, the SLA targets."""
    app = req.app
    names = team.analysts(app.data_dir)
    me = current(req)
    who = '<option value="">Nobody (not set)</option>' + "".join(
        f'<option{" selected" if n == me else ""}>{html.escape(n)}</option>' for n in names)
    whoami = (f'<form method="post" action="/team/me">{_hidden(app)}'
              f'<label for="me">Who are you?</label><select id="me" name="name">{who}</select>'
              '<div class="hint">Your name goes on what you do to a case, and My cases lists the cases assigned to you. '
              f'{HONOR}</div><button type="submit">Save</button></form>'
              if names else '<p class="hint">Add the analysts first, then choose who you are.</p>')
    rows = "".join(
        f'<li><span>{html.escape(n)}</span><form method="post" action="/team/analysts">{_hidden(app)}'
        f'<input type="hidden" name="name" value="{html.escape(n)}">'
        '<button type="submit" name="action" value="remove" class="secondary">Remove</button></form></li>'
        for n in names)
    roster = (f'<ul class="team-list">{rows}</ul>' if rows else '<p class="hint">No analysts yet.</p>') + (
        f'<form method="post" action="/team/analysts">{_hidden(app)}<label for="add">Add an analyst</label>'
        f'<input id="add" type="text" name="name" maxlength="{cases.SHORT_MAX}" autocomplete="off" placeholder="Name">'
        '<button type="submit" name="action" value="add">Add</button></form>')
    goals = sla.targets(app.data_dir)
    sla_rows = "".join(
        f'<tr><th scope="row">{sev}</th>'
        + "".join(f'<td><input type="number" name="{sev}_{key}" value="{_hours(goals[sev][key])}" min="0.25" '
                  f'max="8760" step="0.25" aria-label="{sev} {label.lower()} hours" required></td>'
                  for key, label in sla.CLOCKS) + "</tr>"
        for sev in reversed(cases.SEVERITIES))
    targets = (f'<form method="post" action="/team/sla">{_hidden(app)}'
               '<table class="sla"><thead><tr><th>Severity</th><th>Triage (hours)</th><th>Contain (hours)</th></tr></thead>'
               f'<tbody>{sla_rows}</tbody></table>'
               '<div class="hint">Triage runs from when the case is opened until it reaches Triage. Contain runs from the '
               'Detected time (or the opening) until the Contained time.</div>'
               '<button type="submit" name="action" value="save">Save targets</button> '
               '<button type="submit" name="action" value="reset" class="secondary" formnovalidate>Use the defaults</button></form>')
    body = (f'<style>{CSS}</style>{nav()}<p class="hint"><a href="/">Investigations</a> / Team</p>'
            f'<h1>Team and SLA targets</h1>{error_html(error)}'
            f'<section class="team"><h2>Who are you?</h2>{whoami}</section>'
            f'<section class="team"><h2>Analysts</h2><p class="hint">Cases can be assigned to these names.</p>{roster}</section>'
            f'<section class="team"><h2>SLA targets</h2>{targets}</section>'
            '<p><a href="/">Back to investigations</a></p>')
    req.send(code, page("Team", body))


def _form(req) -> dict | None:
    form = req.read_form()
    if form is None or not req.app.csrf_ok(form.get("csrf", "")):
        req.send_text(403, "Forbidden")
        return None
    return form


def me(req):
    """POST /team/me: remember who uses this browser (a cookie); an empty name forgets it."""
    form = _form(req)
    if form is None:
        return
    name = team.known(req.app.data_dir, form.get("name", ""))
    if form.get("name") and not name:
        return view(req, "Choose a name from the team.", 400)
    cookie = (f"{COOKIE}={quote(name, safe='')}; HttpOnly; SameSite=Strict; Path=/; Max-Age=31536000" if name
              else f"{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    req.redirect("/team", {"Set-Cookie": cookie})


def analysts(req):
    """POST /team/analysts: add (``name``) or remove (``action=remove``) an analyst."""
    form = _form(req)
    if form is None:
        return
    try:
        if form.get("action") == "remove":
            team.remove(req.app.data_dir, form.get("name", ""))
        else:
            team.add(req.app.data_dir, form.get("name", ""))
    except cases.CaseError as exc:
        return view(req, str(exc), 400)
    req.redirect("/team")


def targets(req):
    """POST /team/sla: the SLA targets in hours (``<Severity>_triage``, ``<Severity>_contain``)."""
    form = _form(req)
    if form is None:
        return
    try:
        if form.get("action") == "reset":
            sla.save_targets(req.app.data_dir, sla.DEFAULTS)
        else:
            values: dict = {}
            for sev in sla.DEFAULTS:
                for key, label in sla.CLOCKS:
                    try:
                        hours = float(form.get(f"{sev}_{key}", ""))
                    except ValueError:
                        hours = math.nan
                    if not math.isfinite(hours):
                        raise cases.CaseError(f"{sev} {label.lower()}: give a number of hours.")
                    values.setdefault(sev, {})[key] = round(hours * sla.HOUR)
            sla.save_targets(req.app.data_dir, values)
    except cases.CaseError as exc:
        return view(req, str(exc), 400)
    req.redirect("/team")


def assign(req, case_id: str):
    """POST /cases/<id>/assign: assign the case to an analyst (``assignee``; empty unassigns)."""
    cases_page._act(req, case_id, lambda f: team.assign(req.app.data_dir, case_id, f.get("assignee", ""),
                                                         cases_page.analyst(req)))


@cases_page.card("aside", 10)
def assignment_card(req, case: dict) -> str:
    """Who the case is assigned to, a control to change it, and both SLA clocks."""
    app = req.app
    names = team.analysts(app.data_dir)
    who = case.get("assignee") or ""
    options = [("", "Unassigned")] + [(n, n) for n in names]
    if who and who not in names:
        options.append((who, who))
    select = "".join(f'<option value="{html.escape(v)}"{" selected" if v == who else ""}>{html.escape(t)}</option>'
                     for v, t in options)
    control = (f'<form method="post" action="/cases/{case["id"]}/assign">{_hidden(app)}'
               f'<label class="f" for="assignee">Assigned to</label><select id="assignee" name="assignee">{select}</select>'
               '<div class="btnrow" style="justify-content:flex-end;margin-top:8px">'
               '<button type="submit" class="btn secondary">Assign</button></div></form>')
    if not names:
        control += '<p class="hint">Add analysts on the <a href="/team">Team</a> page to assign cases.</p>'
    st = sla.status(case, sla.targets(app.data_dir))
    rows = []
    for key, label in sla.CLOCKS:
        c = st[key]
        target = sla.span(c["target"])
        if c["state"] == "met":
            text = f'met in {sla.span(c["elapsed"])}'
        elif c["state"] == "breached" and c["end"]:
            text = f'missed, took {sla.span(c["elapsed"])}'
        elif c["state"] == "breached":
            text = f'<b class="sla-over">over by {sla.span(c["remaining"])}</b>'
        elif c["state"] == "running":
            text = f'{sla.span(c["remaining"])} left'
        else:
            text = "stopped"
        rows.append(f'<li>{label}: {text} <span class="hint">(target {target})</span></li>')
    return (f'<section class="card"><h2>Assignment and SLA</h2>{control}'
            f'<ul class="plain" style="margin-top:8px">{"".join(rows)}</ul>'
            f'<p class="hint">{st["severity"]} severity targets, set on the <a href="/team">Team</a> page.</p></section>')
