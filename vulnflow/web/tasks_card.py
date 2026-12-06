"""Remediation tasks on a case page: the Tasks card (open tasks, done ones, an add form and fixes
suggested by the latest analysis) and the posts it makes. The task data lives in vulnflow/cases.py."""
from __future__ import annotations

import html
import json
import os
import threading

from .. import cases
from .cases_page import _act, _when, analyst, card, leads

SUGGEST_MAX = 8
_cache: dict[str, tuple[float, dict[str, list[tuple[float, str]]]]] = {}
_cache_lock = threading.Lock()

CSS = """<style>
.tasks li{display:flex;gap:8px;align-items:flex-start;justify-content:space-between}
.tasks li>div{min-width:0;overflow-wrap:anywhere}.tasks form{display:inline}
.tasks .overdue{color:#f59e0b;font-weight:600}
.card details summary{cursor:pointer;color:var(--muted);margin:8px 0}
.card input.t{width:100%;box-sizing:border-box;padding:6px 8px;font:inherit;min-height:36px;background:var(--bg);
color:var(--fg);border:1px solid var(--line);border-radius:var(--radius)}
</style>"""


def _fixes(out: str) -> dict[str, list[tuple[float, str]]]:
    """Each host's fixes (finding score, solution text) from an analysis's results.json, read
    once per change of the file."""
    path = os.path.join(out, "results.json")
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return {}
    with _cache_lock:
        hit = _cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        with open(path, encoding="utf-8") as fh:
            findings = json.load(fh).get("findings") or []
    except (OSError, ValueError, AttributeError):
        return {}
    by_host: dict[str, list[tuple[float, str]]] = {}
    for f in findings:
        if isinstance(f, dict) and f.get("host") and (fix := cases._line(f.get("solution"), cases.TASK_MAX)):
            by_host.setdefault(str(f["host"]), []).append((float(f.get("score") or 0), fix))
    for fixes in by_host.values():
        fixes.sort(key=lambda t: -t[0])
    with _cache_lock:
        _cache[path] = (mtime, by_host)
    return by_host


def suggestions(out: str, case: dict, limit: int = SUGGEST_MAX) -> list[tuple[str, str]]:
    """(host, fix) for the case's pinned hosts, then the top leads: highest-scored first, each fix
    once, none already a task."""
    pinned = [v for p in case.get("pins") or [] if (k_v := cases.pin_key(p))[0] == "host" and (v := k_v[1])]
    hosts = pinned + [h["host"] for h in leads(out) if h["host"] not in pinned]
    fixes = _fixes(out)
    seen = {t.get("text", "").lower() for t in cases.tasks(case)}
    out_list: list[tuple[str, str]] = []
    for host in hosts:
        for _, fix in fixes.get(host, []):
            if fix.lower() not in seen:
                seen.add(fix.lower())
                out_list.append((host, fix))
    return out_list[:limit]


def _button(app, case_id: str, task_id: str, status: str, label: str) -> str:
    return (f'<form method="post" action="/cases/{case_id}/tasks/status">'
            f'<input type="hidden" name="csrf" value="{app.csrf}"><input type="hidden" name="task" value="{html.escape(task_id)}">'
            f'<input type="hidden" name="status" value="{status}"><button type="submit" class="link">{label}</button></form>')


def _row(app, case_id: str, t: dict, closed: bool) -> str:
    bits = []
    if t.get("owner"):
        bits.append(html.escape(t["owner"]))
    if t.get("due"):
        late = cases.task_overdue(t)
        bits.append(f'<span class="overdue">Overdue, due {html.escape(t["due"])}</span>' if late
                    else f'Due {html.escape(t["due"])}')
    if t.get("status") == "done" and t.get("done_at"):
        bits.append(f'Done {_when(t["done_at"])}')
    elif t.get("status") == "dropped":
        bits.append("Dropped")
    meta = f'<div class="hint">{" · ".join(bits)}</div>' if bits else ""
    if closed:
        actions = ""
    elif t.get("status", "open") == "open":
        actions = (_button(app, case_id, t["id"], "done", "Mark done") + " · "
                   + _button(app, case_id, t["id"], "dropped", "Drop"))
    else:
        actions = _button(app, case_id, t["id"], "open", "Reopen")
    return f'<li><div>{html.escape(t.get("text", ""))}{meta}</div><div>{actions}</div></li>'


@card("aside", 40)
def tasks_card(req, case: dict) -> str:
    """Tasks: what is left to fix, from Triage onward."""
    if case.get("phase") not in ("triage", "remediation", "closed"):
        return ""
    app, case_id = req.app, case["id"]
    closed = case.get("status") == "closed"
    every = cases.tasks(case)
    still = [t for t in every if t.get("status", "open") == "open"]
    still.sort(key=lambda t: (not cases.task_overdue(t), t.get("due") or "9999", t["id"]))
    rest = [t for t in every if t.get("status", "open") != "open"]
    if closed and not every:
        return ""
    body = (f'<ul class="plain tasks">{"".join(_row(app, case_id, t, closed) for t in still)}</ul>' if still
            else '<p class="hint">No open tasks.</p>')
    if rest:
        done = sum(1 for t in rest if t.get("status") == "done")
        label = f"{done} done" + (f", {len(rest) - done} dropped" if len(rest) > done else "")
        body += (f'<details><summary>{label}</summary><ul class="plain tasks">'
                 f'{"".join(_row(app, case_id, t, closed) for t in rest)}</ul></details>')
    if not closed:
        csrf = f'<input type="hidden" name="csrf" value="{app.csrf}">'
        body += (f'<form method="post" action="/cases/{case_id}/tasks">{csrf}'
                 f'<label class="f" for="task-text">Action</label>'
                 f'<input class="t" id="task-text" name="text" maxlength="{cases.TASK_MAX}" required '
                 'placeholder="What needs doing">'
                 f'<label class="f" for="task-owner">Owner</label>'
                 f'<input class="t" id="task-owner" name="owner" maxlength="{cases.SHORT_MAX}">'
                 '<label class="f" for="task-due">Due</label><input class="t" type="date" id="task-due" name="due">'
                 '<div class="btnrow" style="justify-content:flex-end;margin-top:8px">'
                 '<button type="submit" class="btn secondary">Add task</button></div></form>')
        latest = next((r for r in reversed(case.get("analyses") or []) if os.path.isdir(app.run_out(r))), None)
        ideas = suggestions(app.run_out(latest), case) if latest else []
        if ideas:
            items = "".join(
                f'<li><div>{html.escape(fix)}<div class="hint">{html.escape(host)}</div></div>'
                f'<form method="post" action="/cases/{case_id}/tasks">{csrf}'
                f'<input type="hidden" name="text" value="{html.escape(fix)}">'
                '<button type="submit" class="link">Add as task</button></form></li>'
                for host, fix in ideas)
            body += (f'<details><summary>Suggested ({len(ideas)})</summary><p class="hint">Fixes for the pinned hosts '
                     f'and top leads of the latest analysis.</p><ul class="plain tasks">{items}</ul></details>')
    return f'{CSS}<section class="card" id="tasks"><h2>Tasks</h2>{body}</section>'


def add(req, case_id: str):
    """POST /cases/<id>/tasks: add a task (form: text, optional owner and due)."""
    _act(req, case_id, lambda f: cases.add_task(req.app.data_dir, case_id, f.get("text", ""), f.get("owner", ""),
                                                f.get("due", ""), by=analyst(req)))


def status(req, case_id: str):
    """POST /cases/<id>/tasks/status: mark a task done, dropped or open again (form: task, status)."""
    _act(req, case_id, lambda f: cases.set_task_status(req.app.data_dir, case_id, f.get("task", ""),
                                                       f.get("status", ""), by=analyst(req)))


def edit(req, case_id: str):
    """POST /cases/<id>/tasks/edit: change a task (form: task; any of text, owner, due)."""
    _act(req, case_id, lambda f: cases.edit_task(req.app.data_dir, case_id, f.get("task", ""), f.get("text"),
                                                 f.get("owner"), f.get("due"), by=analyst(req)))
