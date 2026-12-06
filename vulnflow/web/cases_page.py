"""Investigations: the home page listing every case, a case's own page, and the small posts made
from it (a note, the next phase). Creating a case and adding data to it go through the analysis
forms in upload.py; the case files are handled in vulnflow/cases.py."""
from __future__ import annotations

import html
import json
import os
import re
import threading
from datetime import datetime

from .. import cases, sla
from ..runname import RUN_ID
from . import jobs, upload
from .pages import NAV_CSS, error_html, nav, page

CSS = NAV_CSS + """
.vs-head{display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:flex-start;margin-bottom:12px}
.vs-head h1{margin:0}.vs-head .btnrow{margin:0}
a.btn,button.btn{display:inline-flex;align-items:center;min-height:40px;padding:0 16px;border-radius:var(--radius);
background:var(--accent);color:var(--accent-text);font-weight:600;text-decoration:none;border:0;font:inherit;cursor:pointer;margin:0}
a.btn.secondary,button.btn.secondary{background:transparent;color:var(--fg);border:1px solid var(--line);font-weight:400}
.btnrow{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}
.tile{border:1px solid var(--line);border-radius:var(--radius);padding:10px 14px;background:var(--panel)}
.tile b{display:block;font-size:1.5rem}.tile span{color:var(--muted);font-size:.85rem}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0;border:0;padding:0}
.filters input,.filters select{padding:6px 8px;font:inherit;min-height:36px;box-sizing:border-box;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:var(--radius)}
.filters input[type=search]{flex:1 1 260px;max-width:420px}.filters button{margin:0;min-height:36px;padding:0 14px}
.tablewrap{overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius)}
table.cases{display:table;width:100%;border-collapse:collapse;margin:0;overflow:visible}
table.cases th,table.cases td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
table.cases th{font-weight:500;color:var(--muted);font-size:.85rem;background:var(--head)}
table.cases tr:last-child td{border-bottom:0}
.cid{font-family:ui-monospace,monospace;font-size:.85rem;color:var(--muted);white-space:nowrap}
.pill{display:inline-block;font-size:.8rem;padding:2px 9px;border-radius:999px;border:1px solid currentColor;white-space:nowrap}
.st-open{color:var(--accent)}.st-processing{color:#a78bfa}.st-attention{color:#f59e0b}.st-closed{color:var(--muted)}
.minibar{display:flex;gap:3px;margin-bottom:3px}.minibar i{width:16px;height:5px;border-radius:2px;background:var(--line)}
.minibar i.done{background:var(--accent)}.minibar i.now{background:var(--fg)}
.meta{display:flex;flex-wrap:wrap;gap:6px 12px;align-items:center;color:var(--muted);font-size:.9rem;margin-top:8px}
ol.stepper{list-style:none;margin:16px 0;padding:0;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:6px}
ol.stepper li{display:flex;flex-direction:column;gap:4px;font-size:.9rem;color:var(--muted);min-width:0;overflow-wrap:anywhere;hyphens:manual}
@media (max-width:560px){ol.stepper li{font-size:.72rem}}
ol.stepper li::before{content:"";height:6px;border-radius:3px;background:var(--line)}
ol.stepper li.done::before{background:var(--accent)}ol.stepper li.now{color:var(--fg);font-weight:600}
ol.stepper li.now::before{background:var(--fg)}
.cols{display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start}
.cols>.main{flex:999 1 520px;min-width:0}.cols>aside{flex:1 1 280px;min-width:0}
.card{border:1px solid var(--line);border-radius:var(--radius);padding:14px 16px;background:var(--panel);margin-bottom:14px}
.card h2{margin:0 0 10px;font-size:1.05rem}
ul.plain{list-style:none;margin:0;padding:0}ul.plain li{padding:8px 0;border-bottom:1px solid var(--line)}
ul.plain li:last-child{border-bottom:0}
ul.timeline li{display:flex;gap:10px;font-size:.9rem}ul.timeline span{min-width:0;overflow-wrap:anywhere}ul.timeline time{color:var(--muted);flex:0 0 76px;white-space:nowrap}
ul.timeline li.note span{white-space:pre-wrap}ul.timeline li.note span::before{content:"Note: ";font-weight:600}
.card textarea{width:100%;box-sizing:border-box;padding:8px;font:inherit;resize:vertical}
.card form{border:0;padding:0;margin:0}
.alert{border:1px solid #f59e0b;color:var(--fg);border-radius:var(--radius);padding:10px 14px;margin:10px 0}
.empty{border:1px dashed var(--line);border-radius:var(--radius);padding:28px;text-align:center}
.hint{color:var(--muted);font-size:.9rem}
.stages{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0 12px}.stages span{font-size:.8rem;padding:3px 10px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.stages span.done{color:var(--accent);border-color:var(--accent)}.stages span.now{color:var(--fg);border-color:var(--fg);font-weight:600}
.bar{height:6px;background:var(--line);border-radius:3px;min-width:80px}.bar i{display:block;height:6px;border-radius:3px;background:var(--accent)}
table.leads{display:table;width:100%;border-collapse:collapse;margin:0;font-size:.9rem}
table.leads td,table.leads th{border:0;border-top:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
table.leads th{color:var(--muted);font-weight:500;border-top:0}
table.leads form{display:inline}button.link{background:none;border:0;padding:0;margin:0;color:var(--accent);font:inherit;cursor:pointer;text-decoration:underline}
.tag{display:inline-block;font-size:.75rem;padding:1px 7px;border-radius:999px;border:1px solid var(--line);color:var(--muted);margin:2px 4px 0 0}
.tag.hot{color:#f59e0b;border-color:#f59e0b}
.card select{padding:6px 8px;font:inherit;min-height:36px;width:100%;box-sizing:border-box;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:var(--radius)}
.card label.f{display:block;font-weight:600;margin:8px 0 4px}
.sla-over{color:#c0392b;font-weight:600}.sla-met,.sla-missed{color:var(--muted)}
.tile.over b{color:#c0392b}
table.src{display:table;width:100%;border-collapse:collapse;margin:0;font-size:.9rem}table.src td,table.src th{border:0;border-top:1px solid var(--line);padding:7px 8px;text-align:left}
"""

# Cards on a case page beyond the built-in ones. Each feature module registers its own with
# ``card(slot, order)``: a function ``(req, case) -> str`` (empty string for nothing). Slots: "top"
# (under the stepper, full width), "main" (main column, after Start here) and "aside" (right
# column, before Add a note). Lower ``order`` comes first; built-in cards sit at order 50.
CARDS: dict[str, list[tuple[int, object]]] = {"top": [], "main": [], "aside": []}


def card(slot: str, order: int = 100):
    """Decorator: show ``fn(req, case)`` in ``slot`` of every case page."""
    def register(fn):
        CARDS[slot].append((order, fn))
        CARDS[slot].sort(key=lambda t: t[0])
        return fn
    return register


def analyst(req) -> str:
    """The name of the analyst using this browser, stamped on what they do to a case ("by").
    Empty until the queue feature sets it (see ANALYST)."""
    return ANALYST(req) if ANALYST else ""


ANALYST = None                                     # set to a function (req) -> str by the assignment feature


def _cards(req, case: dict, slot: str, before: int | None = None, after: int | None = None) -> str:
    out = []
    for order, fn in CARDS[slot]:
        if (before is not None and order >= before) or (after is not None and order < after):
            continue
        try:
            out.append(fn(req, case) or "")       # type: ignore[operator]
        except Exception:                          # one broken card never takes the case page down
            import traceback
            traceback.print_exc()
    return "".join(out)


STAGES = [("queued", "Queued"), ("read", "Read and normalize"), ("correlate", "Correlate"), ("report", "Build reports and Explorer")]
STATUS_SCRIPT = """<script>(function(){const url=location.pathname.replace(/\\/?$/,"/")+"status";
const tick=async()=>{try{const r=await fetch(url,{cache:"no-store"});const j=await r.json();
const box=document.getElementById("job");if(!j.running){location.reload();return}
if(box&&j.html!==undefined){box.innerHTML=j.html}}catch(e){}setTimeout(tick,2000)};setTimeout(tick,2000)})();</script>"""


def _size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def _job_running(data_dir: str, case: dict) -> bool:
    """A job is queued or running for this case. One this server no longer runs (it restarted
    mid-analysis) is recorded as interrupted, once."""
    job = case.get("job") or {}
    if job.get("state") not in ("queued",):
        return False
    if jobs.active(case["id"]):
        return True
    def change(c):
        c["job"].update(state="failed", stage="failed", error="interrupted: the server stopped during the analysis")
    cases.update(data_dir, case["id"], change)
    cases.fail_analysis(data_dir, case["id"], "interrupted: the server stopped during the analysis")
    return False


def _source_row(g: dict, stage: str) -> str:
    files = f'{g["files"]} file{"s" if g["files"] != 1 else ""}, {_size(g["bytes"])}'
    state = "Done" if g["done"] >= g["files"] else "Reading" if stage == "read" else "Waiting"
    pct = int(100 * g["done"] / max(1, g["files"]))
    kept = f'{g["kept"]:,} records' if g["kept"] else ""
    return (f'<tr><td>{html.escape(g["name"])}<div class="hint">{files}</div></td><td>{state}</td>'
            f'<td style="width:30%"><div class="bar"><i style="width:{pct}%"></i></div></td>'
            f'<td class="hint">{kept}</td></tr>')


def _job_html(case: dict) -> str:
    job = case.get("job") or {}
    stage = job.get("stage", "queued")
    keys = [k for k, _ in STAGES]
    at = keys.index(stage) if stage in keys else 0
    pills = "".join(f'<span class="{"done" if k < at else "now" if k == at else ""}">{label}</span>'
                    for k, (_, label) in enumerate(STAGES))
    rows = "".join(_source_row(g, stage) for g in job.get("sources") or [])
    waiting = ('<p class="hint">Waiting for another analysis on this machine to finish.</p>'
               if stage == "waiting" else "")
    return (f'<div class="stages">{pills}</div>{waiting}'
            + (f'<table class="src"><tbody>{rows}</tbody></table>' if rows else "")
            + '<p class="hint">You can leave this page: the case moves to Triage when the analysis is done.</p>')

SHOW = {"active": "Not closed", "attention": "Needs attention", "closed": "Closed", "all": "All"}
VIEWS = {"everyone": "Everyone's cases", "mine": "My cases", "unassigned": "Unassigned"}
SORTS = {"updated": "Recently updated", "severity": "Severity", "oldest": "Oldest first", "sla": "SLA soonest"}


def _sla_meta(st: dict) -> tuple[str, str]:
    """The running SLA clock for a case header: ("Triage SLA: 3h 10m left", kind)."""
    text, kind = sla.summary(st)
    if text and st.get("current"):
        return f'{sla.clock_label(st["current"])} SLA: {text}', kind
    return (f"SLA {text}", kind) if text else ("", "")


def _choice(req, name: str, allowed: dict) -> str:
    got = req.query.get(name, [""])[0]
    return got if got in allowed else next(iter(allowed))


def _sla_cell(st: dict) -> str:
    """The SLA column: the running clock, "over by ..." emphasized, or met / missed."""
    text, kind = sla.summary(st)
    if not text:
        return ""
    clock = f'<div class="hint">{sla.clock_label(st["current"])}</div>' if st.get("current") else ""
    return f'<span class="sla-{kind}">{html.escape(text)}</span>{clock}'


def _sorted(rows: list[dict], sort: str, clocks: dict) -> list[dict]:
    if sort == "severity":
        rank = {s: n for n, s in enumerate(reversed(cases.SEVERITIES))}
        return sorted(rows, key=lambda c: rank.get(c.get("severity", ""), len(rank)))
    if sort == "oldest":
        return sorted(rows, key=lambda c: (c.get("opened") or "", c["id"]))
    if sort == "sla":
        def left(c):
            st = clocks[c["id"]]
            return st[st["current"]]["remaining"] if st.get("current") else float("inf")
        return sorted(rows, key=left)
    return rows


def _when(stamp: str | None) -> str:
    try:
        t = datetime.fromisoformat(stamp or "")
    except ValueError:
        return ""
    return t.strftime("%H:%M") if t.date() == datetime.now().date() else t.strftime("%d %b %Y")


def _pill(status: str) -> str:
    return f'<span class="pill st-{html.escape(status)}">{html.escape(cases.STATUSES.get(status, status))}</span>'


def _minibar(phase: str) -> str:
    at = cases.PHASE_KEYS.index(phase) if phase in cases.PHASE_KEYS else 0
    closed = phase == "closed"
    bars = "".join(f'<i class="{"done" if k < at or closed else "now" if k == at else ""}"></i>'
                   for k in range(len(cases.PHASES)))
    return f'<div class="minibar" aria-hidden="true">{bars}</div>{html.escape(cases.phase_label(phase))}'


def _unfiled(data_dir: str) -> int:
    """Analyses saved on this server that no case lists (a cheap folder scan, no summaries)."""
    try:
        names = [n for n in os.listdir(data_dir) if re.fullmatch(RUN_ID, n)
                 and os.path.isfile(os.path.join(data_dir, n, "out", "results.json"))]
    except OSError:
        return 0
    return len(cases.unfiled_runs(data_dir, names))


def home(req):
    """GET /: every investigation, with counts, a search and a filter."""
    data_dir = req.app.data_dir
    everything = cases.all_cases(data_dir)
    q = (req.query.get("q", [""])[0] or "").strip()
    show = req.query.get("show", ["active"])[0]
    show = show if show in SHOW else "active"
    who, sort, me = _choice(req, "view", VIEWS), _choice(req, "sort", SORTS), analyst(req)
    goals, at = sla.targets(data_dir), datetime.now()
    clocks = {c["id"]: sla.status(c, goals, at) for c in everything}
    rows = [c for c in everything
            if (show == "all" or (show == "active" and c.get("status") != "closed") or c.get("status") == show)
            and (who == "everyone" or (who == "mine" and me and c.get("assignee") == me)
                 or (who == "unassigned" and not c.get("assignee")))
            and (not q or q.lower() in " ".join(str(c.get(k, "")) for k in ("id", "title", "network", "ticket", "owner", "assignee")).lower())]
    rows = _sorted(rows, sort, clocks)
    counts = {k: sum(1 for c in everything if c.get("status") == k) for k in cases.STATUSES}
    tiles = "".join(f'<div class="tile"><b>{counts[k]}</b><span>{label}</span></div>' for k, label in cases.STATUSES.items())
    over = sum(1 for c in everything if c.get("status") != "closed" and clocks[c["id"]]["over"])
    tiles += (f'<a class="tile{" over" if over else ""}" href="/?sort=sla" style="color:inherit;text-decoration:none">'
              f'<b>{over}</b><span>Over SLA</span></a>')
    select = lambda name, label, chosen, items: (
        f'<select name="{name}" aria-label="{label}">'
        + "".join(f'<option value="{k}"{" selected" if k == chosen else ""}>{v}</option>' for k, v in items.items())
        + "</select>")
    filters = (f'<form class="filters" method="get" action="/" role="search">'
               f'<input type="search" id="q" name="q" value="{html.escape(q)}" placeholder="Search title, case ID, network, ticket, owner or assignee" aria-label="Search investigations">'
               + select("show", "Which investigations", show, SHOW) + select("view", "Whose investigations", who, VIEWS)
               + select("sort", "Sort by", sort, SORTS)
               + '<button type="submit" class="btn secondary">Show</button></form>')
    if who == "mine" and not me:
        filters += '<p class="hint">My cases needs to know who you are: choose your name on the <a href="/team">Team</a> page.</p>'
    if rows:
        body_rows = "".join(
            f'<tr><td class="cid">{c["id"]}</td>'
            f'<td><a href="/cases/{c["id"]}/"><b>{html.escape(c.get("title", ""))}</b></a></td>'
            f'<td>{_minibar(c.get("phase", "intake"))}</td><td>{_pill(c.get("status", "open"))}</td>'
            f'<td>{html.escape(c.get("severity", ""))}</td><td>{html.escape(c.get("assignee") or "")}</td>'
            f'<td>{_sla_cell(clocks[c["id"]])}</td><td>{html.escape(c.get("network", ""))}</td>'
            f'<td>{len(c.get("analyses") or [])}</td><td class="hint">{_when(c.get("updated"))}</td></tr>'
            for c in rows)
        table = ('<div class="tablewrap"><table class="cases"><thead><tr><th>Case</th><th>Title</th><th>Phase</th>'
                 '<th>Status</th><th>Severity</th><th>Assignee</th><th>SLA</th><th>Network</th><th>Analyses</th><th>Updated</th></tr></thead>'
                 f'<tbody>{body_rows}</tbody></table></div>')
    elif everything:
        table = '<p class="empty">No investigations match. <a href="/?show=all">Show all</a></p>'
    else:
        table = ('<div class="empty"><p><b>No investigations yet.</b></p><p class="hint">Start one with a title and '
                 'the evidence: a folder on this computer or uploaded files.</p>'
                 '<p><a class="btn" href="/cases/new">New investigation</a></p></div>')
    loose = _unfiled(data_dir)
    unfiled = (f'<p class="hint">{loose} earlier analys{"is is" if loose == 1 else "es are"} not part of an investigation: '
               '<a href="/compare">see them under Compare reports</a>, or add one to a case with its case page&rsquo;s '
               'Add data and its output folder.</p>' if loose else "")
    body = (f'<style>{CSS}</style>{nav("cases")}'
            '<div class="vs-head"><div><h1>Investigations</h1><p class="hint">Every case, its phase and what it needs from you.</p></div>'
            '<div class="btnrow"><a class="btn" href="/cases/new">New investigation</a></div></div>'
            f'<div class="tiles">{tiles}</div>{filters if everything else ""}{table}{unfiled}'
            '<p class="hint"><a href="/analyze">Analyze files without a case</a> · <a href="/settings">Security Assistant settings</a>'
            ' · <a href="/branding">Branding</a> · <a href="/team">Team and SLA targets</a>'
            + (f' · You are {html.escape(me)}' if me else "") + '</p>')
    req.send(200, page("Investigations", body))


def new(req):
    """GET /cases/new: the analysis form, as a new investigation."""
    upload.page(req, case={})


def _case_or_404(req, case_id: str):
    case = cases.load(req.app.data_dir, case_id)
    if case is None:
        req.send_text(404, "No such investigation")
    return case


def add_data(req, case_id: str):
    """GET /cases/<id>/add: the analysis form, adding evidence to this case."""
    case = _case_or_404(req, case_id)
    if case is not None:
        upload.page(req, case=case)


def _analyses(req, case: dict) -> str:
    items = []
    for n, run_id in reversed(list(enumerate(case.get("analyses") or [], 1))):
        out = req.app.run_out(run_id)
        if not os.path.isdir(out):
            items.append(f'<li>#{n} <span class="hint">{html.escape(run_id)} (no longer on this server)</span></li>')
            continue
        explorer = (f' · <a href="/runs/{run_id}/explorer.html" target="_blank" rel="noopener">Open Explorer</a>'
                    if os.path.exists(os.path.join(out, "explorer.html")) else "")
        items.append(f'<li><b>#{n}</b> <a href="/runs/{run_id}/">Results</a>{explorer}'
                     f'<div class="hint">{html.escape(run_id)}</div></li>')
    for cid in reversed(case.get("comparisons") or []):
        items.append(f'<li><a href="/compare/{html.escape(cid)}/">Comparison of the sites</a>'
                     f'<div class="hint">{html.escape(cid)}</div></li>')
    if not items:
        return '<p class="hint">No analysis yet.</p>'
    return f'<ul class="plain">{"".join(items)}</ul>'


LEADS = 5
_leads_cache: dict[str, tuple[float, list[dict]]] = {}
_leads_lock = threading.Lock()


def leads(out: str, limit: int = LEADS) -> list[dict]:
    """The hosts to look at first in an analysis: those with indicators of compromise, then by
    priority and score. Read from its results.json once per change of the file."""
    path = os.path.join(out, "results.json")
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return []
    with _leads_lock:
        hit = _leads_cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1][:limit]
    try:
        with open(path, encoding="utf-8") as fh:
            hosts = json.load(fh).get("hosts") or []
    except (OSError, ValueError, AttributeError):
        return []
    keep = [h for h in hosts if isinstance(h, dict) and h.get("host")
            and (h.get("indicators") or h.get("priority") in ("P1", "P2") or h.get("internet_exposed"))]
    keep.sort(key=lambda h: (not h.get("indicators"), h.get("priority") or "P9", -(h.get("max_score") or 0), h["host"]))
    top = [{k: h.get(k) for k in ("host", "hostname", "priority", "max_score", "indicators", "internet_exposed", "findings")}
           for h in keep[:20]]
    with _leads_lock:
        _leads_cache[path] = (mtime, top)
    return top[:limit]


def _why(h: dict) -> str:
    bits = []
    if h.get("indicators"):
        bits.append(f'{h["indicators"]} indicator match{"es" if h["indicators"] != 1 else ""}')
    if h.get("internet_exposed"):
        bits.append("reachable from the internet")
    if h.get("priority"):
        bits.append(f'{h["priority"]}, score {h.get("max_score") or 0:g}')
    return ", ".join(bits)


def _pin_form(app, case_id: str, host: str, why: str, unpin: bool = False) -> str:
    return (f'<form method="post" action="/cases/{case_id}/{"unpin" if unpin else "pin"}">'
            f'<input type="hidden" name="csrf" value="{app.csrf}"><input type="hidden" name="host" value="{html.escape(host)}">'
            + ("" if unpin else f'<input type="hidden" name="why" value="{html.escape(why)}">')
            + f'<button type="submit" class="link">{"Unpin" if unpin else "Pin to case"}</button></form>')


def _leads_card(req, case: dict) -> str:
    """Start here: the top hosts of the latest analysis, each with Explorer links and a pin."""
    app, case_id = req.app, case["id"]
    pinned = {p.get("host"): p for p in case.get("pins") or [] if (p.get("kind") or "host") == "host"}
    latest = next((r for r in reversed(case.get("analyses") or []) if os.path.isdir(app.run_out(r))), None)
    rows = []
    top = leads(app.run_out(latest)) if latest else []
    explorer = latest and os.path.exists(os.path.join(app.run_out(latest), "explorer.html"))
    closed = case.get("status") == "closed"

    def links(host: str) -> str:
        if not explorer:
            return ""
        q = html.escape(host)
        return (f'<a href="/runs/{latest}/explorer.html#host={q}" target="_blank" rel="noopener">Host</a> · '
                f'<a href="/runs/{latest}/explorer.html#investigate={q}" target="_blank" rel="noopener">Investigate</a>')

    for p in case.get("pins") or []:
        if (p.get("kind") or "host") != "host":
            continue                               # other kinds have their own card
        host = p.get("host", "")
        rows.append(f'<tr><td><b>{html.escape(host)}</b> <span class="tag hot">Pinned</span>'
                    f'<div class="hint">{html.escape(p.get("why") or "")}</div></td><td>{links(host)}</td>'
                    f'<td>{"" if closed else _pin_form(app, case_id, host, "", unpin=True)}</td></tr>')
    for h in top:
        if h["host"] in pinned:
            continue
        why = _why(h)
        name = f' <span class="hint">{html.escape(h["hostname"])}</span>' if h.get("hostname") else ""
        tags = [(h["priority"], h["priority"] == "P1")] if h.get("priority") else []
        tags += [("IOC match", True)] if h.get("indicators") else []
        tags += [("Internet-facing", False)] if h.get("internet_exposed") else []
        tags = "".join(f'<span class="tag{" hot" if hot else ""}">{html.escape(t)}</span>' for t, hot in tags)
        rows.append(f'<tr><td><b>{html.escape(h["host"])}</b>{name}<div>{tags}</div></td><td>{links(h["host"])}</td>'
                    f'<td>{"" if closed else _pin_form(app, case_id, h["host"], why)}</td></tr>')
    if not rows:
        if not latest:
            return ""
        return ('<section class="card"><h2>Start here</h2><p class="hint">No host stands out in the latest analysis: '
                'no indicator matches, nothing P1 or P2 or reachable from the internet. Open its Results to look further.</p></section>')
    return ('<section class="card"><h2>Start here: top leads</h2>'
            '<p class="hint">From the latest analysis: indicator matches first, then priority. Pin the hosts that matter '
            'to keep them on the case.</p>'
            f'<table class="leads"><tbody>{"".join(rows)}</tbody></table></section>')


def _close_card(req, case: dict) -> str:
    app, case_id = req.app, case["id"]
    if case.get("status") == "closed":
        outcome = cases.OUTCOMES.get(case.get("outcome") or "", "")
        summary = "".join(f"<p>{html.escape(p).replace(chr(10), '<br>')}</p>"
                          for p in (case.get("summary") or "").split("\n\n") if p.strip())
        return (f'<section class="card"><h2>Closed: {html.escape(outcome)}</h2>{summary}'
                f'<p class="hint">Closed {_when(case.get("closed"))}.</p>'
                f'<form method="post" action="/cases/{case_id}/reopen"><input type="hidden" name="csrf" value="{app.csrf}">'
                '<button type="submit" class="btn secondary">Reopen</button></form></section>')
    if case.get("phase") != "remediation":
        return ""
    options = '<option value="">Choose…</option>' + "".join(
        f'<option value="{k}">{html.escape(v)}</option>' for k, v in cases.OUTCOMES.items())
    return (f'<section class="card" id="close"><h2>Close the case</h2>'
            f'<form method="post" action="/cases/{case_id}/close"><input type="hidden" name="csrf" value="{app.csrf}">'
            + (f'<p class="alert">{n} task{"s" if n != 1 else ""} still open</p>' if (n := len(cases.open_tasks(case))) else "")
            + f'<label class="f" for="outcome">Outcome</label><select id="outcome" name="outcome" required>{options}</select>'
            f'<label class="f" for="summary">Summary</label>'
            f'<textarea id="summary" name="summary" rows="3" maxlength="{cases.DESCRIPTION_MAX}" '
            'placeholder="What was found and what was done about it"></textarea>'
            '<div class="btnrow" style="justify-content:flex-end;margin-top:8px"><button type="submit" class="btn">Close case</button></div>'
            '</form></section>')


def view(req, case_id: str, error: str = ""):
    """GET /cases/<id>/: the case: phase, analyses, details and timeline in the main column; close and notes beside it."""
    case = _case_or_404(req, case_id)
    if case is None:
        return
    app, phase, status = req.app, case.get("phase", "intake"), case.get("status", "open")
    at = cases.PHASE_KEYS.index(phase) if phase in cases.PHASE_KEYS else 0
    steps = "".join(
        f'<li class="{"done" if k < at or phase == "closed" else "now" if k == at else ""}"'
        f'{" aria-current=step" if k == at else ""}>{label.replace("Remediation", "Remedi&shy;ation")}</li>'
        for k, (_, label) in enumerate(cases.PHASES))
    meta = [_pill(status), f'{html.escape(case.get("severity", ""))} severity']
    for key, label in (("network", ""), ("owner", "Owner: "), ("ticket", "Ref: ")):
        if case.get(key):
            meta.append(f"{label}{html.escape(case[key])}")
    meta.append(f'Assigned: {html.escape(case["assignee"])}' if case.get("assignee") else "Unassigned")
    meta.append(f'Opened {_when(case.get("opened"))}')
    clock, kind = _sla_meta(sla.status(case, sla.targets(app.data_dir)))
    if clock:
        meta.append(f'<span class="sla-{kind}">{html.escape(clock)}</span>')
    running = _job_running(app.data_dir, case)
    if not running:
        case = cases.load(app.data_dir, case_id) or case
        status = case.get("status", status)
    events = cases.timeline(app.data_dir, case_id)
    failed = next((e for e in events if e.get("kind") == "event" and e["text"].startswith("Analysis failed")), None)
    alert = (f'<div class="alert" role="alert"><b>{html.escape(failed["text"])}</b> '
             f'<a href="/cases/{case_id}/add">Add data</a> to try again.</div>'
             if status == "attention" and failed else "")
    nxt = cases.next_phase(case)
    actions = ([f'<a class="btn secondary" href="/cases/{case_id}/add">Add data</a>']
               if status != "closed" and not running else [])
    if nxt:
        actions.append(f'<form method="post" action="/cases/{case_id}/phase" style="border:0;padding:0;margin:0">'
                       f'<input type="hidden" name="csrf" value="{app.csrf}"><input type="hidden" name="phase" value="{nxt}">'
                       f'<button type="submit" class="btn">Move to {cases.phase_label(nxt)}</button></form>')
    timeline = "".join(
        f'<li class="{html.escape(e.get("kind", "event"))}"><time datetime="{html.escape(e.get("at", ""))}">'
        f'{_when(e.get("at"))}</time><span>{(html.escape(e["by"]) + ": ") if e.get("by") else ""}{html.escape(e["text"])}</span></li>'
        for e in events)
    about = "".join(f"<p>{html.escape(p).replace(chr(10), '<br>')}</p>"
                    for p in (case.get("description") or "").split("\n\n") if p.strip())
    body = (f'<style>{CSS}</style>{nav()}'
            f'<p class="hint"><a href="/">Investigations</a> / {case_id}</p>'
            f'<div class="vs-head"><div><h1>{html.escape(case.get("title", ""))}</h1>'
            f'<div class="meta"><span class="cid">{case_id}</span>{"<span>·</span>".join(f"<span>{m}</span>" for m in meta)}</div></div>'
            f'<div class="btnrow">{"".join(actions)}</div></div>'
            f'<ol class="stepper" aria-label="Phase">{steps}</ol>{error_html(error)}{alert}'
            + _cards(req, case, "top") +
            '<div class="cols"><div class="main">'
            + (f'<section class="card"><h2>Analysis running</h2><div id="job" aria-live="polite">{_job_html(case)}</div></section>'
               if running else "")
            + ("" if running else _leads_card(req, case))
            + _cards(req, case, "main", before=50)
            + f'<section class="card"><h2>Analyses</h2>{_analyses(req, case)}</section>'
            + (f'<section class="card"><h2>What happened and what is in scope</h2>{about}</section>' if about else "")
            + _cards(req, case, "main", after=50)
            + f'<section class="card"><h2>Timeline</h2><ul class="plain timeline">{timeline}</ul></section>'
            + '</div><aside>' + ("" if running else _close_card(req, case)) + _cards(req, case, "aside") +
            f'<section class="card"><h2><label for="note">Add a note</label></h2>'
            f'<form method="post" action="/cases/{case_id}/notes"><input type="hidden" name="csrf" value="{app.csrf}">'
            f'<textarea id="note" name="note" rows="3" maxlength="{cases.NOTE_MAX}" placeholder="What you found, decided or still need to check"></textarea>'
            '<div class="btnrow" style="justify-content:flex-end;margin-top:8px"><button type="submit" class="btn secondary">Save note</button></div></form></section>'
            '</aside></div>' + (STATUS_SCRIPT if running else ""))
    req.send(200, page(f'{case_id} {case.get("title", "")}', body))


def status(req, case_id: str):
    """GET /cases/<id>/status: whether an analysis is still running, and its progress (HTML)."""
    case = cases.load(req.app.data_dir, case_id)
    if case is None:
        return req.send_json(404, {"error": "No such investigation"})
    running = _job_running(req.app.data_dir, case)
    body = {"running": running, "phase": case.get("phase"), "status": case.get("status"),
            "job": case.get("job") or {}}
    if running:
        body["html"] = _job_html(case)
    req.send_json(200, body, {"Cache-Control": "no-store"})


def _post(req, case_id: str) -> dict | None:
    """A small form posted from a case page: its fields when the token is right, else None
    (the refusal is sent)."""
    form = req.read_form()
    if form is None or not req.app.csrf_ok(form.get("csrf", "")):
        req.send_text(403, "Forbidden")
        return None
    if cases.load(req.app.data_dir, case_id) is None:
        req.send_text(404, "No such investigation")
        return None
    return form


def note(req, case_id: str):
    """POST /cases/<id>/notes: add a note to the timeline."""
    form = _post(req, case_id)
    if form is None:
        return
    try:
        cases.add_note(req.app.data_dir, case_id, form.get("note", ""), analyst(req))
    except cases.CaseError as exc:
        return view(req, case_id, str(exc))
    req.redirect(f"/cases/{case_id}/")


def phase(req, case_id: str):
    """POST /cases/<id>/phase: move the case on (Triage to Remediation)."""
    form = _post(req, case_id)
    if form is None:
        return
    try:
        cases.set_phase(req.app.data_dir, case_id, form.get("phase", ""))
    except cases.CaseError as exc:
        return view(req, case_id, str(exc))
    req.redirect(f"/cases/{case_id}/")


def _act(req, case_id: str, do):
    form = _post(req, case_id)
    if form is None:
        return
    try:
        do(form)
    except cases.CaseError as exc:
        return view(req, case_id, str(exc))
    req.redirect(f"/cases/{case_id}/")


def pin(req, case_id: str):
    """POST /cases/<id>/pin: keep a host on the case as a lead."""
    _act(req, case_id, lambda f: cases.pin(req.app.data_dir, case_id, f.get("value") or f.get("host", ""),
                                           f.get("why", ""), f.get("kind") or "host", f.get("when", ""),
                                           f.get("source", ""), by=analyst(req)))


def unpin(req, case_id: str):
    """POST /cases/<id>/unpin."""
    _act(req, case_id, lambda f: cases.unpin(req.app.data_dir, case_id, f.get("value") or f.get("host", ""),
                                             f.get("kind") or "host", by=analyst(req)))


def close(req, case_id: str):
    """POST /cases/<id>/close: outcome and summary; the case goes to Report & close."""
    def do(f):
        cases.close(req.app.data_dir, case_id, f.get("outcome", ""), f.get("summary", ""))
        from ..case_report import save_final
        try:
            save_final(req.app.data_dir, case_id)     # the final incident report, kept with the case
        except OSError:
            import traceback
            traceback.print_exc()                     # the case is closed; the report is still served live
    _act(req, case_id, do)


def reopen(req, case_id: str):
    """POST /cases/<id>/reopen: back to Remediation (or Intake if it has no analysis)."""
    _act(req, case_id, lambda f: cases.reopen(req.app.data_dir, case_id))
