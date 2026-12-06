"""Observables: the indicators, hosts and CVEs seen across investigations, the watchlist, and the
Related cases card on a case page (vulnflow/observables.py does the work)."""
from __future__ import annotations

import html
from urllib.parse import quote, urlencode

from .. import observables as obs
from .cases_page import CSS, _pill, card
from .pages import error_html, nav, page

SORTS = {"cases": "Most cases", "last": "Last seen"}
SHOWN = 500            # rows on the page; /observables.json has them all
SHARED_SHOWN = 6       # shared values listed per related case

PAGE_CSS = """
.obs-val{font-family:ui-monospace,monospace;font-size:.88rem;overflow-wrap:anywhere}
table.cases td.num{text-align:right}table.cases form{display:inline;border:0;padding:0;margin:0}
.obs-cases a{white-space:nowrap}.obs-cases div{margin-bottom:3px}
.watchform{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.watchform input,.watchform select{padding:6px 8px;font:inherit;min-height:36px;box-sizing:border-box;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:var(--radius)}
.watchform input[name=value]{flex:1 1 220px}.watchform input[name=source_url]{flex:1 1 200px}
.watchform button{margin:0;min-height:36px;padding:0 14px}
"""


def _query(req) -> tuple[str, str, str]:
    q = (req.query.get("q", [""])[0] or "").strip()
    kind = req.query.get("type", [""])[0]
    sort = req.query.get("sort", ["cases"])[0]
    return q, kind if kind in obs.LABELS else "", sort if sort in SORTS else "cases"


def _rows(req) -> tuple[list[dict], list[dict]]:
    """Every observable (with whether it is watched) and those matching the page's filters."""
    data_dir = req.app.data_dir
    q, kind, sort = _query(req)
    watched = obs.watched(data_dir)
    every = [{**o, "watched": (("ip" if o["type"] == "host" else o["type"]), o["value"]) in watched}
             for o in obs.collect(data_dir, req.app.run_out)]
    needle = q.lower()
    rows = [o for o in every if (not kind or o["type"] == kind)
            and (not needle or needle in o["value"].lower()
                 or any(needle in f'{c["id"]} {c["title"]}'.lower() for c in o["cases"]))]
    if sort == "last":
        rows.sort(key=lambda o: o["last_seen"], reverse=True)
    return every, rows


def _watchable(o: dict) -> bool:
    try:
        obs.checked(o["type"], o["value"])
    except obs.ObservableError:
        return False
    return True


def _form(app, action: str, kind: str, value: str, label: str, back: str) -> str:
    return (f'<form method="post" action="/observables/{action}"><input type="hidden" name="csrf" value="{app.csrf}">'
            f'<input type="hidden" name="type" value="{html.escape(kind)}"><input type="hidden" name="value" value="{html.escape(value)}">'
            f'<input type="hidden" name="back" value="{html.escape(back)}">'
            f'<button type="submit" class="link">{label}</button></form>')


def _day(stamp: str) -> str:
    return f'<span title="{html.escape(stamp)}">{html.escape(stamp[:10])}</span>' if stamp else ""


def _watchlist_card(app, back: str) -> str:
    rows = obs.watchlist(app.data_dir)
    options = "".join(f'<option value="{k}">{html.escape(obs.LABELS[k])}</option>' for k in obs.WATCHABLE)

    def source(url: str) -> str:
        return f'<a href="{html.escape(url)}" rel="noopener noreferrer" target="_blank">Source</a>' if url else ""

    items = "".join(
        f'<tr><td>{html.escape(obs.LABELS.get(r["type"], r["type"]))}</td><td class="obs-val">{html.escape(r["indicator"])}</td>'
        f'<td>{source(r["source_url"])}</td>'
        f'<td>{_form(app, "unwatch", r["type"], r["indicator"], "Remove", back)}</td></tr>' for r in rows)
    listing = (f'<table class="leads"><tbody>{items}</tbody></table>' if rows
               else '<p class="hint">Nothing watched yet.</p>')
    return ('<section class="card" id="watchlist"><h2>Watchlist</h2>'
            '<p class="hint">Every new case analysis also looks for these, as an extra IOC list. '
            'Earlier analyses are not changed.</p>'
            f'<form class="watchform" method="post" action="/observables/watch"><input type="hidden" name="csrf" value="{app.csrf}">'
            f'<input type="hidden" name="back" value="{html.escape(back)}">'
            f'<select name="type" aria-label="Type">{options}</select>'
            '<input type="text" name="value" required maxlength="300" placeholder="Indicator" aria-label="Indicator">'
            '<input type="url" name="source_url" maxlength="500" placeholder="Source link (optional)" aria-label="Source link">'
            f'<button type="submit" class="btn secondary">Watch</button></form>{listing}</section>')


def view(req, error: str = ""):
    """GET /observables: every observable across cases, searchable, with the watchlist."""
    app = req.app
    q, kind, sort = _query(req)
    every, rows = _rows(req)
    back = "/observables" + (("?" + urlencode({k: v for k, v in (("q", q), ("type", kind), ("sort", sort)) if v}))
                             if (q or kind or sort != "cases") else "")
    recurring = sum(1 for o in every if o["recurring"])
    tiles = (f'<div class="tile"><b>{len(every)}</b><span>Observables</span></div>'
             f'<div class="tile"><b>{recurring}</b><span>In 2 or more cases</span></div>'
             f'<div class="tile"><b>{len(obs.watchlist(app.data_dir))}</b><span>Watched</span></div>')
    types = '<option value="">All types</option>' + "".join(
        f'<option value="{k}"{" selected" if k == kind else ""}>{html.escape(v)}</option>' for k, v in obs.LABELS.items())
    sorts = "".join(f'<option value="{k}"{" selected" if k == sort else ""}>{v}</option>' for k, v in SORTS.items())
    filters = (f'<form class="filters" method="get" action="/observables" role="search">'
               f'<input type="search" name="q" value="{html.escape(q)}" placeholder="Search value, case ID or title" aria-label="Search observables">'
               f'<select name="type" aria-label="Type">{types}</select>'
               f'<select name="sort" aria-label="Sort by">{sorts}</select>'
               '<button type="submit" class="btn secondary">Show</button></form>')

    def row(o: dict) -> str:
        tags = ('<span class="tag hot">Recurring</span>' if o["recurring"] else "") + (
            '<span class="tag">Watched</span>' if o["watched"] else "")
        linked = "".join(f'<div><a href="/cases/{html.escape(c["id"])}/">{html.escape(c["id"])}</a> '
                         f'{html.escape(c["title"])} {_pill(c["status"])}</div>' for c in o["cases"])
        action = ("" if o["watched"] or not _watchable(o)
                  else _form(app, "watch", o["type"], o["value"], "Watch", back))
        return (f'<tr><td>{html.escape(obs.LABELS.get(o["type"], o["type"]))}</td>'
                f'<td><span class="obs-val">{html.escape(o["value"])}</span><div>{tags}</div></td>'
                f'<td class="obs-cases">{linked}</td><td>{_day(o["first_seen"])}</td><td>{_day(o["last_seen"])}</td>'
                f'<td class="num">{o["count"]}</td><td>{action}</td></tr>')

    if rows:
        more = (f'<p class="hint">Showing the first {SHOWN} of {len(rows)}. Narrow the search, or get them all from '
                f'<a href="/observables.json">observables.json</a>.</p>' if len(rows) > SHOWN else "")
        table = ('<div class="tablewrap"><table class="cases"><thead><tr><th>Type</th><th>Value</th><th>Cases</th>'
                 '<th>First seen</th><th>Last seen</th><th>Seen</th><th><span class="hint">Watch</span></th></tr></thead>'
                 f'<tbody>{"".join(row(o) for o in rows[:SHOWN])}</tbody></table></div>{more}')
    elif every:
        table = '<p class="empty">No observables match. <a href="/observables">Show all</a></p>'
    else:
        table = ('<div class="empty"><p><b>No observables yet.</b></p><p class="hint">They come from the indicator '
                 'matches, hosts with indicators and P1 or P2 CVEs of each case&rsquo;s analyses, and from its pins.</p></div>')
    body = (f'<style>{CSS}{PAGE_CSS}</style>{nav("observables")}'
            '<div class="vs-head"><div><h1>Observables</h1><p class="hint">Indicators, hosts and CVEs across all '
            'investigations. Values seen in 2 or more cases are marked recurring.</p></div></div>'
            f'{error_html(error)}<div class="tiles">{tiles}</div>{filters if every else ""}{table}'
            f'<div style="margin-top:18px">{_watchlist_card(app, back)}</div>'
            '<p class="hint"><a href="/observables.json">observables.json</a> for scripts.</p>')
    req.send(200, page("Observables", body))


def json_view(req):
    """GET /observables.json: the same list (all of it, with the page's filters) and the watchlist."""
    _, rows = _rows(req)
    req.send_json(200, {"observables": rows, "watchlist": obs.watchlist(req.app.data_dir)},
                  {"Cache-Control": "no-store"})


def _change(req, do):
    form = req.read_form()
    if form is None or not req.app.csrf_ok(form.get("csrf", "")):
        return req.send_text(403, "Forbidden")
    try:
        do(form)
    except obs.ObservableError as exc:
        return view(req, str(exc))
    back = form.get("back") or ""
    req.redirect(back if back == "/observables" or back.startswith("/observables?") else "/observables")


def watch(req):
    """POST /observables/watch: add an indicator to the watchlist (form: type, value, optional source_url)."""
    _change(req, lambda f: obs.watch(req.app.data_dir, f.get("type", ""), f.get("value", ""), f.get("source_url", "")))


def unwatch(req):
    """POST /observables/unwatch: take an indicator off the watchlist (form: type, value)."""
    _change(req, lambda f: obs.unwatch(req.app.data_dir, f.get("type", ""), f.get("value", "")))


@card("main", 70)
def related_card(req, case: dict) -> str:
    """Related cases: other cases sharing observables with this one, and which values. Hidden when none."""
    found = obs.related(req.app.data_dir, case["id"], req.app.run_out)
    if not found:
        return ""
    items = []
    for r in found:
        c = r["case"]
        shared = sorted(r["shared"], key=lambda kv: kv[0] == "cve")      # indicators and pins before CVEs
        values = ", ".join(
            f'<a href="/observables?{html.escape(urlencode({"q": v}))}">{html.escape(v)}</a>'
            + ("" if k == "cve" else f' <span class="hint">{html.escape(obs.LABELS.get(k, k).lower())}</span>')
            for k, v in shared[:SHARED_SHOWN])
        extra = f' and {len(shared) - SHARED_SHOWN} more' if len(shared) > SHARED_SHOWN else ""
        items.append(f'<li><a href="/cases/{quote(c["id"])}/"><b>{html.escape(c["id"])}</b></a> '
                     f'{html.escape(c["title"])} {_pill(c["status"])}'
                     f'<div class="hint">Shares {values}{extra}</div></li>')
    return ('<section class="card"><h2>Related cases</h2>'
            '<p class="hint">Other investigations that saw the same indicators, hosts or CVEs. '
            '<a href="/observables">All observables</a></p>'
            f'<ul class="plain">{"".join(items)}</ul></section>')
