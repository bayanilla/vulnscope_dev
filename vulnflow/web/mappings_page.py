"""Column mappings for log layouts the fallback reader had to work out (vulnflow/mappings.py).

On a run's page: a card for each file read by a guessed mapping, where the analyst checks which
column holds which field, corrects it if needed and approves it; later files with the same layout
are then read with it. /mappings lists the saved mappings and retires one that is no longer wanted.
"""
from __future__ import annotations

import html

from .. import mappings
from ..llm import LLMError, load_results
from ..parsers import layout as lay
from .pages import FORM_PAGE_CSS, error_html, page

CARD_CSS = """
.mapping-card{border:1px solid var(--line,#3a3f47);border-radius:8px;padding:12px 16px;margin:16px 0}
.mapping-card h2{margin-top:0}.mapping-card table{border-collapse:collapse;margin:8px 0}
.mapping-card td,.mapping-card th{padding:3px 10px 3px 0;text-align:left;vertical-align:middle}
.mapping-card .guess{color:#b9770e;font-size:.9em}.mapping-card .ok{color:#2e8b57}
"""


def _options(columns: list[str], mode: str, chosen) -> str:
    opts = ['<option value="">(not in this file)</option>']
    for i, name in enumerate(columns):
        value = str(i) if mode == "table" else name
        sel = " selected" if chosen is not None and str(chosen) == value else ""
        opts.append(f'<option value="{html.escape(value)}"{sel}>{html.escape(name)}</option>')
    return "".join(opts)


def _form(csrf: str, run_id: str, idx: int, item: dict) -> str:
    layout = item["layout"]
    cols = layout.get("columns") or lay.columns(layout)
    guessed = set(layout.get("guessed") or [])
    rows = []
    for field in lay.FIELDS:
        mark = ' <span class="guess">guessed from the values</span>' if field in guessed else ""
        rows.append(f'<tr><th><label for="m{idx}-{field}">{lay.LABELS[field]}</label></th>'
                    f'<td><select id="m{idx}-{field}" name="f_{field}">'
                    f'{_options(cols, layout["mode"], layout.get("fields", {}).get(field))}</select>{mark}</td></tr>')
    return (f'<form method="post" action="/runs/{run_id}/mapping">'
            f'<input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="input" value="{idx}">'
            f'<table>{"".join(rows)}</table>'
            f'<label for="m{idx}-name">Name for this layout</label> '
            f'<input id="m{idx}-name" name="name" type="text" maxlength="{mappings.NAME_MAX}" '
            f'value="{html.escape(item["file"])}"> '
            '<button type="submit">Approve this mapping</button></form>')


def card(req, run_id: str, results: dict | None) -> str:
    """The run page's card for files read by a guessed (or saved) mapping; empty when there are none."""
    if not results:
        return ""
    items = [(i, item) for i, item in enumerate(results.get("inputs", []))
             if isinstance(item.get("layout"), dict)]
    if not items:
        return ""
    saved = mappings.load_all()
    parts = []
    for i, item in items:
        layout = item["layout"]
        name = html.escape(item["file"])
        if layout.get("status") == "approved":
            parts.append(f'<p><b>{name}</b>: read with the approved mapping '
                         f'"{html.escape(str(layout.get("name", "")))}" (version {int(layout.get("version", 1))}).</p>')
            continue
        live = mappings.find(str(layout.get("fingerprint", "")), saved)
        done = (f'<p class="ok">Approved as "{html.escape(live.get("name", ""))}" version {live.get("version", 1)}: '
                'later files with this layout are read with it. You can still correct it below '
                '(that saves a new version).</p>' if live else "")
        guessed = layout.get("guessed") or []
        how = ("from the column names" if not guessed else "partly from what the values look like")
        parts.append(f'<h3>{name}</h3><p>No reader knows this layout, so its columns were worked out {how}. '
                     f'The results above use this guess. Check it, correct anything wrong and approve it.</p>'
                     f'{done}{_form(req.app.csrf, run_id, i, item)}')
    return (f'<style>{CARD_CSS}</style><section class="mapping-card" aria-labelledby="mapping-title">'
            '<h2 id="mapping-title">Log layouts read by a guess</h2>'
            f'{"".join(parts)}<p class="hint"><a href="/mappings">Saved column mappings</a></p></section>')


def approve(req, run_id: str):
    """POST /runs/<id>/mapping: approve (or correct) the mapping of one of the run's files."""
    form = req.read_form(20000)
    if form is None:
        return req.send_text(400, "Bad request")
    if not req.app.csrf_ok(form.get("csrf", "")):
        return req.send_text(403, "Forbidden")
    try:
        results = load_results(req.app.run_out(run_id))
        item = results["inputs"][int(form.get("input", ""))]
        layout = item["layout"]
        if not isinstance(layout, dict) or layout.get("status") not in ("guessed", "approved"):
            raise ValueError
    except (OSError, LLMError, ValueError, KeyError, IndexError, TypeError):
        return req.send_text(404, "Not found")
    fields = {f[2:]: v for f, v in form.items() if f.startswith("f_") and v != ""}
    try:
        mappings.approve(layout, fields, form.get("name", ""), item.get("file", ""))
    except mappings.MappingError as exc:
        body = (f"<style>{FORM_PAGE_CSS}</style><h1>Mapping not saved</h1>{error_html(str(exc))}"
                f'<p><a href="/runs/{run_id}/">Back to the results</a></p>')
        return req.send(400, page("Mapping not saved", body))
    req.redirect(f"/runs/{run_id}/#mapping-title")


def view(req, error: str = "", code: int = 200):
    """GET /mappings: the saved mappings."""
    rows = []
    for m in sorted(mappings.load_all(), key=lambda m: (m.get("name", ""), m.get("version", 0))):
        cols = ", ".join(f"{lay.LABELS.get(f, f)}: {html.escape(c)}"
                         for f, c in mappings.describe(mappings.as_layout(m)).items())
        state = (f'retired {html.escape(str(m["retired"]))}' if m.get("retired") else
                 f'<form method="post" action="/mappings/retire" style="display:inline">'
                 f'<input type="hidden" name="csrf" value="{req.app.csrf}">'
                 f'<input type="hidden" name="id" value="{html.escape(str(m.get("id", "")))}">'
                 '<button type="submit" class="secondary">Retire</button></form>')
        rows.append(f'<tr><td>{html.escape(str(m.get("name", "")))}</td><td>{int(m.get("version", 1))}</td>'
                    f'<td>{html.escape(str(m.get("approved", "")))}</td><td>{html.escape(str(m.get("from_file", "")))}</td>'
                    f'<td>{cols}</td><td>{state}</td></tr>')
    table = ('<table><tr><th>Name</th><th>Version</th><th>Approved (UTC)</th><th>First file</th>'
             f'<th>Columns</th><th></th></tr>{"".join(rows)}</table>' if rows
             else "<p>No mappings saved yet. They are added from a run's page, under "
                  "\"Log layouts read by a guess\".</p>")
    body = (f"<style>{FORM_PAGE_CSS} table{{border-collapse:collapse}} td,th{{padding:4px 10px 4px 0;"
            "text-align:left;vertical-align:top}</style><h1>Saved column mappings</h1>"
            "<p>When a log's layout matches a saved mapping, it is read with that mapping instead of a guess. "
            "The newest version that is not retired is used. Only column names are saved, never log values.</p>"
            f'{error_html(error)}{table}<p><a href="/">Investigations</a> · <a href="/analyze">New analysis</a></p>')
    req.send(code, page("Saved column mappings", body))


def retire(req):
    """POST /mappings/retire"""
    form = req.read_form()
    if form is None:
        return req.send_text(400, "Bad request")
    if not req.app.csrf_ok(form.get("csrf", "")):
        return req.send_text(403, "Forbidden")
    if not mappings.retire(form.get("id", "")):
        return view(req, "That mapping was not found or is already retired.", 404)
    req.redirect("/mappings")
