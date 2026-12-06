"""The incident report of a case and its exports (vulnflow/case_report.py builds them): the routes
under /cases/<id>/ and the "Incident report" card beside the case. A closed case serves the final
versions saved when it was closed; an open one a draft built on each request."""
from __future__ import annotations

import html
import os

from .. import case_report, cases
from .cases_page import card
from .runs import SAVED_SANDBOX

TYPES = {".html": "text/html; charset=utf-8", ".md": "text/markdown; charset=utf-8",
         ".csv": "text/csv; charset=utf-8", ".json": "application/json"}


def output(req, case_id: str, name: str):
    """GET /cases/<id>/<name>: report.html (shown in the browser), report.md, iocs.csv,
    iocs.stix.json or evidence-manifest.csv (downloaded)."""
    data_dir = req.app.data_dir
    case = cases.load(data_dir, case_id)
    if case is None or name not in case_report.OUTPUTS:
        return req.send_text(404, "Not found")
    saved = case_report.saved_path(data_dir, case_id, name)
    if case.get("status") == "closed" and os.path.isfile(saved):
        with open(saved, encoding="utf-8") as fh:
            text = fh.read()
    else:
        text = case_report.build(data_dir, case, name)
    headers = {"Cache-Control": "no-store"}
    if name == "report.html":
        headers["Content-Security-Policy"] = SAVED_SANDBOX      # text from logs runs in an opaque origin
    else:
        headers["Content-Disposition"] = f'attachment; filename="{case_id}-{name}"'
    req.send(200, text, TYPES[os.path.splitext(name)[1]], headers)


@card("aside", 30)
def report_card(req, case: dict) -> str:
    """Links to the report and exports, from Remediation on; marked final once the case is closed."""
    closed = case.get("status") == "closed"
    if not closed and case.get("phase") != "remediation":
        return ""
    base = f'/cases/{case["id"]}/'
    opens = ' target="_blank" rel="noopener"'
    links = "".join(
        f'<li><a href="{base}{name}"{opens if name == "report.html" else " download"}>'
        f'{html.escape(label)}</a></li>' for name, label in case_report.OUTPUTS.items())
    note = ("Final: saved with the case when it was closed." if closed
            else "Draft: it changes until the case is closed, when the final version is saved with the case.")
    return (f'<section class="card"><h2>Incident report{" (final)" if closed else ""}</h2>'
            f'<p class="hint">{note}</p><ul class="plain">{links}</ul></section>')
