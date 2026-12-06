"""Pin to case from the Explorer: a run's explorer.html, sent by this server for a run that belongs to
an open case, gets the case's id and this server's CSRF token in <meta name="vulnscope-case"> and the
small casepin.js; its "Pin to case" buttons post to POST /cases/<id>/pin.json. Opened from disk, or
for a reopened report (an opaque origin that can't post here), the page has neither and shows no pin
controls."""
from __future__ import annotations

import html
import json

from .. import cases
from .cases_page import analyst
from .pages import asset

META = '<meta name="vulnscope-case" content="{}">'


def head(req, run_id: str, marker) -> bytes:
    """What to add to the Explorer's <head> for this run: nothing unless it belongs to an open case."""
    if marker is not None:
        return b""
    case = cases.case_of_run(req.app.data_dir, run_id)
    if not case or case.get("status") == "closed":
        return b""
    info = json.dumps({"id": case["id"], "run": run_id, "csrf": req.app.csrf}, separators=(",", ":"))
    return (META.format(html.escape(info)) + "<script>" + asset("casepin.js") + "</script>").encode()


def pin(req, case_id: str):
    """POST /cases/<id>/pin.json: {csrf, kind, value, why, when, source (run id)} → {ok, pins, added}."""
    body = req.read_json()
    if body is None:
        return req.send_json(403, {"error": "Forbidden. Reload the page and try again."})
    data_dir = req.app.data_dir
    case = cases.load(data_dir, case_id)
    if case is None:
        return req.send_json(404, {"error": "No such investigation."})
    if case.get("status") == "closed":
        return req.send_json(409, {"error": f"{case_id} is closed. Reopen it to pin more."})
    fields = {k: body.get(k) if isinstance(body.get(k), str) else "" for k in ("kind", "value", "why", "when", "source")}
    if fields["source"] not in (case.get("analyses") or []):
        return req.send_json(400, {"error": f"This analysis is not part of {case_id}."})
    kind, value = fields["kind"] or "host", fields["value"].strip()
    before = len(case.get("pins") or [])
    try:
        cases.pin(data_dir, case_id, value, fields["why"], kind, fields["when"], fields["source"], by=analyst(req))
    except cases.CaseError as exc:
        return req.send_json(400, {"error": str(exc)})
    pins = (cases.load(data_dir, case_id) or {}).get("pins") or []
    req.send_json(200, {"ok": True, "case": case_id, "pins": len(pins), "added": len(pins) > before}, {"Cache-Control": "no-store"})
