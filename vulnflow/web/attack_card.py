"""The ATT&CK card on a case page: the MITRE ATT&CK techniques of the case's latest analysis, with
how many hosts each was seen on and a link to its page on attack.mitre.org."""
from __future__ import annotations

import html
import json
import os
import threading

from .. import attack
from .cases_page import card

_cache: dict[str, tuple[float, list[dict]]] = {}
_lock = threading.Lock()


def case_techniques(out_dir: str) -> list[dict]:
    """[{"id", "name", "url", "hosts": [addresses], "count"}] from an analysis's results.json, in
    the order of attack.TECHNIQUES. Read once per change of the file; [] when there is none."""
    path = os.path.join(out_dir, "results.json")
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return []
    with _lock:
        hit = _cache.get(path)
    if hit and hit[0] == mtime:
        return [dict(t, hosts=list(t["hosts"])) for t in hit[1]]
    try:
        with open(path, encoding="utf-8") as fh:
            res = json.load(fh)
        seen = res.get("attack")
        if not isinstance(seen, dict):
            seen = attack.summarize(res)            # results.json from before the tags
    except (OSError, ValueError, AttributeError, TypeError):
        return []
    rows = [{"id": tid, "name": str(row.get("name") or ""), "url": attack.url(tid),
             "hosts": [str(h) for h in row.get("hosts") or ()], "count": int(row.get("count") or 0)}
            for tid, row in seen.items() if isinstance(row, dict)]
    with _lock:
        _cache[path] = (mtime, rows)
    return [dict(t, hosts=list(t["hosts"])) for t in rows]


@card("aside", 60)
def attack_card(req, case: dict) -> str:
    app = req.app
    latest = next((r for r in reversed(case.get("analyses") or []) if os.path.isdir(app.run_out(r))), None)
    if not latest:
        return ""
    rows = case_techniques(app.run_out(latest))
    if not rows:
        return ('<section class="card"><h2>ATT&amp;CK</h2><p class="hint">No ATT&amp;CK techniques in the '
                'latest analysis.</p></section>')
    items = "".join(
        f'<li><a href="{html.escape(t["url"])}" target="_blank" rel="noopener">{html.escape(t["id"])}</a> '
        f'{html.escape(t["name"])}<div class="hint">{len(t["hosts"])} host{"" if len(t["hosts"]) == 1 else "s"}'
        f', seen {t["count"]} time{"" if t["count"] == 1 else "s"}</div></li>'
        for t in rows)
    return ('<section class="card"><h2>ATT&amp;CK</h2>'
            '<p class="hint">Techniques the latest analysis is consistent with. Leads, not proof.</p>'
            f'<ul class="plain">{items}</ul></section>')
