"""Every page and call the upload server answers. A view is ``view(req, *groups)``: ``req`` is the
request (see handler.py), ``groups`` the pattern's groups. GET paths are URL-decoded first; POST
paths are matched exactly as sent. Anything else is a 404."""
from __future__ import annotations

import re

from ..cases import CASE_ID
from ..runname import RUN_ID
from . import branding_page, cases_page, compare_page, folders, mappings_page, runs, settings, upload
from . import pins_page  # noqa: F401  (registers the Leads and Incident timeline cards)
from . import branding_page, cases_page, compare_page, folders, mappings_page, runs, settings, tasks_card, upload
from . import branding_page, case_record_cards, cases_page, compare_page, folders, mappings_page, runs, settings, upload
from . import branding_page, case_report_page, cases_page, compare_page, folders, mappings_page, runs, settings, upload
from . import attack_card  # noqa: F401  (registers the ATT&CK card on case pages)
from . import branding_page, cases_page, compare_page, explorer_pin, folders, mappings_page, runs, settings, upload
from . import branding_page, cases_page, compare_page, folders, mappings_page, queue, runs, settings, upload
from . import branding_page, cases_page, compare_page, folders, mappings_page, metrics_page, runs, settings, upload
from . import branding_page, cases_page, compare_page, folders, mappings_page, observables_page, runs, settings, upload


def _table(rows):
    return [(re.compile(pattern), view) for pattern, view in rows]


GET = _table([
    (r"/(?:index\.html)?", cases_page.home),
    (r"/analyze/?", upload.analyze_page),
    (r"/cases/new/?", cases_page.new),
    (rf"/cases/({CASE_ID})/?", cases_page.view),
    (rf"/cases/({CASE_ID})/add/?", cases_page.add_data),
    (rf"/cases/({CASE_ID})/status", cases_page.status),
    (rf"/cases/({CASE_ID})/evidence\.json", case_record_cards.evidence_json),
    (rf"/cases/({CASE_ID})/(report\.html|report\.md|iocs\.csv|iocs\.stix\.json|evidence-manifest\.csv)",
     case_report_page.output),
    (r"/settings", settings.view),
    (r"/team/?", queue.view),
    (r"/branding", branding_page.view),
    (r"/mappings/?", mappings_page.view),
    (rf"/runs/({RUN_ID})/(.*)", runs.get),
    (r"/compare/?", compare_page.view),
    (r"/metrics/?", metrics_page.view),
    (r"/metrics\.json", metrics_page.json_view),
    (r"/observables/?", observables_page.view),
    (r"/observables\.json", observables_page.json_view),
    (rf"/compare/({compare_page.COMPARISON_ID})/([a-z_]*\.?[a-z]*)", compare_page.file),
])

POST = _table([
    (r"/analyze", upload.analyze_upload),
    (rf"/cases/({CASE_ID})/notes", cases_page.note),
    (rf"/cases/({CASE_ID})/phase", cases_page.phase),
    (rf"/cases/({CASE_ID})/pin", cases_page.pin),
    (rf"/cases/({CASE_ID})/pin\.json", explorer_pin.pin),
    (rf"/cases/({CASE_ID})/unpin", cases_page.unpin),
    (rf"/cases/({CASE_ID})/close", cases_page.close),
    (rf"/cases/({CASE_ID})/reopen", cases_page.reopen),
    (rf"/cases/({CASE_ID})/tasks", tasks_card.add),
    (rf"/cases/({CASE_ID})/tasks/status", tasks_card.status),
    (rf"/cases/({CASE_ID})/tasks/edit", tasks_card.edit),
    (rf"/cases/({CASE_ID})/times", case_record_cards.times),
    (rf"/cases/({CASE_ID})/assign", queue.assign),
    (r"/team/me", queue.me),
    (r"/team/analysts", queue.analysts),
    (r"/team/sla", queue.targets),
    (r"/analyze-folder", upload.analyze_folder),
    (r"/folder-kind", upload.folder_kind),
    (r"/browse", folders.browse),
    (r"/locate-folder", folders.locate),
    (r"/pick-folder", folders.pick),
    (rf"/runs/({RUN_ID})/radar", runs.radar),
    (rf"/runs/({RUN_ID})/mapping", mappings_page.approve),
    (r"/mappings/retire", mappings_page.retire),
    (rf"/runs/({RUN_ID})/(brief|article-briefs|ask)", runs.ai),
    (r"/settings", settings.save),
    (r"/branding", branding_page.save),
    (r"/compare", compare_page.run),
    (r"/observables/watch", observables_page.watch),
    (r"/observables/unwatch", observables_page.unwatch),
])
