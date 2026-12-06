"""The upload page and the two ways to start an analysis from it: uploading files, or reading a
folder on this machine in place. Both end in ``_analyze``; a completed report's output folder is
reopened instead (see saved.py), and a folder with a sites list is analyzed one report per site,
then compared (see sites.py)."""
from __future__ import annotations

import dataclasses
import html
import os
import re
import shutil
import sys
import traceback

from .. import cases, multipart, observables, resources, runname, saved, sites, team
from ..branding import icon_data_uri, product_name
from ..errors import UserError
from ..parsers import FORMATS
from ..pipeline import input_files, run
from ..report import CSS, HTML_OPEN, THEME_INIT, theme_control
from . import folders, jobs
from .pages import asset, busy_overlay, error_html, nav, page_config, picker

CASE_HINT = "The case opens in a moment and the analysis carries on there; you can leave the page."
ANALYZE_HINT = "Large folders can take several minutes. Keep this tab open; the report opens here when it's ready."

FORM = """{html_open}<head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{product_name}</title><link rel="icon" href="{icon}">
{theme_init}<style>{css}{forms_css}</style></head><body>{theme_ui}{nav}
{intro}
{error}
{details}
{options_before}
{evidence_heading}<form method="post" action="/analyze-folder" enctype="multipart/form-data" data-busy="Analyzing…" data-busy-hint="{analyze_hint}">
<input type="hidden" name="csrf" value="{csrf}">{case_field}
<label for="path">Folder on this computer</label>
{picker}
<div class="hint">{folder_hint}The files are read where they are, including subfolders; nothing is copied or uploaded. Hidden files are skipped.</div>
<div class="btnrow"><button type="submit" id="analyze-folder">{folder_button}</button></div>
<div id="sites-msg" class="hint" role="status" aria-live="polite"></div>
<div class="hint">To see a completed report again, choose its output folder (the one with <code>results.json</code>
and <code>explorer.html</code>): the button changes to Open report, and nothing is reanalyzed. A folder with a sites
list (<code>{sites_file}</code>) is analyzed one report per site, then compared, so each network's sites stay apart.</div>
</form>
<details id="upload-instead"{upload_open}><summary>Upload files instead</summary>
<p class="hint">For files that aren't in a folder this server can read, for example when it runs on another machine.
Uploads are copied to this server and limited to {upload_mb} MB in all.</p>
<form method="post" action="/analyze" enctype="multipart/form-data" data-busy="Analyzing…" data-busy-hint="{analyze_hint}">
<input type="hidden" name="csrf" value="{csrf}">{case_field}
<label for="folder">Folder of telemetry and scans</label>
<input id="folder" type="file" name="folder" webkitdirectory directory multiple>
<div class="hint">Choose one folder to include its files and subfolders in a single analysis. A Nessus scan is optional.</div>
<label for="telemetry">Network telemetry</label>
<input id="telemetry" type="file" name="telemetry" multiple>
<div class="hint">Optional additional files: Zeek connection, DNS, SMTP and industrial protocol logs; Palo Alto traffic and threat logs; NetFlow / VPC flow / SIEM CSV; Microsoft Defender for Endpoint network events (DeviceNetworkEvents, DeviceNetworkInfo); Zeek logs exported from Elastic/Filebeat (Kibana CSV or NDJSON); packet captures (.pcap/.pcapng, converted with Zeek).</div>
<label for="scans">Vulnerability scans</label>
<input id="scans" type="file" name="scans" multiple>
<div class="hint">Optional: Nessus .nessus (preferred) or Nessus CSV export. Without one, no vulnerability score or priority is assigned.</div>
<button type="submit">{upload_button}</button>
</form></details>
{options_after}
<p class="hint">Formats are detected automatically: {formats}. Folder selection is supported by Chrome and other compatible browsers. Files stay on this machine.
<a href="/">Investigations</a> · <a href="/compare">Compare reports</a> · <a href="/settings">Security Assistant settings</a> · <a href="/branding">Branding</a></p>
{busy}{config}
<script>{busy_js}</script>
<script>{picker_js}</script>
<script>{upload_js}</script>
</body></html>"""

INTRO = """<h1>Analyze files with {product_name}</h1>
<p>Point the workflow at network telemetry, with optional Nessus results. It cleans and
normalizes the data and produces an executive summary and a technical report. Without scan data,
vulnerability status remains unknown. To track the work as a case, start a
<a href="/cases/new">new investigation</a> instead.</p>"""

REPORT_DETAILS = """<section id="report-details" aria-labelledby="rd-title"><h2 id="rd-title">Report details <span class="hint">(optional)</span></h2>
<label for="report_name">Report name</label>
<input id="report_name" type="text" name="report_name" value="{report_name}" maxlength="100" placeholder="e.g. Plant 3 network review, November" autocomplete="off">
<label for="report_network">Network</label>
<input id="report_network" type="text" name="report_network" value="{report_network}" maxlength="60" placeholder="e.g. Plant 3" autocomplete="off">
<div class="hint">The network or site the data comes from. When you <a href="/compare">compare reports</a>, reports with the same
network count as one network.</div>
<label for="report_description">Description</label>
<textarea id="report_description" name="report_description" maxlength="2000" rows="3" placeholder="Scope, case number, who asked for it&hellip;">{report_description}</textarea>
<div class="hint">Shown at the top of the reports and in the Explorer. Results are saved in a folder named after the report
plus the date and time (for example <code>Plant-3-network-review_2026-11-12_10-19-14</code>); without a name, the usual
folder name plus the date and time.</div></section>"""

NEW_CASE_INTRO = """<p class="hint"><a href="/">Investigations</a> / New</p>
<h1>New investigation</h1>
<p>Two things are needed: a title and the evidence. Everything else is optional and can be added later.
The case is saved when you create it, and the analysis results open in it.</p>"""

CASE_DETAILS = """<section id="report-details" aria-labelledby="rd-title"><h2 id="rd-title">Investigation</h2>
<label for="report_name">Title <span class="req" aria-hidden="true">*</span></label>
<input id="report_name" type="text" name="report_name" value="{report_name}" maxlength="100" required aria-required="true"
placeholder="e.g. Plant 3 beaconing to unknown host" autocomplete="off">
<div class="hint">The case ID is given when you create it. The title also names the reports.</div>
<details id="case-details"{details_open}><summary>Incident details <span class="hint">(optional)</span></summary>
<label for="case_severity">Severity</label>
<select id="case_severity" name="case_severity">{severities}</select>
<label for="report_network">Network or site</label>
<input id="report_network" type="text" name="report_network" value="{report_network}" maxlength="60" placeholder="e.g. Plant 3" autocomplete="off">
<label for="case_ticket">Ticket or reference</label>
<input id="case_ticket" type="text" name="case_ticket" value="{case_ticket}" maxlength="60" placeholder="e.g. INC-4821" autocomplete="off">
<label for="case_owner">Owner</label>
<input id="case_owner" type="text" name="case_owner" value="{case_owner}" maxlength="60" placeholder="Who is working on it" autocomplete="off">{assignee}
<label for="report_description">What happened and what is in scope</label>
<textarea id="report_description" name="report_description" maxlength="2000" rows="3" placeholder="Who reported it, time window, hosts or subnets in scope&hellip;">{report_description}</textarea>
</details></section>"""

EVIDENCE = """<h2>Evidence <span class="req" aria-hidden="true">*</span></h2>
<p class="hint">A folder on this computer (read in place, nothing is copied), or files to upload.</p>"""

ADD_DATA_INTRO = """<p class="hint"><a href="/">Investigations</a> / <a href="/cases/{id}/">{id}</a> / Add data</p>
<h1>Add data to {title}</h1>
<p>Choose more evidence. It is analyzed together with what this case already has, as a new analysis;
earlier analyses stay in the case.</p>{earlier}"""

ADD_DATA_DETAILS = """<section id="report-details" hidden>
<input type="hidden" id="report_name" name="report_name" value="{report_name}">
<input type="hidden" id="report_network" name="report_network" value="{report_network}">
<input type="hidden" id="report_description" name="report_description" value="{report_description}">
</section>"""

OPTIONS = """<section id="shared-options" aria-labelledby="so-title"><h2 id="so-title">Options <span class="hint">(optional, used by either way of analyzing)</span></h2>
<label for="nets">Internal networks</label>
<input id="nets" type="text" name="internal_nets" placeholder="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16">
<div class="hint">Anything outside these ranges is treated as the internet. Leave blank for private ranges.</div>
<label for="ioc_archive">IOC list</label>
<input id="ioc_archive" type="file" name="ioc_archive" accept=".csv,.txt,text/csv,text/plain">
<div class="hint">A CSV with type and indicator columns (source links optional), or a plain list with one IP address, domain, URL, hash or CVE per line. Every file is checked for its IP addresses, whatever its format. An IOC list inside the folder is found too; a plain list needs "ioc" in its file name.</div>
<label class="check"><input type="checkbox" id="skip_copies" name="skip_copies" value="1"{skip_copies}> Skip full copies of flows and Zeek events</label>
<div class="hint">For large inputs: leaves out <code>normalized/flows.csv</code> and the Zeek event files, which are about as large as the input. Reports and the Explorer are the same.</div>
</section>"""

BUSY_MESSAGE = ("Another analysis is already running on this machine. "
                "Wait for it to finish and try again.")


def page(req, error: str = "", upload_open: bool = False, case: dict | None = None, status: int = 200):
    """GET /analyze, the New investigation and Add data forms (``case``: {} for a new case, the
    case itself to add data to it), and every refusal of the two analysis forms (the form keeps
    what was typed)."""
    app = req.app
    container = bool(folders.CONTAINER_DATA)
    last = app.last_report
    esc = lambda k: html.escape(last.get(k, ""))
    if case is None:
        intro = INTRO.format(product_name=html.escape(product_name()))
        details = REPORT_DETAILS.format(report_name=esc("name"), report_network=esc("network"),
                                        report_description=esc("description"))
        case_field, folder_button, upload_button = "", "Analyze folder", "Analyze uploaded files"
    elif not case.get("id"):
        intro = NEW_CASE_INTRO
        sev = last.get("severity") or "Medium"
        details = CASE_DETAILS.format(
            report_name=esc("name"), report_network=esc("network"), report_description=esc("description"),
            case_ticket=esc("ticket"), case_owner=esc("owner"), assignee=_assignee_field(app.data_dir),
            details_open=" open" if any(last.get(k) for k in ("network", "description", "ticket", "owner")) else "",
            severities="".join(f'<option{" selected" if s == sev else ""}>{s}</option>' for s in cases.SEVERITIES))
        case_field = '<input type="hidden" name="case" value="new">'
        folder_button, upload_button = "Create case and analyze folder", "Create case and analyze uploads"
    else:
        earlier = cases.earlier_evidence(app.data_dir, case)
        folders_read = [p for p in earlier if os.path.isdir(p)]
        uploaded = len(earlier) - len(folders_read)
        parts = [f"<code>{html.escape(p)}</code>" for p in folders_read]
        if uploaded:
            parts.append(f"{uploaded} uploaded file{'s' if uploaded != 1 else ''}")
        intro = ADD_DATA_INTRO.format(
            id=case["id"], title=html.escape(case.get("title", "")),
            earlier=(f'<p class="hint">Already in this case: {", ".join(parts)}.</p>' if parts else ""))
        details = ADD_DATA_DETAILS.format(report_name=html.escape(case.get("title", "")),
                                          report_network=html.escape(case.get("network", "")),
                                          report_description=html.escape(case.get("description", "")))
        case_field = f'<input type="hidden" name="case" value="{case["id"]}">'
        folder_button, upload_button = "Analyze with this folder", "Analyze with these uploads"
    options = OPTIONS.format(skip_copies=" checked" if not req.app.base_cfg.normalized_copies else "")
    req.send(status, FORM.format(
        css=CSS, forms_css=asset("forms.css"), html_open=HTML_OPEN, theme_init=THEME_INIT, theme_ui=theme_control(),
        nav=nav("new" if case is not None and not case.get("id") else "analyze" if case is None else ""),
        intro=intro, evidence_heading=EVIDENCE if case is not None else "",
        options_before=options if case is None else "", options_after=options if case is not None else "", details=details, case_field=case_field,
        folder_button=folder_button, upload_button=upload_button,
        product_name=html.escape(product_name()), icon=icon_data_uri(), error=error_html(error),
        formats=", ".join(FORMATS) + ", pcap/pcapng (converted with Zeek)", csrf=app.csrf,
        analyze_hint=html.escape(ANALYZE_HINT if case is None else CASE_HINT), sites_file=sites.FILENAME,
        picker=picker(app.last_path),
        folder_hint=("Click Browse&hellip;, choose the folder and confirm; its path fills in here. "
                     "Your browser may ask twice to upload (the folder window's Upload button, "
                     "then &ldquo;Upload files to this site?&rdquo;): click Upload both times. "
                     "Nothing is sent; VulnScope only uses it to find the folder. ") if container else "",
        upload_mb=app.max_upload // 1048576,
        upload_open=" open" if upload_open else "",
        busy=busy_overlay(),
        config=page_config({"csrf": app.csrf, "native": folders.NATIVE_PICKER, "dialog": bool(folders.BROWSE_ROOTS)}),
        busy_js=asset("busy.js"), picker_js=asset("folder_picker.js"), upload_js=asset("upload.js")))


def _assignee_field(data_dir: str) -> str:
    """The optional Assigned to select of a new investigation (only once there is a team)."""
    names = team.analysts(data_dir)
    if not names:
        return ""
    options = '<option value="">Unassigned</option>' + "".join(f"<option>{html.escape(n)}</option>" for n in names)
    return f'\n<label for="case_assignee">Assigned to</label>\n<select id="case_assignee" name="case_assignee">{options}</select>'


def analyze_page(req):
    """GET /analyze: the analysis form without a case."""
    page(req)


def _form_case(req, fields: dict) -> dict | None | str:
    """The case a form posts for: None (no case), {} (a new case, to create), the case itself
    (Add data), or an error message."""
    want = str(fields.get("case") or "").strip()
    if not want:
        return None
    if want == "new":
        return {} if cases.clean(fields)["title"] else "Give the investigation a title."
    case = cases.load(req.app.data_dir, want) if re.fullmatch(cases.CASE_ID, want) else None
    if case is None:
        return "That investigation no longer exists."
    if case.get("status") == "closed":
        return "This investigation is closed; reopen it before adding data."
    if jobs.active(case["id"]):
        return "An analysis of this investigation is still running; add data when it has finished."
    return case


def _refuse(req, message: str, case, upload_open: bool = False):
    """Show the form again with ``message``: the same kind of form the person came from."""
    return page(req, message, upload_open=upload_open, case=case if isinstance(case, dict) else None)


def _case_start(req, case: dict | None, fields: dict, source: dict, what: str) -> str | None:
    """Create the case (when new) and record that an analysis of it is starting; its id."""
    if case is None:
        return None
    data_dir = req.app.data_dir
    if not case.get("id"):
        from .cases_page import analyst
        assignee = team.known(data_dir, str(fields.get("case_assignee") or ""))
        case_id = cases.create(data_dir, {**cases.clean(fields), "assignee": assignee})["id"]
        if assignee:
            cases.log(data_dir, case_id, f"Assigned to {assignee}", by=analyst(req))
    else:
        case_id = case["id"]
    cases.start_analysis(data_dir, case_id, source, what)
    return case_id


def _report_details(fields: dict) -> dict:
    return runname.clean(fields.get("report_name"), fields.get("report_description"), fields.get("report_network"))


def _remember(app, fields: dict) -> dict:
    """Keep what was typed (shown again after a refusal); the report block for results.json."""
    report = _report_details(fields)
    extra = cases.clean(fields) if fields.get("case") == "new" else {}
    app.last_report = {**report, **{k: extra[k] for k in ("severity", "ticket", "owner") if k in extra}}
    return report


def _config(req, nets: str, skip_copies: bool = False):
    """The server's analysis settings, with the internal networks typed on the form (if any) and
    the form's choice to skip the full normalized copies."""
    base = req.app.base_cfg
    cfg = dataclasses.replace(base, internal_nets=list(base.internal_nets))
    if skip_copies:
        cfg.normalized_copies = False
    nets = nets.strip()
    if nets:
        cfg.internal_nets = [n.strip() for n in re.split(r"[,\s]+", nets) if n.strip()]
    return cfg


def _analyze(req, run_id: str, files: list[str], nets: str, report: dict, skip_copies: bool = False,
             case_id: str | None = None, iocs: list[str] | None = None):
    """Analyze ``files`` into run ``run_id`` and open its page (or its case's page); on a problem
    the person can fix, show it on the upload page and drop the run folder. A case keeps the
    failure on its timeline and opens, so nothing typed into it is lost."""
    root = req.app.run_root(run_id)
    data_dir = req.app.data_dir
    cfg = _config(req, nets, skip_copies)
    cfg.ioc_lists = list(iocs or [])            # the IOC list chosen under Options, whatever its name
    watched = observables.snapshot(data_dir, root) if case_id else None
    if watched:                                 # a case analysis also looks for the watchlist's indicators
        files = [*files, watched]
        cfg.ioc_lists.append(watched)
    if case_id:
        return _analyze_in_background(req, case_id, run_id, files, cfg, report)
    try:
        run(files, os.path.join(root, "out"), cfg, workdir=root, report=report)
    except UserError as exc:
        shutil.rmtree(root, ignore_errors=True)
        if case_id:
            cases.fail_analysis(data_dir, case_id, str(exc))
            req.app.last_report = {}
            return req.redirect(f"/cases/{case_id}/")
        return page(req, str(exc))
    except Exception:
        traceback.print_exc()          # the run folder is kept for a look at what went wrong
        if case_id:
            cases.fail_analysis(data_dir, case_id, "see the server console for details")
            req.app.last_report = {}
            return req.redirect(f"/cases/{case_id}/")
        return page(req, "The analysis failed; see the server console for details.")
    req.app.last_report = {}           # a new analysis starts with empty report details
    if case_id:
        cases.finish_analysis(data_dir, case_id, [run_id])
        return req.redirect(f"/cases/{case_id}/")
    req.redirect(f"/runs/{run_id}/")


def _analyze_in_background(req, case_id: str, run_id: str, files: list[str], cfg, report: dict):
    """Queue a case's analysis and open the case at once; its page shows the progress."""
    data_dir, root = req.app.data_dir, req.app.run_root(run_id)
    cases.update(data_dir, case_id, lambda c: c.update(job={
        "state": "queued", "stage": "queued", "run": run_id, "queued": cases.now(),
        "files": len(files), "sources": jobs.sources(files, cfg.ioc_lists)}))

    hashed: list[bool] = []

    def analyze(progress):
        if not hashed:                     # chain of custody: hash once, before anything is read
            cases.record_evidence(data_dir, case_id, run_id, files)
            hashed.append(True)
        run(files, os.path.join(root, "out"), cfg, workdir=root, report=report, progress=progress)

    jobs.submit(case_id, lambda: jobs.run_for_case(data_dir, case_id, run_id, analyze,
                                                   lambda: shutil.rmtree(root, ignore_errors=True)))
    req.app.last_report = {}
    req.redirect(f"/cases/{case_id}/")


def analyze_upload(req):
    """POST /analyze: files uploaded from the browser, streamed to disk, then analyzed."""
    app = req.app
    if resources.busy():                          # refuse before reading a large upload
        req.close_connection = True
        return page(req, BUSY_MESSAGE)
    length = req.length()
    if length <= 0 or length > app.max_upload:
        req.close_connection = True               # don't read an oversized body at all
        return page(req, f"Upload must be between 1 byte and {app.max_upload // 1048576} MB.", upload_open=True)
    # The name arrives inside the upload, after the files, so the run starts in a temporary
    # folder and is renamed "<name>_<timestamp>" once the form has been read.
    tmp_id = runname.new_run(app.data_dir, "upload")
    tmp_root = app.run_root(tmp_id)
    in_dir = os.path.join(tmp_root, "in")
    os.makedirs(in_dir)
    try:
        fields, parts = multipart.parse(req.rfile, length, req.headers.get("Content-Type", ""), in_dir, _safe_name)
    except multipart.MultipartError as exc:
        shutil.rmtree(tmp_root, ignore_errors=True)
        req.close_connection = True
        return page(req, str(exc), upload_open=True)
    if not app.csrf_ok(fields.get("csrf", "")):
        shutil.rmtree(tmp_root, ignore_errors=True)
        return req.send_text(403, "Forbidden")
    report = _remember(app, fields)
    case = _form_case(req, fields)
    if isinstance(case, str):
        shutil.rmtree(tmp_root, ignore_errors=True)
        return _refuse(req, case, {} if fields.get("case") == "new" else None, upload_open=True)
    if not parts:
        shutil.rmtree(tmp_root, ignore_errors=True)
        return _refuse(req, "Please choose at least one telemetry file and one scan file.", case, upload_open=True)
    run_id = runname.new_run(app.data_dir, report["name"])
    os.rmdir(app.run_root(run_id))
    os.rename(tmp_root, app.run_root(run_id))
    files = [os.path.join(app.run_root(run_id), os.path.relpath(path, tmp_root)) for _, path in parts]
    chosen = [f for f, (name, _) in zip(files, parts) if name == "ioc_archive"]
    earlier = cases.earlier_evidence(app.data_dir, case) if case else []
    case_id = _case_start(req, case, fields, {"kind": "upload", "run": run_id, "files": list(files)},
                          f"Analysis started on {len(files)} uploaded file{'s' if len(files) != 1 else ''}"
                          + (" and the evidence already in the case" if earlier else ""))
    if earlier:
        files += [f for f in input_files(earlier, app.data_dir) if f not in files]
    return _analyze(req, run_id, files, fields.get("internal_nets", ""), report,
                    fields.get("skip_copies") == "1", case_id, chosen)


def _safe_name(i, fname):
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(fname.replace("\\", "/")))[:120] or "upload"
    return f"{i:02d}_{safe}"


def _folder_form(req):
    """The folder form: url-encoded (older pages, scripts) or multipart, when it carries the IOC CSV
    chosen under Options. Returns (form, IOC CSV paths, temporary folder holding them) or None."""
    app = req.app
    if not req.headers.get("Content-Type", "").lower().startswith("multipart/form-data"):
        form = req.read_form()
        return None if form is None else (form, [], None)
    length = req.length()
    if length <= 0 or length > app.max_upload:
        req.close_connection = True
        return None
    tmp_root = app.run_root(runname.new_run(app.data_dir, "upload"))
    os.makedirs(os.path.join(tmp_root, "in"))
    try:
        fields, parts = multipart.parse(req.rfile, length, req.headers.get("Content-Type", ""),
                                        os.path.join(tmp_root, "in"), _safe_name)
    except multipart.MultipartError:
        shutil.rmtree(tmp_root, ignore_errors=True)
        req.close_connection = True
        return None
    iocs = []
    for name, path in parts:
        if name == "ioc_archive" and not iocs:
            iocs.append(path)
        else:                                      # only the IOC CSV belongs on this form
            os.remove(path)
    return fields, iocs, tmp_root


def analyze_folder(req):
    """POST /analyze-folder: a folder on the machine running the server, read in place (plus the
    IOC CSV chosen under Options, if any); a completed report's output folder is reopened instead
    of analyzed."""
    got = _folder_form(req)
    if got is None:
        return req.send_text(400, "Bad request")
    form, iocs, tmp_root = got
    try:
        return _analyze_folder(req, form, iocs, tmp_root)
    finally:
        if tmp_root and os.path.isdir(tmp_root):    # not moved into a run: nothing to keep
            shutil.rmtree(tmp_root, ignore_errors=True)


def _analyze_folder(req, form: dict, iocs: list[str], tmp_root: str | None):
    app = req.app
    if not app.csrf_ok(form.get("csrf", "")):
        return req.send_text(403, "Forbidden")
    raw = form.get("path", "").strip().strip('"').strip("'")
    folder = folders.resolve(raw)
    app.last_path = raw
    report = _remember(app, form)
    case = _form_case(req, form)
    if isinstance(case, str):
        return _refuse(req, case, {} if form.get("case") == "new" else None)
    if not raw:
        return _refuse(req, "Choose a folder first: click Browse… and pick one, or type its full path.", case)
    if not os.path.isdir(folder):
        return _refuse(req, f"Folder not found: {raw}. Use the full path, for example {folders.path_example()}.", case)
    if saved.is_report_folder(folder):
        return _open_report(req, folder, case, form)
    if resources.busy() and (case is None or sites.find(folder)):     # a case's analysis waits its turn
        return _refuse(req, BUSY_MESSAGE, case)
    if sites.find(folder):
        if iocs:
            return _refuse(req, "A folder with a sites list can't take an IOC list from Options yet: "
                                "put the IOC list in the folder instead, or clear the IOC list field.", case)
        return _analyze_sites(req, folder, form, case)
    data_dir = os.path.realpath(app.data_dir) + os.sep
    files = [f for f in input_files([folder], app.data_dir) if not os.path.realpath(f).startswith(data_dir)]
    if not files:
        return _refuse(req, f"No files found in {folder}.", case)
    earlier = [p for p in (cases.earlier_evidence(app.data_dir, case) if case else [])
               if os.path.realpath(p) != os.path.realpath(folder)]
    run_id = runname.new_run(app.data_dir, report["name"])
    root = app.run_root(run_id)
    chosen: list[str] = []
    if tmp_root:
        os.rmdir(root)
        os.rename(tmp_root, root)
        chosen = [os.path.join(root, os.path.relpath(p, tmp_root)) for p in iocs]
        files += chosen
    else:
        os.makedirs(os.path.join(root, "in"))
    for f in input_files(earlier, app.data_dir):    # Add data: the case's earlier evidence too
        if f not in files:
            files.append(f)
    with open(os.path.join(root, "in", "SOURCE.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"Read in place from {folder}\n" + "\n".join(files) + "\n")
    case_id = _case_start(req, case, form, {"kind": "folder", "path": folder},
                          f"Analysis started on {folder}" + (" and the evidence already in the case" if earlier else ""))
    return _analyze(req, run_id, files, form.get("internal_nets", ""), report,
                    form.get("skip_copies") == "1", case_id, chosen)


def _analyze_sites(req, folder: str, form: dict, case: dict | None = None):
    """A folder with a sites list: one report per site, named and with its network from the list,
    then a comparison of them, which opens when it's ready (sites.py). In a case, every site's
    analysis and the comparison are filed in it, and the case opens instead."""
    app = req.app
    case_id = _case_start(req, case, form, {"kind": "sites", "path": folder},
                          f"Analysis started on the sites listed in {folder}")
    try:
        runs, cid = sites.analyze(app.data_dir, folder, _config(req, form.get("internal_nets", ""),
                                                                form.get("skip_copies") == "1"),
                                  log=lambda m: print(m, file=sys.stderr),
                                  before=(lambda run_id, files: cases.record_evidence(app.data_dir, case_id, run_id, files))
                                  if case_id else None)
    except UserError as exc:
        if case_id:
            cases.fail_analysis(app.data_dir, case_id, str(exc))
            app.last_report = {}
            return req.redirect(f"/cases/{case_id}/")
        return page(req, str(exc))
    except Exception:
        traceback.print_exc()          # the run folders are kept for a look at what went wrong
        if case_id:
            cases.fail_analysis(app.data_dir, case_id, "see the server console for details")
            app.last_report = {}
            return req.redirect(f"/cases/{case_id}/")
        return page(req, "The analysis failed; see the server console for details.")
    app.last_report = {}
    if case_id:
        cases.finish_analysis(app.data_dir, case_id, list(runs), cid)
        return req.redirect(f"/cases/{case_id}/")
    req.redirect(f"/compare/{cid}/")


def _open_report(req, folder: str, case: dict | None = None, form: dict | None = None):
    """Rebuild a completed report's pages from its output folder, without reanalyzing. In a case,
    the reopened report is filed in it as an analysis."""
    app, root = req.app, None
    try:
        res, data = saved.load_folder(folder)
        run_id = runname.new_run(app.data_dir, (res.get("report") or {}).get("name", ""))
        root = app.run_root(run_id)
        saved.write(res, data, os.path.join(root, "out"), folder, app.last_path)
    except saved.SavedRunError as exc:
        if root:
            shutil.rmtree(root, ignore_errors=True)
        return page(req, str(exc))
    except Exception:
        traceback.print_exc()
        if root:
            shutil.rmtree(root, ignore_errors=True)
        return page(req, "The saved report could not be opened; see the server console for details.")
    if case is not None:
        case_id = _case_start(req, case, form or {}, {"kind": "report", "path": folder},
                              f"Saved report filed from {folder}")
        cases.record_evidence(app.data_dir, case_id, run_id, sorted(
            p for n in os.listdir(folder) if not n.startswith(".") and os.path.isfile(p := os.path.join(folder, n))))
        cases.finish_analysis(app.data_dir, case_id, [run_id])
        app.last_report = {}
        return req.redirect(f"/cases/{case_id}/")
    req.redirect(f"/runs/{run_id}/")


def folder_kind(req):
    """POST /folder-kind: whether a folder is a completed report's output folder, and how many sites
    its sites list names (the page relabels its button)."""
    body = req.read_json()
    if body is None:
        return req.send_json(403, {"error": "Forbidden"})
    folder = folders.resolve(str(body.get("path") or ""))
    found = bool(folder) and os.path.isdir(folder)
    kind = {"report": found and saved.is_report_folder(folder)}
    listed = found and not kind["report"] and sites.find(folder)
    if listed:
        try:
            kind["sites"] = len(sites.read(listed))
        except UserError:
            kind["sites"] = -1         # Analyze folder shows what's wrong with the list
    return req.send_json(200, kind)
