"""Investigations: a case that groups the analyses, notes and decisions of one piece of work.

A case is a folder of plain files beside the runs, so nothing else changes and no database is
needed::

    <data_dir>/cases/<case id>/case.json        title, details, phase, status, analyses, evidence
    <data_dir>/cases/<case id>/timeline.jsonl   append-only: what happened and when, notes included
    <data_dir>/cases/<case id>/evidence/<run id>.json   SHA-256, size and time of every file an analysis read

Each analysis stays an ordinary run (``<data_dir>/<run id>/``); the case only lists its id. A case
moves through five phases: Intake and Analysis follow the analyses, Triage, Remediation and
Closed are the analyst's calls. Status (open, processing, needs attention, closed) is kept apart
from the phase.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from datetime import datetime

FOLDER = "cases"                   # inside the data folder; never a run id (it has no out/)
CASE_ID = r"VS-\d{4}-\d{3,6}"
PHASES = [("intake", "Intake"), ("analysis", "Analysis"), ("triage", "Triage"),
          ("remediation", "Remediation"), ("closed", "Report & close")]
PHASE_KEYS = [k for k, _ in PHASES]
STATUSES = {"open": "Open", "processing": "Processing", "attention": "Needs attention", "closed": "Closed"}
SEVERITIES = ["Low", "Medium", "High", "Critical"]
OUTCOMES = {"remediated": "Confirmed, remediated", "accepted": "Confirmed, risk accepted",
            "benign": "Benign or expected activity", "inconclusive": "Inconclusive"}
TITLE_MAX, SHORT_MAX, DESCRIPTION_MAX, NOTE_MAX = 100, 60, 2000, 4000
# Key incident times, set by the analyst (ISO times): they give dwell time, time to detect and to contain.
KEY_TIMES = [("first_activity", "First malicious activity"), ("detected", "Detected"),
             ("contained", "Contained"), ("eradicated", "Eradicated")]
# What can be pinned to a case as a lead. "host" pins keep their old shape ({"host": ...}) as well.
PIN_KINDS = {"host": "Host", "ip": "Outside address", "domain": "Domain", "url": "URL", "hash": "File hash",
             "cve": "CVE", "identity": "Cloud identity", "alert": "Alert", "event": "Event"}
EVIDENCE = "evidence"              # per-analysis hash manifests inside the case folder

_lock = threading.Lock()           # one writer at a time: the server answers requests in threads


class CaseError(ValueError):
    """A case request the person can fix (shown on the page)."""


def now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _line(text, limit: int) -> str:
    return " ".join(str(text or "").split())[:limit]


def _text(text, limit: int) -> str:
    lines = [" ".join(ln.split()) for ln in str(text or "").replace("\r\n", "\n").split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines).strip())[:limit].strip()


def clean(fields: dict) -> dict:
    """The case details from a form: title (required to create a case), severity, network or
    site, ticket or reference, owner and description, each trimmed to its limit."""
    severity = str(fields.get("case_severity") or "Medium").strip().title()
    return {"title": _line(fields.get("report_name"), TITLE_MAX),
            "severity": severity if severity in SEVERITIES else "Medium",
            "network": _line(fields.get("report_network"), SHORT_MAX),
            "ticket": _line(fields.get("case_ticket"), SHORT_MAX),
            "owner": _line(fields.get("case_owner"), SHORT_MAX),
            "description": _text(fields.get("report_description"), DESCRIPTION_MAX)}


def root(data_dir: str) -> str:
    return os.path.join(data_dir, FOLDER)


def case_dir(data_dir: str, case_id: str) -> str:
    if not re.fullmatch(CASE_ID, case_id or ""):
        raise CaseError("Not a case id")
    return os.path.join(root(data_dir), case_id)


def _write(path: str, case: dict):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(case, fh, indent=2)
    os.replace(tmp, path)


def create(data_dir: str, details: dict, when: datetime | None = None) -> dict:
    """A new case in the Intake phase, with the next free id for the year (VS-2026-001, ...)."""
    if not details.get("title"):
        raise CaseError("Give the investigation a title.")
    year = (when or datetime.now()).year
    base = root(data_dir)
    os.makedirs(base, mode=0o700, exist_ok=True)
    with _lock:
        taken = [int(m.group(1)) for n in os.listdir(base) if (m := re.fullmatch(rf"VS-{year}-(\d+)", n))]
        n = max(taken, default=0) + 1
        while True:
            case_id = f"VS-{year}-{n:03d}"
            try:
                os.makedirs(os.path.join(base, case_id), mode=0o700)
                break
            except FileExistsError:
                n += 1
        stamp = (when or datetime.now()).isoformat(timespec="seconds")
        case = {"id": case_id, **details, "phase": "intake", "status": "open", "opened": stamp,
                "updated": stamp, "closed": None, "outcome": None, "summary": "",
                "analyses": [], "comparisons": [], "sources": [], "phase_times": {"intake": stamp},
                "times": {}}
        _write(os.path.join(base, case_id, "case.json"), case)
    log(data_dir, case_id, "Case created")
    return case


def _enter(c: dict, phase: str):
    """Set the case's phase and, the first time it reaches that phase, when (``phase_times``)."""
    c["phase"] = phase
    c.setdefault("phase_times", {}).setdefault(phase, now())


def load(data_dir: str, case_id: str) -> dict | None:
    try:
        with open(os.path.join(case_dir(data_dir, case_id), "case.json"), encoding="utf-8") as fh:
            case = json.load(fh)
    except (OSError, ValueError, CaseError):
        return None
    return case if isinstance(case, dict) and case.get("id") == case_id else None


def update(data_dir: str, case_id: str, change) -> dict:
    """Load a case, let ``change(case)`` edit it in place, stamp and save it; returns the case."""
    with _lock:
        case = load(data_dir, case_id)
        if case is None:
            raise CaseError("No such case")
        change(case)
        case["updated"] = now()
        _write(os.path.join(case_dir(data_dir, case_id), "case.json"), case)
        return case


def all_cases(data_dir: str) -> list[dict]:
    """Every case, most recently updated first."""
    try:
        names = os.listdir(root(data_dir))
    except OSError:
        return []
    found = [c for n in names if re.fullmatch(CASE_ID, n) and (c := load(data_dir, n))]
    return sorted(found, key=lambda c: (c.get("updated") or "", c["id"]), reverse=True)


def log(data_dir: str, case_id: str, text: str, kind: str = "event", by: str = ""):
    """Add a line to the case's timeline (kind "event" or "note"), with who did it when known."""
    entry = {"at": now(), "kind": kind, "text": text}
    if by:
        entry["by"] = _line(by, SHORT_MAX)
    with _lock, open(os.path.join(case_dir(data_dir, case_id), "timeline.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def timeline(data_dir: str, case_id: str) -> list[dict]:
    """The case's timeline, newest first; unreadable lines are skipped."""
    out = []
    try:
        with open(os.path.join(case_dir(data_dir, case_id), "timeline.jsonl"), encoding="utf-8") as fh:
            for line in fh:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if isinstance(entry, dict) and isinstance(entry.get("text"), str):
                    out.append(entry)
    except (OSError, CaseError):
        return []
    return out[::-1]


def add_note(data_dir: str, case_id: str, text: str, by: str = ""):
    text = _text(text, NOTE_MAX)
    if not text:
        raise CaseError("The note is empty.")
    update(data_dir, case_id, lambda c: None)
    log(data_dir, case_id, text, "note", by)


def phase_label(key: str) -> str:
    return dict(PHASES).get(key, key)


def next_phase(case: dict) -> str | None:
    """The phase the analyst can move the case to next: only from Triage and Remediation (the
    earlier two follow the analyses, closing has its own form)."""
    return {"triage": "remediation"}.get(case.get("phase"))


def set_phase(data_dir: str, case_id: str, phase: str):
    if phase not in ("triage", "remediation"):
        raise CaseError("Not a phase you can move to here.")

    def change(c):
        if c.get("status") == "closed":
            raise CaseError("This case is closed.")
        _enter(c, phase)
    update(data_dir, case_id, change)
    log(data_dir, case_id, f"Moved to {phase_label(phase)}")


# -- analyses ---------------------------------------------------------------------------------
def start_analysis(data_dir: str, case_id: str, source: dict, what: str):
    """An analysis of this case is starting: phase Analysis, status Processing; ``source`` is the
    evidence it reads ({"kind": "folder", "path": ...} or {"kind": "upload", "run": ..., "files": [...]})."""
    def change(c):
        if c.get("status") == "closed":
            raise CaseError("This case is closed; reopen it before adding data.")
        if source and source not in c["sources"]:
            c["sources"].append(source)
        if c["phase"] in ("intake", "analysis"):
            _enter(c, "analysis")
        c["status"] = "processing"
    update(data_dir, case_id, change)
    log(data_dir, case_id, what)


def finish_analysis(data_dir: str, case_id: str, run_ids: list[str], comparison: str | None = None):
    """The analysis is done: list its run(s), move a new case on to Triage."""
    def change(c):
        c["analyses"] += [r for r in run_ids if r not in c["analyses"]]
        if comparison and comparison not in c["comparisons"]:
            c["comparisons"].append(comparison)
        if c["phase"] in ("intake", "analysis"):
            _enter(c, "triage")
        c["status"] = "open"
    update(data_dir, case_id, change)
    n = len(load(data_dir, case_id)["analyses"])
    log(data_dir, case_id, f"Analysis #{n} finished" + ("; moved to Triage" if n == len(run_ids) else ""))


def fail_analysis(data_dir: str, case_id: str, message: str):
    def change(c):
        c["status"] = "attention"
    update(data_dir, case_id, change)
    log(data_dir, case_id, f"Analysis failed: {message}")


def earlier_evidence(data_dir: str, case: dict) -> list[str]:
    """What the case's earlier analyses read, so Add data can analyze everything together:
    folders (read in place again) and files uploaded with earlier analyses (if still there)."""
    paths: list[str] = []
    for src in case.get("sources") or []:
        if src.get("kind") == "folder" and os.path.isdir(src.get("path") or ""):
            paths.append(src["path"])
        elif src.get("kind") == "upload":
            base = os.path.realpath(data_dir) + os.sep
            paths += [p for p in src.get("files") or []
                      if os.path.realpath(p).startswith(base) and os.path.isfile(p)]
    return paths


def case_of_run(data_dir: str, run_id: str) -> dict | None:
    """The case an analysis belongs to, if any."""
    return next((c for c in all_cases(data_dir) if run_id in (c.get("analyses") or [])), None)


def unfiled_runs(data_dir: str, run_ids: list[str]) -> list[str]:
    filed = {r for c in all_cases(data_dir) for r in c.get("analyses") or []}
    return [r for r in run_ids if r not in filed]


# -- leads, closing ---------------------------------------------------------------------------
def pin_key(p: dict) -> tuple[str, str]:
    """A pin's kind and value; pins written before typed pins hold only ``host``."""
    kind = p.get("kind") or "host"
    return kind, str(p.get("value") or p.get("host") or "")


def pin(data_dir: str, case_id: str, value: str, why: str = "", kind: str = "host", when: str = "",
        source: str = "", by: str = ""):
    """Keep a lead on the case (shown on its page until unpinned): a host, an outside address, an
    indicator, an identity or one event. ``when`` is the time the thing happened (events and alerts),
    which puts it on the incident timeline; ``source`` the analysis (run id) it came from."""
    value = _line(value, 300)
    if not value:
        raise CaseError("Nothing to pin.")
    if kind not in PIN_KINDS:
        raise CaseError("Not something that can be pinned.")
    when = _line(when, 40)
    if when:
        try:
            datetime.fromisoformat(when.replace("Z", "+00:00"))
        except ValueError:
            raise CaseError("The time of a pinned event must be an ISO date and time.") from None
    added = []

    def change(c):
        pins = c.setdefault("pins", [])
        if not any(pin_key(p) == (kind, value) for p in pins):
            entry = {"kind": kind, "value": value, "why": _line(why, 300), "at": now()}
            if kind == "host":
                entry["host"] = value
            if when:
                entry["when"] = when
            if source:
                entry["source"] = _line(source, 120)
            if by:
                entry["by"] = _line(by, SHORT_MAX)
            pins.append(entry)
            added.append(value)
    update(data_dir, case_id, change)
    if added:
        label = PIN_KINDS[kind].lower()
        log(data_dir, case_id, f"Pinned {value} as a lead" if kind == "host" else f"Pinned {label} {value}", by=by)


def unpin(data_dir: str, case_id: str, value: str, kind: str = "host", by: str = ""):
    removed = []

    def change(c):
        before = len(c.get("pins") or [])
        c["pins"] = [p for p in c.get("pins") or [] if pin_key(p) != (kind, value)]
        if len(c["pins"]) != before:
            removed.append(value)
    update(data_dir, case_id, change)
    if removed:
        log(data_dir, case_id, f"Unpinned {value}", by=by)


def set_times(data_dir: str, case_id: str, values: dict, by: str = ""):
    """Set or clear the key incident times (``KEY_TIMES``); each an ISO date and time or empty."""
    clean_times: dict[str, str] = {}
    for key, label in KEY_TIMES:
        if key not in values:
            continue
        v = _line(values.get(key), 40)
        if v:
            try:
                datetime.fromisoformat(v.replace("Z", "+00:00"))
            except ValueError:
                raise CaseError(f"{label}: use a date and time such as 2026-10-16T03:12.") from None
        clean_times[key] = v
    changed = []

    def change(c):
        times = c.setdefault("times", {})
        for key, v in clean_times.items():
            if (times.get(key) or "") != v:
                changed.append(key)
                if v:
                    times[key] = v
                else:
                    times.pop(key, None)
    update(data_dir, case_id, change)
    labels = dict(KEY_TIMES)
    for key in changed:
        v = clean_times[key]
        log(data_dir, case_id, f"{labels[key]} time set to {v}" if v else f"{labels[key]} time cleared", by=by)


def _parse(stamp: str | None) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.replace(tzinfo=None) if t.tzinfo is None else t.astimezone().replace(tzinfo=None)


def durations(case: dict) -> dict[str, float]:
    """Seconds between the case's times, where both ends are known: dwell (first activity to
    detected), to_triage (opened to Triage), to_contain (detected to contained), to_close (opened
    to closed). Times without a zone are taken as this computer's local time."""
    times = case.get("times") or {}
    phases = case.get("phase_times") or {}
    pairs = {"dwell": (times.get("first_activity"), times.get("detected")),
             "to_triage": (case.get("opened"), phases.get("triage")),
             "to_contain": (times.get("detected"), times.get("contained")),
             "to_close": (case.get("opened"), case.get("closed"))}
    out = {}
    for name, (a, b) in pairs.items():
        ta, tb = _parse(a), _parse(b)
        if ta and tb and tb >= ta:
            out[name] = (tb - ta).total_seconds()
    return out


# -- evidence ---------------------------------------------------------------------------------
def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def record_evidence(data_dir: str, case_id: str, run_id: str, files: list[str]) -> dict:
    """Hash every file an analysis is about to read and keep the list with the case
    (``evidence/<run id>.json``). A file whose hash differs from an earlier analysis of the same
    path is marked ``changed`` and logged, since folders are read in place and can change."""
    earlier = {e["path"]: e for e in evidence(data_dir, case_id)}
    items, changed = [], []
    for path in files:
        entry: dict = {"path": os.path.abspath(path)}
        try:
            st = os.stat(path)
            entry.update(size=st.st_size, mtime=datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                         sha256=_sha256(path))
        except OSError as exc:
            entry["error"] = exc.strerror or "unreadable"
        before = earlier.get(entry["path"])
        if before and before.get("sha256") and entry.get("sha256") and before["sha256"] != entry["sha256"]:
            entry["changed"] = True
            entry["previous_sha256"] = before["sha256"]
            changed.append(entry["path"])
        items.append(entry)
    manifest = {"run": run_id, "hashed": now(), "files": items}
    folder = os.path.join(case_dir(data_dir, case_id), EVIDENCE)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    _write(os.path.join(folder, f"{os.path.basename(run_id)}.json"), manifest)
    log(data_dir, case_id, f"Hashed {len(items)} evidence file{'s' if len(items) != 1 else ''} (SHA-256)")
    if changed:
        log(data_dir, case_id, f"{len(changed)} evidence file{'s' if len(changed) != 1 else ''} changed since an "
            "earlier analysis: " + ", ".join(os.path.basename(p) for p in changed[:5]) + (" …" if len(changed) > 5 else ""))
    return manifest


def manifests(data_dir: str, case_id: str) -> list[dict]:
    """Every analysis's evidence manifest, oldest first."""
    try:
        folder = os.path.join(case_dir(data_dir, case_id), EVIDENCE)
        names = sorted(os.listdir(folder))
    except (OSError, CaseError):
        return []
    out = []
    for n in names:
        if not n.endswith(".json"):
            continue
        try:
            with open(os.path.join(folder, n), encoding="utf-8") as fh:
                m = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(m, dict) and isinstance(m.get("files"), list):
            out.append(m)
    return sorted(out, key=lambda m: m.get("hashed") or "")


def evidence(data_dir: str, case_id: str) -> list[dict]:
    """The latest hash of every evidence file the case's analyses read, one entry per path."""
    latest: dict[str, dict] = {}
    for m in manifests(data_dir, case_id):
        for f in m["files"]:
            if isinstance(f, dict) and f.get("path"):
                latest[f["path"]] = {**f, "run": m.get("run")}
    return list(latest.values())


def close(data_dir: str, case_id: str, outcome: str, summary: str):
    """Close the case with its outcome (asked only now) and a closing summary."""
    if outcome not in OUTCOMES:
        raise CaseError("Choose the outcome.")
    summary = _text(summary, DESCRIPTION_MAX)

    def change(c):
        if c.get("status") == "processing":
            raise CaseError("Wait for the analysis to finish before closing the case.")
        c.update(status="closed", closed=now(), outcome=outcome, summary=summary)
        _enter(c, "closed")
        c["phase_times"]["closed"] = c["closed"]       # the latest close counts after a reopen
    update(data_dir, case_id, change)
    log(data_dir, case_id, f"Closed: {OUTCOMES[outcome]}" + (f". {summary}" if summary else ""))


def reopen(data_dir: str, case_id: str):
    def change(c):
        if c.get("status") != "closed":
            raise CaseError("This case is not closed.")
        c.update(phase="remediation" if c.get("analyses") else "intake", status="open", closed=None)
        c.setdefault("phase_times", {}).pop("closed", None)
    update(data_dir, case_id, change)
    log(data_dir, case_id, "Reopened")


# -- tasks ------------------------------------------------------------------------------------
# Remediation tasks: case["tasks"], each {id, text, owner, due, status, created, done_at, by}.
TASK_STATUSES = {"open": "Open", "done": "Done", "dropped": "Dropped"}
TASK_MAX = 300


def tasks(case: dict) -> list[dict]:
    """The case's tasks, in the order they were added."""
    return [t for t in case.get("tasks") or [] if isinstance(t, dict) and t.get("id")]


def open_tasks(case: dict) -> list[dict]:
    return [t for t in tasks(case) if t.get("status", "open") == "open"]


def task_overdue(task: dict, today: str = "") -> bool:
    """An open task whose due date has passed (``today`` as YYYY-MM-DD, default this computer's date)."""
    today = today or datetime.now().date().isoformat()
    return task.get("status", "open") == "open" and bool(task.get("due")) and task["due"] < today


def _due(due) -> str:
    due = _line(due, 10)
    if due:
        try:
            datetime.strptime(due, "%Y-%m-%d")
        except ValueError:
            raise CaseError("Due date: use a date such as 2026-11-30.") from None
    return due


def _task_change(data_dir: str, case_id: str, task_id: str, edit) -> dict:
    """Apply ``edit(task)`` to one task of an open case; returns a copy of the task as it was."""
    found: list[dict] = []

    def change(c):
        if c.get("status") == "closed":
            raise CaseError("This case is closed.")
        task = next((t for t in tasks(c) if t["id"] == task_id), None)
        if task is None:
            raise CaseError("No such task.")
        found.append(dict(task))
        edit(task)
    update(data_dir, case_id, change)
    return found[0]


def add_task(data_dir: str, case_id: str, text: str, owner: str = "", due: str = "", by: str = "") -> dict:
    """Add an open remediation task (an action, who does it, by when); ids are T1, T2, ..."""
    text, owner, due = _line(text, TASK_MAX), _line(owner, SHORT_MAX), _due(due)
    if not text:
        raise CaseError("Say what needs doing.")
    made: list[dict] = []

    def change(c):
        if c.get("status") == "closed":
            raise CaseError("This case is closed.")
        have = c.setdefault("tasks", [])
        n = max((int(m.group(1)) for t in have if (m := re.fullmatch(r"T(\d+)", str(t.get("id"))))), default=0)
        task = {"id": f"T{n + 1}", "text": text, "owner": owner, "due": due, "status": "open",
                "created": now(), "done_at": None, "by": _line(by, SHORT_MAX)}
        have.append(task)
        made.append(task)
    update(data_dir, case_id, change)
    task = made[0]
    extra = "".join(f", {k} {v}" for k, v in (("owner", owner), ("due", due)) if v)
    log(data_dir, case_id, f"Task {task['id']} added: {text}{extra}", by=by)
    return task


def set_task_status(data_dir: str, case_id: str, task_id: str, status: str, by: str = ""):
    """Mark a task open, done or dropped."""
    if status not in TASK_STATUSES:
        raise CaseError("Not a task status.")

    def edit(t):
        t["status"] = status
        t["done_at"] = now() if status == "done" else None
    before = _task_change(data_dir, case_id, task_id, edit)
    if before.get("status", "open") != status:
        verb = {"open": "reopened", "done": "done", "dropped": "dropped"}[status]
        log(data_dir, case_id, f"Task {task_id} {verb}: {before.get('text', '')}", by=by)


def edit_task(data_dir: str, case_id: str, task_id: str, text: str | None = None, owner: str | None = None,
              due: str | None = None, by: str = ""):
    """Change a task's action, owner or due date (None leaves a field as it is)."""
    new: dict[str, str] = {}
    if text is not None:
        new["text"] = _line(text, TASK_MAX)
        if not new["text"]:
            raise CaseError("Say what needs doing.")
    if owner is not None:
        new["owner"] = _line(owner, SHORT_MAX)
    if due is not None:
        new["due"] = _due(due)
    before = _task_change(data_dir, case_id, task_id, lambda t: t.update(new))
    changed = [k for k, v in new.items() if (before.get(k) or "") != v]
    if changed:
        log(data_dir, case_id, f"Task {task_id} edited ({', '.join(changed)}): {new.get('text', before.get('text', ''))}",
            by=by)
