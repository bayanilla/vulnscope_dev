"""Investigations: a case that groups the analyses, notes and decisions of one piece of work.

A case is a folder of plain files beside the runs, so nothing else changes and no database is
needed::

    <data_dir>/cases/<case id>/case.json        title, details, phase, status, analyses, evidence
    <data_dir>/cases/<case id>/timeline.jsonl   append-only: what happened and when, notes included

Each analysis stays an ordinary run (``<data_dir>/<run id>/``); the case only lists its id. A case
moves through five phases: Intake and Analysis follow the analyses, Triage, Remediation and
Closed are the analyst's calls. Status (open, processing, needs attention, closed) is kept apart
from the phase.
"""
from __future__ import annotations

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
                "analyses": [], "comparisons": [], "sources": []}
        _write(os.path.join(base, case_id, "case.json"), case)
    log(data_dir, case_id, "Case created")
    return case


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


def log(data_dir: str, case_id: str, text: str, kind: str = "event"):
    """Add a line to the case's timeline (kind "event" or "note")."""
    entry = {"at": now(), "kind": kind, "text": text}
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


def add_note(data_dir: str, case_id: str, text: str):
    text = _text(text, NOTE_MAX)
    if not text:
        raise CaseError("The note is empty.")
    update(data_dir, case_id, lambda c: None)
    log(data_dir, case_id, text, "note")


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
        c["phase"] = phase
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
            c["phase"] = "analysis"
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
            c["phase"] = "triage"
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
def pin(data_dir: str, case_id: str, host: str, why: str = ""):
    """Keep a host on the case as a lead (shown on its page until unpinned)."""
    host = _line(host, 100)
    if not host:
        raise CaseError("Nothing to pin.")
    added = []

    def change(c):
        pins = c.setdefault("pins", [])
        if not any(p.get("host") == host for p in pins):
            pins.append({"host": host, "why": _line(why, 300), "at": now()})
            added.append(host)
    update(data_dir, case_id, change)
    if added:
        log(data_dir, case_id, f"Pinned {host} as a lead")


def unpin(data_dir: str, case_id: str, host: str):
    removed = []

    def change(c):
        before = len(c.get("pins") or [])
        c["pins"] = [p for p in c.get("pins") or [] if p.get("host") != host]
        if len(c["pins"]) != before:
            removed.append(host)
    update(data_dir, case_id, change)
    if removed:
        log(data_dir, case_id, f"Unpinned {host}")


def close(data_dir: str, case_id: str, outcome: str, summary: str):
    """Close the case with its outcome (asked only now) and a closing summary."""
    if outcome not in OUTCOMES:
        raise CaseError("Choose the outcome.")
    summary = _text(summary, DESCRIPTION_MAX)

    def change(c):
        if c.get("status") == "processing":
            raise CaseError("Wait for the analysis to finish before closing the case.")
        c.update(phase="closed", status="closed", closed=now(), outcome=outcome, summary=summary)
    update(data_dir, case_id, change)
    log(data_dir, case_id, f"Closed: {OUTCOMES[outcome]}" + (f". {summary}" if summary else ""))


def reopen(data_dir: str, case_id: str):
    def change(c):
        if c.get("status") != "closed":
            raise CaseError("This case is not closed.")
        c.update(phase="remediation" if c.get("analyses") else "intake", status="open", closed=None)
    update(data_dir, case_id, change)
    log(data_dir, case_id, "Reopened")
