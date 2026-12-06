"""The analysts who work investigations: a list of names kept in ``<data_dir>/analysts.json``.

The names are for assignment and for "who did it" on a case's timeline. Choosing a name in the
browser is an honor system, not a sign-in (see ARCHITECTURE.md, "Upload page security").
"""
from __future__ import annotations

import json
import os
import threading

from . import cases
from .cases import SHORT_MAX, CaseError

FILENAME = "analysts.json"
MAX_ANALYSTS = 200
_lock = threading.Lock()


def clean_name(name) -> str:
    return " ".join(str(name or "").split())[:SHORT_MAX]


def analysts(data_dir: str) -> list[str]:
    """The analysts' names, in the order they were added."""
    try:
        with open(os.path.join(data_dir, FILENAME), encoding="utf-8") as fh:
            names = json.load(fh)
    except (OSError, ValueError):
        return []
    if not isinstance(names, list):
        return []
    out: list[str] = []
    for n in names:
        n = clean_name(n) if isinstance(n, str) else ""
        if n and n.casefold() not in {x.casefold() for x in out}:
            out.append(n)
    return out


def _save(data_dir: str, names: list[str]):
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, FILENAME)
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(names, fh, indent=2)
    os.replace(path + ".tmp", path)


def add(data_dir: str, name: str) -> str:
    name = clean_name(name)
    if not name:
        raise CaseError("Type the analyst's name.")
    with _lock:
        names = analysts(data_dir)
        if name.casefold() in {n.casefold() for n in names}:
            raise CaseError(f"{name} is already on the team.")
        if len(names) >= MAX_ANALYSTS:
            raise CaseError("The team list is full.")
        _save(data_dir, names + [name])
    return name


def remove(data_dir: str, name: str):
    with _lock:
        _save(data_dir, [n for n in analysts(data_dir) if n != name])


def known(data_dir: str, name: str) -> str:
    """``name`` as listed when it is on the team, else ""."""
    return name if name and name in analysts(data_dir) else ""


def assign(data_dir: str, case_id: str, name: str, by: str = ""):
    """Assign the case to an analyst on the team ("" unassigns it); logged with who did it."""
    name = clean_name(name)
    if name and not known(data_dir, name):
        raise CaseError("Choose an analyst from the team.")
    changed = []

    def change(c):
        if (c.get("assignee") or "") != name:
            c["assignee"] = name
            changed.append(name)
    cases.update(data_dir, case_id, change)
    if changed:
        cases.log(data_dir, case_id, f"Assigned to {name}" if name else "Unassigned", by=by)
