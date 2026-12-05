"""Saved column mappings for log layouts no named reader knows.

When the fallback reader (parsers/generic.py) meets a layout it has to guess, the run uses the
guess straight away and the report flags it. The analyst can then approve the guess, or correct
it, on the results page (or with ``vulnflow mappings approve``). The approved mapping is saved
here, keyed by the layout's fingerprint (parsers/layout.py), and every later file with the same
layout is read with it instead of a guess.

A mapping is data, never code: which column (or JSON / key=value key) holds which field. Each
approval of the same layout adds a new version; the newest one that is not retired is used.

Stored as one JSON file beside the branding settings: ``$VULNSCOPE_HOME/mappings.json``
(default ``~/.vulnscope``). It holds column names only, no log values.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from .parsers import layout as lay

_lock = threading.Lock()
NAME_MAX = 80
LAYOUT_KEYS = ("mode", "delimiter", "width", "header", "titles", "keys", "fingerprint")


class MappingError(ValueError):
    """A mapping the analyst can fix (shown on the page)."""


def path() -> Path:
    home = os.environ.get("VULNSCOPE_HOME") or os.path.join(os.path.expanduser("~"), ".vulnscope")
    return Path(home) / "mappings.json"


def load_all() -> list[dict]:
    try:
        with open(path(), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    items = data.get("mappings") if isinstance(data, dict) else None
    return [m for m in items if isinstance(m, dict) and isinstance(m.get("layout"), dict)] if isinstance(items, list) else []


def _save_all(items: list[dict]) -> None:
    p = path()
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".mappings-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"mappings": items}, fh, indent=1)
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def find(fingerprint: str, items: list[dict] | None = None) -> dict | None:
    """The newest approved, not retired mapping for a layout."""
    live = [m for m in (load_all() if items is None else items)
            if m.get("fingerprint") == fingerprint and not m.get("retired")]
    return max(live, key=lambda m: m.get("version", 0)) if live else None


def check(layout: dict, fields: dict) -> dict:
    """``fields`` (field -> column position or key) cleaned against the layout's columns. Raises
    MappingError when the addresses are missing or a column is used twice."""
    cols = lay.columns(layout)
    out: dict = {}
    for field, ref in fields.items():
        if field not in lay.FIELDS or ref in (None, ""):
            continue
        if layout["mode"] == "table":
            try:
                ref = int(ref)
            except (TypeError, ValueError):
                raise MappingError(f"{lay.LABELS[field]}: not a column of this file") from None
            if not 0 <= ref < len(cols):
                raise MappingError(f"{lay.LABELS[field]}: not a column of this file")
        elif ref not in cols:
            raise MappingError(f"{lay.LABELS[field]}: not a field of this file")
        out[field] = ref
    for f in lay.REQUIRED:
        if f not in out:
            raise MappingError(f"Choose the column that holds the {lay.LABELS[f].lower()}.")
    used = [v for v in out.values()]
    if len(used) != len(set(used)):
        raise MappingError("Each column can hold only one field.")
    return out


def approve(layout: dict, fields: dict, name: str = "", from_file: str = "") -> dict:
    """Save ``fields`` for ``layout`` as a new version; returns the saved mapping."""
    if not isinstance(layout, dict) or layout.get("mode") not in ("table", "json", "json-doc", "key=value") \
            or not re.fullmatch(r"[0-9a-f]{16}", str(layout.get("fingerprint", ""))):
        raise MappingError("This file has no layout that can be saved.")
    clean = check(layout, fields)
    with _lock:
        items = load_all()
        fp = layout["fingerprint"]
        version = 1 + max((m.get("version", 0) for m in items if m.get("fingerprint") == fp), default=0)
        name = " ".join(str(name or "").split())[:NAME_MAX] or (from_file or "Log layout")[:NAME_MAX]
        entry = {"id": f"{fp}-v{version}", "fingerprint": fp, "version": version, "name": name,
                 "approved": datetime.now(timezone.utc).isoformat(timespec="seconds"), "retired": None,
                 "from_file": os.path.basename(from_file)[:NAME_MAX],
                 "layout": {k: layout[k] for k in LAYOUT_KEYS if k in layout}, "fields": clean}
        items.append(entry)
        _save_all(items)
    return entry


def retire(mapping_id: str) -> bool:
    """Stop using a mapping (kept in the file, marked retired). False when there is no such id."""
    with _lock:
        items = load_all()
        for m in items:
            if m.get("id") == mapping_id and not m.get("retired"):
                m["retired"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                _save_all(items)
                return True
    return False


def as_layout(mapping: dict) -> dict:
    """A saved mapping in the form parsers/layout.read takes."""
    return {**mapping["layout"], "fields": dict(mapping["fields"]), "guessed": []}


def describe(layout: dict) -> dict[str, str]:
    """field label -> column name, for reports and the page."""
    cols = lay.columns(layout)
    out = {}
    for field in lay.FIELDS:
        ref = layout.get("fields", {}).get(field)
        if ref is None:
            continue
        out[field] = cols[ref] if isinstance(ref, int) and 0 <= ref < len(cols) else str(ref)
    return out
