"""Observables across investigations: the indicators, hosts and CVEs each case has seen, which
cases share them, and a watchlist of indicators every new case analysis also looks for.

An observable is a (type, value) pair from one of:

- the IOC matches of a case's analyses (``ioc_matches`` in results.json),
- the hosts with indicator matches in those analyses (type ``host``),
- the CVEs of their P1 and P2 findings (type ``cve``),
- the case's pins, of every kind (cases.PIN_KINDS).

Reading results.json is the slow part (it can be tens of MB), so what each analysis holds is kept in
``<data folder>/observables/index.json``, reused while results.json keeps its size and time; each
case's pins are reused while its ``updated`` stamp is the same. The watchlist is
``<data folder>/observables/watchlist.csv``, in the ``type,indicator,source_url`` form IOC lists use.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import shutil
import tempfile
import threading
from urllib.parse import urlsplit

from . import cases
from .ioc_archive import TYPES as IOC_TYPES
from .ioc_archive import guess_kind, indicator_value

FOLDER = "observables"
INDEX = "index.json"
WATCHLIST = "watchlist.csv"
WATCH_COLUMNS = ["type", "indicator", "source_url"]
WATCH_MAX = 5000
SNAPSHOT = "observables_watchlist.csv"      # the watchlist as a case analysis read it (in <run>/in/)
VERSION = 1
LABELS = {"ip": "IP address", "domain": "Domain", "url": "URL", "hash": "File hash", "cve": "CVE",
          "package": "Package", "host": "Host", "identity": "Cloud identity", "alert": "Alert", "event": "Event"}
WATCHABLE = sorted(IOC_TYPES)

_lock = threading.Lock()                     # the index
_wlock = threading.Lock()                    # the watchlist
_memo: dict[str, tuple[object, list[dict]]] = {}


class ObservableError(ValueError):
    """A watchlist request the person can fix (shown on the page)."""


def folder(data_dir: str) -> str:
    return os.path.join(data_dir, FOLDER)


def normalize(kind: str, value) -> str:
    """The form a value is compared in across cases ("" when it is not a valid one of its kind)."""
    value = " ".join(str(value or "").split())[:300]
    if kind in IOC_TYPES:
        return indicator_value(kind, value)
    if kind == "host":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return value.lower()
    return value


def _stamp(t) -> str:
    """An ISO time cut to the second, so times with and without a zone sort together."""
    return str(t or "")[:19]


# -- what one analysis and one case hold ---------------------------------------------------------
def run_items(results_path: str) -> dict:
    """The observables in one analysis's results.json: {"seen": [first, last], "items": [[type, value]]}.
    Its time is the analysis's data window, else when it was made."""
    with open(results_path, encoding="utf-8") as fh:
        res = json.load(fh)
    if not isinstance(res, dict):
        return {"seen": ["", ""], "items": []}
    summary = res.get("summary") if isinstance(res.get("summary"), dict) else {}
    made = res.get("generated") or ""
    found: set[tuple[str, str]] = set()
    for m in res.get("ioc_matches") or []:
        if isinstance(m, dict) and m.get("type") in IOC_TYPES and (v := normalize(m["type"], m.get("value"))):
            found.add((m["type"], v))
    for h in res.get("hosts") or []:
        if isinstance(h, dict) and h.get("indicators") and (v := normalize("host", h.get("host"))):
            found.add(("host", v))
    for f in res.get("findings") or []:
        if isinstance(f, dict) and f.get("priority") in ("P1", "P2"):
            for cve in f.get("cves") or []:
                if v := normalize("cve", cve):
                    found.add(("cve", v))
    return {"seen": [_stamp(summary.get("window_start") or made), _stamp(summary.get("window_end") or made)],
            "items": sorted([list(x) for x in found])}


def case_items(case: dict) -> list[list[str]]:
    """The case's pins as [type, value, when]."""
    out = []
    for p in case.get("pins") or []:
        if not isinstance(p, dict):
            continue
        kind, value = cases.pin_key(p)
        if kind in LABELS and (v := normalize(kind, value)):
            out.append([kind, v, _stamp(p.get("when") or p.get("at"))])
    return out


# -- the index -------------------------------------------------------------------------------
def _read_index(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) and data.get("version") == VERSION else {}


def _write_json(path: str, data):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


def _default_out(data_dir: str):
    return lambda run_id: os.path.join(data_dir, run_id, "out")


def refresh(data_dir: str, run_out=None) -> tuple[dict, dict]:
    """Bring the index up to date with the cases and their analyses: only results.json files that
    changed (size or time) and cases whose ``updated`` changed are read again. Returns the index and
    the cases by id."""
    run_out = run_out or _default_out(data_dir)
    path = os.path.join(folder(data_dir), INDEX)
    every = {c["id"]: c for c in cases.all_cases(data_dir)}
    with _lock:
        index = _read_index(path)
        old_cases, old_runs = index.get("cases") or {}, index.get("runs") or {}
        new_cases, new_runs, dirty = {}, {}, not index
        for cid, case in every.items():
            hit = old_cases.get(cid)
            if isinstance(hit, dict) and hit.get("updated") == case.get("updated"):
                new_cases[cid] = hit
            else:
                new_cases[cid] = {"updated": case.get("updated"), "pins": case_items(case)}
                dirty = True
            for run_id in case.get("analyses") or []:
                if run_id in new_runs:
                    continue
                results = os.path.join(run_out(run_id), "results.json")
                try:
                    st = os.stat(results)
                except OSError:
                    dirty = dirty or run_id in old_runs
                    continue
                stamp = [st.st_size, st.st_mtime_ns]
                hit = old_runs.get(run_id)
                if isinstance(hit, dict) and hit.get("stamp") == stamp:
                    new_runs[run_id] = hit
                    continue
                try:
                    new_runs[run_id] = {"stamp": stamp, **run_items(results)}
                except (OSError, ValueError, UnicodeError):
                    new_runs[run_id] = {"stamp": stamp, "seen": ["", ""], "items": []}
                dirty = True
        dirty = dirty or set(old_cases) != set(new_cases) or set(old_runs) != set(new_runs)
        index = {"version": VERSION, "cases": new_cases, "runs": new_runs}
        if dirty:
            try:
                _write_json(path, index)
            except OSError:
                pass                              # a read-only data folder still gets the page
    return index, every


def collect(data_dir: str, run_out=None) -> list[dict]:
    """Every observable: type, value, the cases it appears in (id, title, status), first and last
    seen, how many times it was seen (analyses and pins), and whether it is in 2+ cases."""
    index, every = refresh(data_dir, run_out)
    key = (tuple((cid, c.get("updated"), c.get("title"), c.get("status")) for cid, c in sorted(every.items())),
           tuple((r, tuple(e["stamp"])) for r, e in sorted(index["runs"].items())))
    with _lock:
        hit = _memo.get(data_dir)
        if hit and hit[0] == key:
            return hit[1]
    found: dict[tuple[str, str], dict] = {}

    def see(kind: str, value: str, cid: str, first: str, last: str):
        o = found.setdefault((kind, value), {"type": kind, "value": value, "case_ids": [], "first_seen": "",
                                             "last_seen": "", "count": 0})
        if cid not in o["case_ids"]:
            o["case_ids"].append(cid)
        if first and (not o["first_seen"] or first < o["first_seen"]):
            o["first_seen"] = first
        if last and last > o["last_seen"]:
            o["last_seen"] = last
        o["count"] += 1

    for cid, case in every.items():
        for run_id in dict.fromkeys(case.get("analyses") or []):
            entry = index["runs"].get(run_id)
            if not entry:
                continue
            first, last = entry.get("seen") or ["", ""]
            for kind, value in entry.get("items") or []:
                see(kind, value, cid, first, last)
        for kind, value, when in (index["cases"].get(cid) or {}).get("pins") or []:
            see(kind, value, cid, when, when)
    out = []
    for o in found.values():
        ids = o.pop("case_ids")
        o["cases"] = [{"id": i, "title": every[i].get("title", ""), "status": every[i].get("status", "")}
                      for i in sorted(ids, key=lambda i: every[i].get("updated") or "", reverse=True)]
        o["recurring"] = len(ids) > 1
        out.append(o)
    out.sort(key=lambda o: (o["type"], o["value"]))
    out.sort(key=lambda o: (len(o["cases"]), o["last_seen"]), reverse=True)     # most cases, then latest
    with _lock:
        _memo[data_dir] = (key, out)
    return out


def related(data_dir: str, case_id: str, run_out=None) -> list[dict]:
    """Other cases sharing observables with this one: [{"case": {id, title, status}, "shared": [(type, value)]}],
    most shared first."""
    by_case: dict[str, dict] = {}
    for o in collect(data_dir, run_out):
        if not o["recurring"] or not any(c["id"] == case_id for c in o["cases"]):
            continue
        for c in o["cases"]:
            if c["id"] != case_id:
                by_case.setdefault(c["id"], {"case": c, "shared": []})["shared"].append((o["type"], o["value"]))
    return sorted(by_case.values(), key=lambda r: (-len(r["shared"]), r["case"]["id"]))


# -- the watchlist -----------------------------------------------------------------------------
def watchlist_path(data_dir: str) -> str:
    return os.path.join(folder(data_dir), WATCHLIST)


def watchlist(data_dir: str) -> list[dict]:
    """The watched indicators: [{"type", "indicator", "source_url"}], in the order added."""
    try:
        with open(watchlist_path(data_dir), newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
    except (OSError, UnicodeError, csv.Error):
        return []
    out = []
    for r in rows:
        kind = (r.get("type") or "").strip().lower()
        value = indicator_value(kind, r.get("indicator") or "") if kind in IOC_TYPES else ""
        if value:
            out.append({"type": kind, "indicator": value, "source_url": (r.get("source_url") or "").strip()})
    return out


def _save_watchlist(data_dir: str, rows: list[dict]):
    path = watchlist_path(data_dir)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), suffix=".tmp")
    with os.fdopen(fd, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, WATCH_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, path)


def checked(kind: str, value: str) -> tuple[str, str]:
    """A watchable (type, indicator): a host is watched as its address."""
    kind = (kind or "").strip().lower()
    if kind == "host":
        kind = "ip"
    if kind not in IOC_TYPES:
        raise ObservableError("Only IP addresses, domains, URLs, file hashes, CVEs and packages can be watched.")
    v = indicator_value(kind, " ".join(str(value or "").split()))
    ok = bool(v) and (re.fullmatch(r"\w[\w.@/+:-]{0,199}", v) if kind == "package" else guess_kind(v)[0] == kind)
    if not ok:
        raise ObservableError(f"That is not a valid {LABELS[kind].lower()}.")
    return kind, v


def watch(data_dir: str, kind: str, value: str, source_url: str = "") -> bool:
    """Add an indicator to the watchlist; False when it was already there."""
    kind, value = checked(kind, value)
    source_url = (source_url or "").strip()
    if source_url:
        try:
            parts = urlsplit(source_url)
        except ValueError:
            parts = None
        if (not parts or parts.scheme not in ("http", "https") or not parts.netloc or parts.username
                or parts.password or len(source_url) > 500 or re.search(r"[\s;]", source_url)):
            raise ObservableError("The source link must be an http or https address.")
    with _wlock:
        rows = watchlist(data_dir)
        if any((r["type"], r["indicator"]) == (kind, value) for r in rows):
            return False
        if len(rows) >= WATCH_MAX:
            raise ObservableError(f"The watchlist holds at most {WATCH_MAX} indicators.")
        rows.append({"type": kind, "indicator": value, "source_url": source_url})
        _save_watchlist(data_dir, rows)
    return True


def unwatch(data_dir: str, kind: str, value: str) -> bool:
    """Take an indicator off the watchlist; False when it was not there."""
    try:
        kind, value = checked(kind, value)
    except ObservableError:
        return False
    with _wlock:
        rows = watchlist(data_dir)
        keep = [r for r in rows if (r["type"], r["indicator"]) != (kind, value)]
        if len(keep) == len(rows):
            return False
        _save_watchlist(data_dir, keep)
    return True


def watched(data_dir: str) -> set[tuple[str, str]]:
    return {(r["type"], r["indicator"]) for r in watchlist(data_dir)}


def snapshot(data_dir: str, run_root: str) -> str | None:
    """Copy the watchlist into a run's input folder for its analysis to read as an IOC list; None
    when the watchlist is empty. The copy keeps what the analysis looked for, even if the
    watchlist changes later."""
    with _wlock:
        if not watchlist(data_dir):
            return None
        dest = os.path.join(run_root, "in", SNAPSHOT)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copyfile(watchlist_path(data_dir), dest)
    return dest
