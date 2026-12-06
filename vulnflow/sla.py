"""Service-level targets for investigations: how long a case may take to reach Triage and to be
contained, per severity, and where each case stands against them.

Two clocks run on every case:

- triage:  from when the case was opened to when it first reached Triage (``phase_times.triage``)
- contain: from the Detected time (or, without one, when the case was opened) to the Contained time

Targets are kept in ``<data_dir>/sla.json`` (seconds, per severity); missing values fall back to
``DEFAULTS``. Times without a zone are taken as this computer's local time, as in cases.py.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime

from . import cases

FILENAME = "sla.json"
CLOCKS = [("triage", "Triage"), ("contain", "Contain")]
HOUR = 3600
DEFAULTS: dict[str, dict[str, int]] = {
    "Critical": {"triage": 1 * HOUR, "contain": 24 * HOUR},
    "High": {"triage": 4 * HOUR, "contain": 72 * HOUR},
    "Medium": {"triage": 24 * HOUR, "contain": 168 * HOUR},
    "Low": {"triage": 72 * HOUR, "contain": 720 * HOUR},
}
MAX_TARGET = 365 * 24 * HOUR
_lock = threading.Lock()


def targets(data_dir: str) -> dict:
    """The targets in force: ``{severity: {"triage": seconds, "contain": seconds}}`` for every
    severity, the saved ones over the defaults."""
    out = {sev: dict(v) for sev, v in DEFAULTS.items()}
    try:
        with open(os.path.join(data_dir, FILENAME), encoding="utf-8") as fh:
            saved = json.load(fh)
    except (OSError, ValueError):
        saved = {}
    if isinstance(saved, dict):
        for sev, clocks in saved.items():
            if sev in out and isinstance(clocks, dict):
                for key, _ in CLOCKS:
                    v = clocks.get(key)
                    if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 < v <= MAX_TARGET:
                        out[sev][key] = int(v)
    return out


def save_targets(data_dir: str, values: dict):
    """Save targets (same shape as ``targets()``); values outside 1 minute to a year are refused."""
    clean = {}
    for sev in DEFAULTS:
        clean[sev] = {}
        for key, label in CLOCKS:
            v = (values.get(sev) or {}).get(key)
            if not isinstance(v, (int, float)) or isinstance(v, bool) or not 60 <= v <= MAX_TARGET:
                raise cases.CaseError(f"{sev} {label.lower()}: give a number of hours, up to a year.")
            clean[sev][key] = int(v)
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, FILENAME)
    with _lock:
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(clean, fh, indent=2)
        os.replace(path + ".tmp", path)


def _clock(start: str | None, end: str | None, target: int, closed: datetime | None, now: datetime) -> dict:
    t0, t1 = cases._parse(start), cases._parse(end)
    out: dict = {"target": target, "start": start or None, "end": end if t1 else None,
                 "elapsed": None, "remaining": None, "state": "stopped"}
    if t0 is None:
        return out
    stop = t1 or closed or now
    elapsed = max(0.0, (stop - t0).total_seconds())
    out.update(elapsed=elapsed, remaining=target - elapsed)
    if t1:
        out["state"] = "met" if elapsed <= target else "breached"
    elif closed:
        out["state"] = "stopped"
    else:
        out["state"] = "running" if elapsed <= target else "breached"
    return out


def status(case: dict, targets: dict, now: datetime | None = None) -> dict:
    """Where ``case`` stands against ``targets`` at ``now`` (naive local time; default: now).

    Returns ``{"severity", "triage": clock, "contain": clock, "current", "over"}``. A clock is
    ``{"target", "start", "end", "elapsed", "remaining", "state"}``: seconds (``remaining`` is
    negative once over), the ISO start and end (None when not reached), and ``state``: ``met``
    (ended within target), ``breached`` (ended late, or still running past target), ``running``
    (within target, not ended) or ``stopped`` (the case closed without the end time, or no start).
    ``current`` is the clock still ticking (triage first), or None; ``over`` is True when it is
    past its target."""
    now = now or datetime.now()
    severity = case.get("severity") if case.get("severity") in targets else "Medium"
    goal = targets.get(severity) or DEFAULTS["Medium"]
    phases = case.get("phase_times") or {}
    times = case.get("times") or {}
    closed = cases._parse(case.get("closed")) if case.get("status") == "closed" else None
    triage_end = phases.get("triage") or phases.get("remediation")
    out: dict = {"severity": severity,
                 "triage": _clock(case.get("opened"), triage_end, goal["triage"], closed, now),
                 "contain": _clock(times.get("detected") or case.get("opened"), times.get("contained"),
                                   goal["contain"], closed, now)}
    current = next((k for k, _ in CLOCKS if out[k]["state"] in ("running", "breached") and not out[k]["end"]), None)
    out["current"] = current
    out["over"] = bool(current) and out[current]["state"] == "breached"
    return out


def span(seconds: float) -> str:
    """A short duration: 40m, 3h 10m, 4d 2h."""
    m = int(abs(seconds) // 60)
    if m < 60:
        return f"{m}m"
    h, m = divmod(m, 60)
    if h < 48:
        return f"{h}h {m}m" if m else f"{h}h"
    d, h = divmod(h, 24)
    return f"{d}d {h}h" if h else f"{d}d"


def summary(st: dict) -> tuple[str, str]:
    """One line for lists: (text, kind) with kind running, over, met, missed or "" (nothing to show)."""
    cur = st.get("current")
    if cur:
        rem = st[cur]["remaining"]
        return (f"{span(rem)} left", "running") if rem >= 0 else (f"over by {span(rem)}", "over")
    states = [st[k]["state"] for k, _ in CLOCKS]
    if "breached" in states:
        return "missed", "missed"
    if all(s == "met" for s in states):
        return "met", "met"
    return "", ""


def clock_label(key: str) -> str:
    return dict(CLOCKS).get(key, key)
