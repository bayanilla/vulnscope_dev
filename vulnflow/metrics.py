"""SOC metrics over the investigations: how many cases come in and go out, how long they take,
how they end and where the open load sits. Pure: ``compute`` takes the cases and the time to count
from, and reads nothing from disk (the page fills older cases' triage time from their timeline
first with ``with_triage_time``)."""
from __future__ import annotations

import importlib
import statistics
from datetime import datetime, timedelta

from .cases import OUTCOMES, SEVERITIES, _parse, durations

PERIODS = {"7": 7, "30": 30, "90": 90, "all": None}
DEFAULT_PERIOD = "30"
WEEKS = 12
TOP_NETWORKS = 10
# Open cases by age: (label, upper bound in days; None for no bound).
AGE_BUCKETS = [("<1d", 1), ("1–3d", 3), ("3–7d", 7), ("7–30d", 30), (">30d", None)]
NO_NETWORK = "No network"
UNASSIGNED = "Unassigned"


def with_triage_time(case: dict, timeline: list[dict]) -> dict:
    """The case with ``phase_times["triage"]`` taken from its timeline when it has none (cases made
    before phase times were kept): the time of the first line saying it moved to Triage. A copy;
    the case itself is unchanged."""
    if (case.get("phase_times") or {}).get("triage"):
        return case
    hits = [e.get("at") for e in timeline if "moved to triage" in str(e.get("text", "")).lower() and e.get("at")]
    if not hits:
        return case
    first = min(hits, key=lambda s: _parse(s) or datetime.max)
    return {**case, "phase_times": {**(case.get("phase_times") or {}), "triage": first}}


def _median(values: list[float]) -> dict:
    return {"seconds": statistics.median(values) if values else None, "n": len(values)}


def _week_start(t: datetime) -> datetime:
    return datetime(t.year, t.month, t.day) - timedelta(days=t.weekday())


def compute(cases: list[dict], now: datetime, period_days: int | None = 30, filters: dict | None = None,
            sla_targets: dict | None = None) -> dict:
    """Every figure on the Metrics page as plain JSON-ready data.

    ``period_days`` (None for all time) bounds what counts as opened and closed in the period;
    the backlog, its ages, the SLA and the assignee load are as of ``now``. ``filters`` may hold
    ``network`` and ``severity``. ``sla_targets`` (from vulnflow.sla, when present) turns on the
    over-SLA count."""
    filters = {k: str(v) for k, v in (filters or {}).items() if k in ("network", "severity") and v}
    since = now - timedelta(days=period_days) if period_days else None
    networks = sorted({str(c.get("network") or "") for c in cases} - {""}, key=str.lower)
    picked = [c for c in cases
              if (not filters.get("network") or (c.get("network") or "") == filters["network"])
              and (not filters.get("severity") or (c.get("severity") or "") == filters["severity"])]

    def in_period(stamp) -> bool:
        t = _parse(stamp) if stamp else None
        return t is not None and t <= now and (since is None or t >= since)

    opened = [c for c in picked if in_period(c.get("opened"))]
    closed = [c for c in picked if c.get("status") == "closed" and in_period(c.get("closed"))]
    backlog = [c for c in picked if c.get("status") != "closed"]
    took = {c["id"]: durations(c) for c in picked if c.get("id")}

    def spans(group: list[dict], name: str) -> list[float]:
        return [d[name] for c in group if name in (d := took.get(c.get("id"), {}))]

    medians = {"to_triage": _median(spans(opened, "to_triage")),
               "to_close": _median(spans(closed, "to_close")),
               "dwell": _median(spans(opened, "dwell")),
               "to_contain": _median(spans(opened, "to_contain"))}
    benign = sum(1 for c in closed if c.get("outcome") == "benign")

    # Opened and closed per calendar week (Monday first), the last WEEKS weeks whatever the period.
    first_week = _week_start(now) - timedelta(weeks=WEEKS - 1)
    weekly = [{"week": (first_week + timedelta(weeks=i)).date().isoformat(), "opened": 0, "closed": 0}
              for i in range(WEEKS)]
    for c in picked:
        for key, stamp in (("opened", c.get("opened")), ("closed", c.get("closed") if c.get("status") == "closed" else None)):
            t = _parse(stamp) if stamp else None
            if t and first_week <= t <= now:
                weekly[(t - first_week).days // 7][key] += 1

    ages = {label: 0 for label, _ in AGE_BUCKETS}
    for c in backlog:
        t = _parse(c.get("opened")) if c.get("opened") else None
        days = max(0.0, (now - t).total_seconds() / 86400) if t else 0.0
        ages[next(label for label, top in AGE_BUCKETS if top is None or days < top)] += 1

    by_severity = [{"severity": s, **_median(spans([c for c in closed if c.get("severity") == s], "to_close"))}
                   for s in SEVERITIES]
    outcomes = [{"outcome": k, "label": label, "count": sum(1 for c in closed if c.get("outcome") == k)}
                for k, label in OUTCOMES.items()]
    per_network: dict[str, int] = {}
    for c in opened:
        name = c.get("network") or NO_NETWORK
        per_network[name] = per_network.get(name, 0) + 1
    top = sorted(per_network.items(), key=lambda kv: (-kv[1], kv[0].lower()))[:TOP_NETWORKS]

    assignees = None
    if any(c.get("assignee") for c in cases):
        load: dict[str, int] = {}
        for c in backlog:
            who = c.get("assignee") or UNASSIGNED
            load[who] = load.get(who, 0) + 1
        assignees = [{"assignee": k, "open": v} for k, v in sorted(load.items(), key=lambda kv: (-kv[1], kv[0].lower()))]

    over_sla = None
    if sla_targets is not None:
        sla = sla_module()
        if sla is not None:
            over_sla = sum(1 for c in backlog
                           if any(isinstance(v, dict) and v.get("state") == "breached"
                                  for v in (sla.status(c, sla_targets, now) or {}).values()))

    return {"now": now.isoformat(timespec="seconds"), "period_days": period_days,
            "since": since.isoformat(timespec="seconds") if since else None, "filters": filters,
            "options": {"networks": networks, "severities": list(SEVERITIES)},
            "counts": {"cases": len(picked), "opened": len(opened), "closed": len(closed),
                       "backlog": len(backlog), "over_sla": over_sla},
            "medians": medians,
            "benign_rate": {"rate": benign / len(closed) if closed else None, "benign": benign, "closed": len(closed)},
            "weekly": weekly,
            "backlog_age": [{"bucket": k, "count": v} for k, v in ages.items()],
            "close_by_severity": by_severity,
            "outcomes": outcomes,
            "networks": [{"network": k, "count": v} for k, v in top],
            "assignees": assignees}


def sla_module():
    """vulnflow.sla (SLA targets and clocks) when this build has it, else None."""
    try:
        return importlib.import_module(f"{__package__}.sla")
    except ImportError:
        return None


def duration_text(seconds: float | None) -> str:
    """A span as short text: 45m, 5h 20m, 3.5d; a dash when unknown."""
    if seconds is None:
        return "—"
    minutes = int(round(seconds / 60))
    if minutes < 60:
        return f"{minutes}m"
    if minutes < 48 * 60:
        h, m = divmod(minutes, 60)
        return f"{h}h {m}m" if m else f"{h}h"
    return f"{seconds / 86400:.1f}d"
