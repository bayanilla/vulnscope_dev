"""MITRE ATT&CK tags for what the network shows.

Each finding gets the techniques its exposure and indicators point to, as technique IDs in
``finding["techniques"]``. Hosts get the union of their findings' techniques, and the run gets an
``attack`` summary ``{id: {name, hosts, count}}`` that also counts the techniques of CloudTrail's
flagged calls. Tags are metadata only: they never change a score, a priority or a count.

A tag names the technique the traffic is consistent with, not proof that it was used; indicators
stay leads until host evidence confirms them. An IOC match alone maps to no technique.
"""
from __future__ import annotations

from collections.abc import Iterable

# Technique ID -> official ATT&CK name. The rules below only ever return IDs from this table.
TECHNIQUES = {
    "T1190": "Exploit Public-Facing Application",
    "T1071": "Application Layer Protocol",
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1021.004": "Remote Services: SSH",
    "T1021.006": "Remote Services: Windows Remote Management",
    "T1041": "Exfiltration Over C2 Channel",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1210": "Exploitation of Remote Services",
}
# New internal sessions over these ports after outside contact (correlate.LATERAL_PORTS).
LATERAL_TECHNIQUES = {3389: "T1021.001", 445: "T1021.002", 22: "T1021.004", 5985: "T1021.006", 5986: "T1021.006"}
ORDER = {t: i for i, t in enumerate(TECHNIQUES)}
URL = "https://attack.mitre.org/techniques/{}/"


def url(technique: str) -> str:
    """The technique's page on attack.mitre.org (sub-techniques as T1021/001)."""
    return URL.format(technique.replace(".", "/"))


def ordered(ids: Iterable[str]) -> list[str]:
    """Technique IDs once each: those in TECHNIQUES in table order, then any others sorted."""
    return sorted(set(ids), key=lambda t: (ORDER.get(t, len(ORDER)), t))


def finding_techniques(f: dict, contacts: Iterable[str] | None = None) -> list[str]:
    """The techniques one scored finding points to. ``contacts`` are the outside addresses that
    reached the vulnerable service (an upload to one of them is T1041, to any other T1048); without
    it they are taken from the finding itself (return-connection peers and outside top sources)."""
    exp = f.get("exposure") or {}
    inds = f.get("indicators") or []
    if contacts is None:
        contacts = {i.get("peer") for i in inds if i.get("type") == "return_connection"}
        contacts |= {s[0] for s in exp.get("top_sources") or () if len(s) > 2 and s[2]}
    contacts = set(contacts)
    out = []
    if exp.get("scope") == "port" and exp.get("external_sources") and f.get("exploit_available"):
        out.append("T1190")
    for i in inds:
        kind = i.get("type")
        if kind == "return_connection":
            out.append("T1071")
        elif kind == "new_lateral":
            out += [LATERAL_TECHNIQUES[p] for t in i.get("targets") or () for p in t.get("ports") or ()
                    if p in LATERAL_TECHNIQUES]
        elif kind == "exfil":
            out.append("T1041" if i.get("peer") in contacts else "T1048")
        elif kind == "lateral_spread":
            out.append("T1210")
    return ordered(out)


def _split(technique: str) -> tuple[str, str]:
    """CloudTrail's "T1110 Brute Force" -> ("T1110", "Brute Force")."""
    tid, _, name = (technique or "").partition(" ")
    return tid, TECHNIQUES.get(tid, name.strip())


def summarize(res: dict) -> dict:
    """{technique ID: {"name", "hosts": [addresses], "count"}} for the whole run, table order first.
    ``count`` is findings tagged plus CloudTrail calls flagged; ``hosts`` are the finding hosts and the
    flagged calls' source addresses."""
    rows: dict[str, dict] = {}

    def add(tid: str, name: str, hosts: Iterable[str], n: int) -> None:
        row = rows.setdefault(tid, {"name": name, "hosts": set(), "count": 0})
        row["hosts"].update(h for h in hosts if h)
        row["count"] += n

    for f in res.get("findings") or ():
        for tid in f.get("techniques") or ():
            add(tid, TECHNIQUES.get(tid, tid), [f.get("host", "")], 1)
    cloud = res.get("cloud") or {}
    rules = cloud.get("rules") or {}
    for rule, n in (cloud.get("rule_counts") or {}).items():
        tid, name = _split((rules.get(rule) or {}).get("technique", ""))
        if tid:
            add(tid, name, [r.get("ip", "") for r in cloud.get("flagged") or () if r.get("rule") == rule], int(n))
    return {tid: {"name": rows[tid]["name"], "hosts": sorted(rows[tid]["hosts"]), "count": rows[tid]["count"]}
            for tid in ordered(rows)}


def markdown_section(res: dict) -> list[str]:
    """The technical report's "ATT&CK techniques seen" table (no lines when nothing was tagged)."""
    seen = res.get("attack")
    if seen is None:
        seen = summarize(res)
    if not seen:
        return []
    L = ["## ATT&CK techniques seen", "",
         "Techniques the traffic and CloudTrail calls are consistent with. They follow the leads above, "
         "so they are not proof that a technique was used.", "",
         "| Technique | Name | Hosts | Count |", "|---|---|---:|---:|"]
    for tid, row in seen.items():
        name = str(row.get("name", "")).replace("|", "/")
        L.append(f"| {tid} | {name} | {len(row.get('hosts') or ())} | {row.get('count', 0)} |")
    return L + ["", "Each technique is described at https://attack.mitre.org/techniques/ (T1021.001 is T1021/001).", ""]
