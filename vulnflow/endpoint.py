"""Endpoint context for the Explorer: which process, command line and account made each connection.

Defender for Endpoint (parsers/mde.py) logs connections on the device itself, so unlike a network
sensor it knows the program and the user behind each one. The reader keeps that as events (stream
``mde_network``, plus ``mde_listen``, ``mde_inspected`` and ``mde_device``); this module gathers it
per host, per pair of addresses and per connection for the host card. Nothing here changes the flows
themselves, so every view (map, Investigate, Timeline, Attack paths) counts them as before.
"""
from __future__ import annotations

from collections import Counter, defaultdict

STREAMS = ("mde_network", "mde_listen", "mde_inspected", "mde_device")
MAX_PROCS = 25                 # processes listed per host card
MAX_CMDS = 3                   # distinct command lines kept per process
MAX_CMD_CHARS = 400
MAX_CONN_INDEX = 500_000       # connections indexed for the connection examples
MAX_LISTEN = 20
MAX_SIGNALS = 12


def _stream(events, name):
    if hasattr(events, "of_stream"):
        return events.of_stream(name)
    return (e for e in events if e.stream == name)


def _short(name: str) -> str:
    return (name or "").split(".", 1)[0]


def _cmd(s: str) -> str:
    s = (s or "").strip()
    return s if len(s) <= MAX_CMD_CHARS else s[:MAX_CMD_CHARS] + "…"


def _label(f: dict) -> str:
    p = f.get("process") or "unknown process"
    return f"{p} ({f['user']})" if f.get("user") else p


class Endpoint:
    """Everything the Explorer shows from endpoint telemetry. Empty when no Defender file was read."""

    def __init__(self):
        self.names: dict[str, str] = {}            # address -> device name
        self.hosts: dict[str, dict] = {}
        self.pairs: dict[tuple, Counter] = defaultdict(Counter)
        self.conns: dict[tuple, dict] = {}
        self._procs: dict[str, dict] = defaultdict(dict)

    def __bool__(self):
        return bool(self.hosts or self.names)

    def _host(self, ip: str) -> dict:
        h = self.hosts.get(ip)
        if h is None:
            h = self.hosts[ip] = {"devices": [], "macs": [], "listen": [], "signals": [], "connections": 0}
        return h

    def _device(self, ip: str, name: str):
        if not name:
            return
        h = self._host(ip)
        if name not in h["devices"]:
            h["devices"].append(name)
        self.names.setdefault(ip, name)

    def add_network(self, e):
        f = e.fields or {}
        local = f.get("local_ip")
        if not local:
            return
        self._device(local, f.get("device", ""))
        h = self._host(local)
        h["connections"] += 1
        remote = f.get("remote_ip")
        key = (f.get("process") or "", f.get("user") or "")
        p = self._procs[local].get(key)
        ts = e.ts.isoformat().replace("+00:00", "Z") if e.ts else None
        if p is None:
            p = self._procs[local][key] = {
                "process": key[0], "user": key[1], "folder": f.get("folder", ""), "parent": f.get("parent", ""),
                "sha1": f.get("sha1", ""), "integrity": f.get("integrity", ""), "cmds": [], "n": 0, "out": 0,
                "in": 0, "failed": 0, "remotes": Counter(), "ports": Counter(), "domains": Counter(),
                "first": ts, "last": ts}
        p["n"] += 1
        p["out" if f.get("direction") == "outbound" else "in"] += 1
        p["failed"] += f.get("action") in ("ConnectionFailed", "ConnectionAttempt")
        cmd = _cmd(f.get("command_line", ""))
        if cmd and cmd not in p["cmds"] and len(p["cmds"]) < MAX_CMDS:
            p["cmds"].append(cmd)
        if remote:
            p["remotes"][remote] += 1
            self.pairs[(local, remote)][_label(f)] += 1
        port = f.get("remote_port") if f.get("direction") == "outbound" else f.get("local_port")
        if port is not None:
            p["ports"][port] += 1
        if f.get("domain"):
            p["domains"][f["domain"]] += 1
        if ts and (p["first"] is None or ts < p["first"]):
            p["first"] = ts
        if ts and (p["last"] is None or ts > p["last"]):
            p["last"] = ts
        if len(self.conns) < MAX_CONN_INDEX and remote:
            src, dst = (local, remote) if f.get("direction") == "outbound" else (remote, local)
            sport, dport = ((f.get("local_port"), f.get("remote_port")) if f.get("direction") == "outbound"
                            else (f.get("remote_port"), f.get("local_port")))
            self.conns.setdefault((src, sport, dst, dport), {
                k: v for k, v in (("process", f.get("process")), ("user", f.get("user")),
                                  ("cmd", cmd), ("device", _short(f.get("device", ""))),
                                  ("url", f.get("domain") or f.get("url"))) if v})

    def add_listen(self, e):
        f = e.fields or {}
        ip = e.dst_ip
        if not ip:
            return
        self._device(ip, f.get("device", ""))
        h = self._host(ip)
        item = {"port": f.get("local_port"), "proto": (f.get("protocol") or "").lower(),
                "process": f.get("process", ""), "user": f.get("user", "")}
        if item not in h["listen"] and len(h["listen"]) < MAX_LISTEN:
            h["listen"].append(item)

    def add_signal(self, e):
        f = e.fields or {}
        ip = f.get("local_ip")
        if not ip:
            return
        self._device(ip, f.get("device", ""))
        h = self._host(ip)
        if len(h["signals"]) < MAX_SIGNALS:
            extra = f.get("additional") or {}
            detail = "; ".join(f"{k}: {extra[k]}" for k in ("host", "uri", "query", "server_name", "user_agent",
                                                             "method", "status_code", "client", "server")
                               if extra.get(k) not in (None, ""))
            h["signals"].append({"ts": e.ts.isoformat().replace("+00:00", "Z") if e.ts else None,
                                 "type": f.get("action", ""), "remote": f.get("remote_ip", ""),
                                 "process": f.get("process", ""), "detail": detail[:300]})

    def add_device(self, e):
        f = e.fields or {}
        if e.dst_ip:
            self._device(e.dst_ip, f.get("device", ""))
            h = self._host(e.dst_ip)
            if f.get("mac") and f["mac"] not in h["macs"]:
                h["macs"].append(f["mac"])

    def card(self, ip: str) -> dict | None:
        """The host card's endpoint section, or None for a host Defender did not report."""
        h = self.hosts.get(ip)
        if h is None:
            return None
        procs = sorted(self._procs.get(ip, {}).values(), key=lambda p: (-p["n"], p["process"]))
        return {**h, "processes_total": len(procs), "processes": [
            {**{k: v for k, v in p.items() if k not in ("remotes", "ports", "domains")},
             "remotes": len(p["remotes"]),
             "top_remotes": [ip for ip, _ in p["remotes"].most_common(4)],
             "ports": [port for port, _ in p["ports"].most_common(6)],
             "domains": [d for d, _ in p["domains"].most_common(4)]} for p in procs[:MAX_PROCS]]}

    def pair_procs(self, a: str, b: str) -> list[str]:
        """Processes (with their account) behind the connections between two addresses, busiest first."""
        c = self.pairs.get((a, b), Counter()) + self.pairs.get((b, a), Counter())
        return [label for label, _ in c.most_common(3)]

    def annotate(self, example: dict):
        got = self.conns.get((example.get("src_ip"), example.get("src_port"),
                              example.get("dst_ip"), example.get("dst_port")))
        if got:
            example["endpoint"] = got


def gather(ds) -> Endpoint:
    """The endpoint context of a run (empty and cheap when no Defender file was read)."""
    ep = Endpoint()
    if not any(getattr(s, "fmt", "") == "mde" for s in getattr(ds, "stats", ()) or ()):
        return ep
    events = ds.zeek_events
    for e in _stream(events, "mde_device"):
        ep.add_device(e)
    for e in _stream(events, "mde_network"):
        ep.add_network(e)
    for e in _stream(events, "mde_listen"):
        ep.add_listen(e)
    for e in _stream(events, "mde_inspected"):
        ep.add_signal(e)
    return ep
