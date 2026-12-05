"""Analyses of investigations run in the background: the form returns at once, the case page shows
the progress, and the analyst can leave the page.

Jobs wait in one queue and run on as many worker threads as analyses may run at once
(VULNSCOPE_MAX_JOBS). A job that finds every analysis slot taken (by an analysis started from the
plain Analyze files page) waits for one instead of failing. What a job is doing is written into
its case (``case.json["job"]``), so the case page and its status call just read the case.
"""
from __future__ import annotations

import os
import queue
import threading
import time
import traceback
from collections.abc import Callable

from .. import cases, resources
from ..errors import UserError
from ..ioc_archive import is_archive
from ..parsers import detect

_queue: queue.Queue = queue.Queue()
_lock = threading.Condition()
_active: set[str] = set()          # cases with a job queued or running in this server process
_workers = 0
DETECT_LIMIT = 2000                # larger evidence is listed by file type, not by format
LABELS = {"zeek": "Zeek logs", "filebeat_zeek": "Zeek logs (Elastic/Filebeat)", "paloalto": "Palo Alto logs",
          "aws_vpcflow": "VPC flow logs", "aws_cloudtrail": "AWS CloudTrail", "suricata": "Suricata alerts", "generic": "Flow CSV",
          "mde": "Defender for Endpoint events",
          "juniper": "Juniper SRX logs",
          "cisco": "Cisco ASA / FTD logs",
          "f5": "F5 BIG-IP logs",
          "nessus": "Nessus scan", "nessus_csv": "Nessus scan (CSV)", "pcap": "Packet captures",
          "ioc": "IOC list", "other": "Other files"}


def active(case_id: str) -> bool:
    """True while this server has a job for the case queued or running."""
    with _lock:
        return case_id in _active


def waiting() -> int:
    return _queue.qsize()


def submit(case_id: str, work: Callable[[], None]):
    """Queue ``work`` for the case; it runs on a worker thread when one is free."""
    global _workers
    with _lock:
        _active.add(case_id)
        want = resources.max_jobs()
        while _workers < want:
            threading.Thread(target=_worker, name=f"vulnscope-job-{_workers + 1}", daemon=True).start()
            _workers += 1
    _queue.put((case_id, work))


def wait_idle(timeout: float = 120.0) -> bool:
    """Block until no job is queued or running (tests, shutdown); False on timeout."""
    end = time.monotonic() + timeout
    with _lock:
        while _active:
            left = end - time.monotonic()
            if left <= 0:
                return False
            _lock.wait(left)
    return True


def _worker():
    while True:
        case_id, work = _queue.get()
        try:
            work()
        except Exception:
            traceback.print_exc()
        finally:
            with _lock:
                _active.discard(case_id)
                _lock.notify_all()


def sources(files: list[str], iocs=()) -> list[dict]:
    """The evidence grouped by format, for the progress table: name, files, bytes. ``iocs`` are
    the files chosen as IOC lists."""
    from ..pipeline import _not_telemetry
    groups: dict[str, dict] = {}
    files = [f for f in files if not _not_telemetry(f)]
    for path in files:
        if path in iocs or is_archive(path):
            fmt = "ioc"
        elif len(files) > DETECT_LIMIT:
            fmt = "other"
        else:
            try:
                fmt = detect(path)
            except (OSError, ValueError, UnicodeError):
                fmt = "other"
            fmt = fmt if fmt in LABELS else "other"
        g = groups.setdefault(fmt, {"format": fmt, "name": LABELS[fmt], "files": 0, "bytes": 0, "done": 0, "kept": 0})
        g["files"] += 1
        try:
            g["bytes"] += os.path.getsize(path)
        except OSError:
            pass
    return sorted(groups.values(), key=lambda g: -g["bytes"])


def run_for_case(data_dir: str, case_id: str, run_id: str, analyze: Callable[[Callable[[dict], None]], None],
                 on_error: Callable[[], None]):
    """The body of one case's job: wait for an analysis slot, run ``analyze(progress)`` and file the
    result in the case (or record why it failed). ``on_error`` cleans up the run folder."""
    def job(**fields):
        cases.update(data_dir, case_id, lambda c: c.setdefault("job", {}).update(fields))

    def progress(event: dict):
        stage = event.get("stage")
        if stage == "file":
            def change(c):
                j = c.setdefault("job", {})
                for g in j.get("sources", []):
                    if g["format"] == event.get("format") or (event.get("format") == "filebeat_zeek" and g["format"] == "zeek"):
                        g["done"] = min(g["files"], g["done"] + 1)
                        g["kept"] += int(event.get("kept") or 0)
                        break
                j["stage"] = "read"
            cases.update(data_dir, case_id, change)
        elif stage in ("read", "correlate", "report"):
            def change(c):
                j = c.setdefault("job", {})
                j["stage"] = stage
                if stage == "read" and not j.get("started"):
                    j["started"] = cases.now()
                if stage in ("correlate", "report"):
                    for g in j.get("sources", []):
                        g["done"] = g["files"]
            cases.update(data_dir, case_id, change)

    while True:
        while resources.busy():
            job(stage="waiting")
            time.sleep(2)
        try:
            analyze(progress)
        except resources.BusyError:
            continue                          # another analysis took the slot first: wait again
        except UserError as exc:
            on_error()
            job(state="failed", stage="failed", finished=cases.now(), error=str(exc))
            cases.fail_analysis(data_dir, case_id, str(exc))
            return
        except Exception:
            traceback.print_exc()             # the run folder is kept for a look at what went wrong
            job(state="failed", stage="failed", finished=cases.now(), error="see the server console for details")
            cases.fail_analysis(data_dir, case_id, "see the server console for details")
            return
        break
    job(state="done", stage="done", finished=cases.now(), run=run_id)
    cases.finish_analysis(data_dir, case_id, [run_id])
