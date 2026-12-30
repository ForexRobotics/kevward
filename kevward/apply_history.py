# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""What was installed on this host, run by run (#410).

FR Security Centre's change history wants "what did kevward (or the nightly
updates) put on this host": kernel, service and security updates with the
versions that actually went in, and who started each run.

* The versions come from apt's own record, ``/var/log/apt/history.log`` (and
  its rotations): each entry has its start/end time, command line and the
  ``Upgrade:`` / ``Install:`` lines with the version before and after. That
  is what really happened, not what a plan expected.
* Who started it: an apply job of the console (``/var/lib/kevward/jobs``),
  ``kevward apply`` from the timer or a shell (``apply-runs.jsonl``, written by
  cmd_apply), unattended-upgrades (its command line), or apt run by hand.
  apt entries are attributed to a kevward run by time.
* kind / origin for kevward runs come from the reviewed plan (job) or the
  findings of that run (``security`` / ``minor`` / ``other``).

Read-only except ``record_run``. Never raises.
"""

from __future__ import annotations

import glob
import gzip
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

APT_HISTORY = "/var/log/apt/history.log"
RUNS_FILE = Path("/var/lib/kevward/apply-runs.jsonl")
DAYS = 30
MAX_ENTRIES = 50
_RUNS_KEEP = 200
_SLACK = timedelta(seconds=90)
_KERNEL = re.compile(r"^linux-(image|headers|modules|generic|virtual|signed|kvm|aws|azure|"
                     r"gcp|oracle|hwe|lowlatency|tools|cloud-tools|firmware)")
_PKG = re.compile(r"([^\s:,()]+)(?::[\w-]+)? \(([^()]*)\)")


# --- apt's history.log -------------------------------------------------------------

def _apt_time(s: str) -> datetime | None:
    try:
        return datetime.strptime(" ".join(s.split()), "%Y-%m-%d %H:%M:%S").astimezone()
    except ValueError:
        return None


def parse_apt_history(text: str) -> list[dict]:
    """Entries of apt's history.log: {"start", "end", "commandline",
    "requested_by", "items": [{"package", "from", "to"}], "error"}. Only
    upgrades and installs are items (removals are not updates). Pure."""
    out, cur = [], None
    for line in (text or "").splitlines():
        key, _, val = line.partition(": ")
        if key == "Start-Date":
            cur = {"start": _apt_time(val), "end": None, "commandline": "",
                   "requested_by": None, "items": [], "error": None}
            out.append(cur)
        elif cur is None:
            continue
        elif key == "End-Date":
            cur["end"] = _apt_time(val)
        elif key == "Commandline":
            cur["commandline"] = val.strip()
        elif key == "Requested-By":
            cur["requested_by"] = val.strip()
        elif key == "Error":
            cur["error"] = val.strip()[:200]
        elif key in ("Upgrade", "Install", "Reinstall", "Downgrade"):
            for m in _PKG.finditer(val):
                vers = [v.strip() for v in m.group(2).split(",")]
                if key == "Upgrade" or key == "Downgrade":
                    if len(vers) >= 2:
                        cur["items"].append({"package": m.group(1), "from": vers[0],
                                             "to": vers[1]})
                elif key == "Install":
                    cur["items"].append({"package": m.group(1), "from": None,
                                         "to": vers[0]})
    return [e for e in out if e["start"] is not None]


def read_apt_history(path: str = APT_HISTORY) -> list[dict]:
    """history.log and its rotations (``.1``, ``.N.gz``). Never raises."""
    texts = []
    for p in sorted(glob.glob(path + "*")):
        try:
            if p.endswith(".gz"):
                with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                    texts.append(fh.read())
            else:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    texts.append(fh.read())
        except OSError:
            continue
    entries = [e for t in texts for e in parse_apt_history(t)]
    entries.sort(key=lambda e: e["start"])
    return entries


# --- kevward's own runs ---------------------------------------------------------------

def service_of(package: str, planned_service: str | None = None) -> str:
    """The service a package belongs to: kernel packages → "kernel", else the
    plan's service, else "apt". Pure."""
    if _KERNEL.match(package or ""):
        return "kernel"
    return planned_service or "apt"


def planned_from_result(result) -> dict[str, dict]:
    """{package: {service, kind, origin}} from an engine result's findings."""
    from .gate_apply import _PLAN_KINDS, _kind

    out: dict[str, dict] = {}
    for s in getattr(result, "services", None) or []:
        for f in s.findings:
            kind = _PLAN_KINDS.get(_kind(f))
            if not kind:
                continue
            for p in f.refs:
                out.setdefault(p, {"service": s.service, "kind": kind, "origin": f.origin})
    return out


def record_run(started: datetime, finished: datetime, source: str, state: str, *,
               planned: dict | None = None, failed: list | None = None,
               reboot_required: bool = False, reboot=None, error: str = "",
               path: Path = RUNS_FILE) -> None:
    """Append one ``kevward apply`` run (timer or shell) to apply-runs.jsonl,
    keeping the last few hundred. Never raises."""
    rec = {"id": started.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{source}",
           "started": started.isoformat(timespec="seconds"),
           "finished": finished.isoformat(timespec="seconds"),
           "source": source, "state": state, "planned": planned or {},
           "failed": failed or [], "reboot_required": bool(reboot_required),
           "reboot": reboot}
    if error:
        rec["error"] = error[:200]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = path.read_text().splitlines() if path.exists() else []
        lines = (lines + [json.dumps(rec, ensure_ascii=False, default=str)])[-_RUNS_KEEP:]
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text("\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError:
        pass


def _read_runs(path: Path) -> list[dict]:
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if isinstance(d, dict) and d.get("started"):
            out.append(d)
    return out


def _read_jobs(jobs_dir: Path) -> list[dict]:
    from .gate_apply import _JOB_ID, read_job
    from .updaters import EXIT_REFUSED

    out = []
    try:
        ids = [p.stem for p in jobs_dir.glob("*.json") if _JOB_ID.match(p.stem)]
    except OSError:
        return []
    for jid in ids:
        job = read_job(jobs_dir, jid) or {}
        if job.get("kind", "apply") not in ("apply", "remediate") or not job.get("finished"):
            continue
        res = job.get("result") or {}
        state = job.get("state")
        if job.get("exit_code") == EXIT_REFUSED:
            state = "refused"
        out.append({"id": jid, "job_id": jid, "started": job.get("started"),
                    "finished": job.get("finished"), "source": "job",
                    "state": state, "planned": res.get("planned") or {},
                    "failed": res.get("failed") or [],
                    "reboot_required": bool(res.get("reboot_required")),
                    "reboot": res.get("reboot"),
                    **({"remediation": job["remediation"]} if job.get("remediation") else {}),
                    **({"error": job["error"]} if job.get("error") else {})})
    return out


def _t(s) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _iso(d: datetime | None) -> str | None:
    return d.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z") \
        if d else None


# --- the history ------------------------------------------------------------------------

def _item(it: dict, planned: dict | None = None, ok: bool = True) -> dict:
    p = (planned or {}).get(it["package"]) or {}
    out = {"package": it["package"], "service": service_of(it["package"], p.get("service")),
           "from": it["from"], "to": it["to"], "ok": ok}
    if p.get("kind"):
        out["kind"] = p["kind"]
    if p.get("origin"):
        out["origin"] = p["origin"]
    return out


def build(runs: list[dict], apt: list[dict], now: datetime, days: int = DAYS,
          limit: int = MAX_ENTRIES, with_who: bool = False) -> list[dict]:
    """The apply history, newest first. Pure."""
    since = now - timedelta(days=days)
    claimed: set[int] = set()
    out: list[dict] = []
    for run in runs:
        a, b = _t(run.get("started")), _t(run.get("finished"))
        if a is None or b is None or b < since:
            continue
        failed_pkgs = {p for f in run.get("failed") or [] for p in f.get("packages") or []}
        items = []
        for i, e in enumerate(apt):
            if i in claimed or e["start"] < a - _SLACK or e["start"] > b + _SLACK:
                continue
            if "unattended-upgrade" in e["commandline"]:
                continue
            claimed.add(i)
            items += [_item(it, run.get("planned"), ok=it["package"] not in failed_pkgs)
                      for it in e["items"]]
        rec = {"id": run["id"], "started": _iso(a), "finished": _iso(b),
               "source": run.get("source") or "cli", "state": run.get("state"),
               "items": items, "failed": run.get("failed") or [],
               "reboot_required": bool(run.get("reboot_required")),
               "reboot": run.get("reboot")}
        if run.get("job_id"):
            rec["job_id"] = run["job_id"]
        if run.get("remediation"):    # #416: a remediate job, e.g. the PPA move
            rec["remediation"] = run["remediation"]
        if run.get("error"):
            rec["error"] = run["error"]
        out.append(rec)
    for i, e in enumerate(apt):
        if i in claimed or not e["items"]:
            continue
        end = e["end"] or e["start"]
        if end < since:
            continue
        uu = "unattended-upgrade" in e["commandline"]
        src = "unattended-upgrades" if uu else "apt"
        rec = {"id": f"{e['start'].astimezone(timezone.utc):%Y%m%dT%H%M%SZ}-{src}",
               "started": _iso(e["start"]), "finished": _iso(e["end"]),
               "source": src, "state": "failed" if e["error"] else "succeeded",
               "items": [_item(it, ok=not e["error"]) for it in e["items"]]}
        if not uu and with_who:   # #467: only for the report's own finding
            rec["requested_by"] = e.get("requested_by")
            rec["commandline"] = (e.get("commandline") or "")[:200]
        if e["error"]:
            rec["error"] = e["error"]
        out.append(rec)
    out.sort(key=lambda r: r.get("started") or "", reverse=True)
    return out[:limit]


def manual_findings(history: list[dict], limit: int = 5) -> list:
    """INFO for packages apt changed outside kevward and unattended-upgrades in the
    history window (#467): which packages, when, by whom, with what command."""
    from .model import Finding, FindingKind, Severity

    out = []
    for rec in [r for r in history if r.get("source") == "apt"][:limit]:
        pkgs = [i.get("package") for i in rec.get("items") or []]
        who = rec.get("requested_by") or "root (no sudo user recorded)"
        when = (rec.get("started") or "?").replace("T", " ")[:16]
        out.append(Finding(
            service="apt", kind=FindingKind.CONFIG, severity=Severity.INFO,
            title=f"apt changed {len(pkgs)} package(s) outside kevward at {when} UTC "
                  f"(by {who})",
            detail=f"Command: {rec.get('commandline') or '?'}. Packages: "
                   + ", ".join(pkgs[:12]) + (f" (+{len(pkgs) - 12})" if len(pkgs) > 12 else "")
                   + ". Not run through ssh-gate, kevward apply or unattended-upgrades; "
                     "findings these packages had are resolved by this.",
            ident=f"apt:manual:{rec.get('id')}"))
    return out


def manual_host_findings(now: datetime | None = None, jobs_dir: Path | None = None,
                         runs_file: Path = RUNS_FILE, apt_path: str = APT_HISTORY) -> list:
    """``manual_findings`` for this host. report.json's apply_history keeps no user
    names (#410); only this finding's text names who ran apt. Never raises."""
    try:
        from .gate_apply import JOBS_DIR

        now = now or datetime.now(timezone.utc)
        runs = _read_jobs(jobs_dir or JOBS_DIR) + _read_runs(runs_file)
        return manual_findings(build(runs, read_apt_history(apt_path), now,
                                     days=7, with_who=True))
    except Exception:
        return []


def host_history(now: datetime | None = None, jobs_dir: Path | None = None,
                 runs_file: Path = RUNS_FILE, apt_path: str = APT_HISTORY) -> list[dict]:
    """This host's apply history for report.json. Never raises."""
    try:
        from .gate_apply import JOBS_DIR

        now = now or datetime.now(timezone.utc)
        runs = _read_jobs(jobs_dir or JOBS_DIR) + _read_runs(runs_file)
        return build(runs, read_apt_history(apt_path), now)
    except Exception:
        return []


def running_kernel() -> str | None:
    try:
        return os.uname().release
    except (AttributeError, OSError):
        return None
