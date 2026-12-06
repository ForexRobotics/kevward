# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""PQC Compass (#356): run it with each report, keep its results, summarise.

pqc-compass is a separate program in its own venv (``/opt/pqc-compass``);
kevward never imports it. Like the truthgate relay, the binary and its
directories must be root-owned and not group/world-writable before it runs,
the child gets a clean environment and its own process group, and it is
killed (group) on timeout.

One command per run::

    pqc-compass plan --local -f json -q --lang <lang>
                [--previous <the last earlier day>.json] -o <tmp> [-- <targets>]

Results live in ``/var/lib/kevward/pqc/``: ``YYYY-MM-DD.json`` per day,
``latest.json`` (a copy of the newest), ``last-run.json`` (how the last run
went) and ``install.json`` (what ``pqc.install`` put there). A failure never
stops the report: the previous result stays and the summary says so.
"""

from __future__ import annotations

import json
import os
import re
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

PREFIX = Path("/opt/pqc-compass")
STATE_DIR = Path("/var/lib/kevward/pqc")
SCHEMA_VERSION = 1           # the pqc-compass JSON this kevward understands
KILL_GRACE_S = 5.0
_PATH_ENV = "/usr/sbin:/usr/bin:/sbin:/bin"
_DAY = re.compile(r"(\d{4}-\d{2}-\d{2})\.json")
# pqc-compass action ids that carry a deadline (pqc-compass 0.6.0 actions.yaml)
DEADLINE_ACTIONS = ("renew-certificate", "replace-p256-ca-chain")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def check(cfg, checker=None) -> str:
    """The real path of a safe pqc-compass, or GateError (``not_installed`` /
    ``forbidden``)."""
    from ..truthgate import checked_path

    return (checker or (lambda p: checked_path(p, product="pqc-compass")))(cfg.pqc.path)


def days(state_dir: Path = STATE_DIR) -> list[str]:
    """Dates with a saved result, newest first."""
    try:
        names = os.listdir(state_dir)
    except OSError:
        return []
    return sorted((m.group(1) for n in names if (m := _DAY.fullmatch(n))), reverse=True)


def _read_json(p: Path) -> dict | None:
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def last_run(state_dir: Path = STATE_DIR) -> dict | None:
    return _read_json(state_dir / "last-run.json")


def installed(state_dir: Path = STATE_DIR) -> dict | None:
    """What pqc.install recorded: {"version", "installed_at", ...} or None."""
    return _read_json(state_dir / "install.json")


def _write_atomic(p: Path, data: bytes) -> None:
    tmp = p.with_name(f".{p.name}.tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o644)
    tmp.replace(p)


def prune(keep_days: int, state_dir: Path = STATE_DIR, today: date | None = None) -> list[str]:
    """Remove daily results older than ``keep_days``; the removed dates."""
    today = today or _now().date()
    cutoff = (today - timedelta(days=keep_days)).isoformat()
    gone = []
    for d in days(state_dir):
        if d < cutoff:
            try:
                (state_dir / f"{d}.json").unlink()
                gone.append(d)
            except OSError:
                pass
    return gone


def command(exe: str, cfg, *, lang: str, previous: Path | None, out: Path) -> list[str]:
    argv = [exe, "plan", "--local", "-f", "json", "-q", "--lang", lang]
    if previous is not None:
        argv += ["--previous", str(previous)]
    argv += ["-o", str(out)]
    if cfg.pqc.targets:
        argv += ["--", *cfg.pqc.targets]   # validated in config: never an option
    return argv


def run(cfg, *, lang: str = "en", state_dir: Path = STATE_DIR, runner=None,
        checker=None, now: datetime | None = None) -> dict:
    """Run pqc-compass once and keep its result. Never raises.

    Returns the ``last-run.json`` record: ``{"time", "ok", "error",
    "duration_s", "date", "version"}``; ``{"skipped": reason}`` when it did
    not run (not installed, disabled, another run in progress)."""
    from ..ssh_gate import GateError
    from ..util import run_bytes

    now = now or _now()
    if not cfg.pqc.enabled:
        return {"skipped": "disabled"}
    try:
        exe = check(cfg, checker)
    except GateError as e:
        if e.code == "not_installed":
            return {"skipped": "not_installed"}
        rec = {"time": _iso(now), "ok": False, "error": e.message}
        _save_status(rec, state_dir)
        return rec
    import fcntl

    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        lock = open(state_dir / "run.lock", "w")
    except OSError as e:
        return {"skipped": f"cannot write {state_dir}: {e.strerror}"}
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"skipped": "running"}
        today = now.date().isoformat()
        earlier = [d for d in days(state_dir) if d < today]
        previous = state_dir / f"{earlier[0]}.json" if earlier else None
        tmp = state_dir / f".{today}.json.run"
        try:
            tmp.unlink()
        except OSError:
            pass
        env = {"PATH": _PATH_ENV, "LANG": "C.UTF-8", "HOME": str(state_dir)}
        t0 = time.monotonic()
        r = (runner or run_bytes)(command(exe, cfg, lang=lang, previous=previous, out=tmp),
                                  b"", float(cfg.pqc.timeout_s), env, kill_grace=KILL_GRACE_S)
        rec: dict = {"time": _iso(now), "ok": False, "error": None,
                     "duration_s": round(time.monotonic() - t0, 1)}
        doc = None
        if r.timed_out:
            rec["error"] = f"timed out after {cfg.pqc.timeout_s}s"
        elif r.rc != 0:
            rec["error"] = f"pqc-compass exited with {r.rc}"
        else:
            doc = _read_json(tmp)
            if doc is None:
                rec["error"] = "pqc-compass wrote no valid JSON"
        if doc is not None:
            try:
                raw = tmp.read_bytes()
                _write_atomic(state_dir / f"{today}.json", raw)
                _write_atomic(state_dir / "latest.json", raw)
                rec.update(ok=True, date=today,
                           version=(doc.get("tool") or {}).get("version"))
            except OSError as e:
                rec["error"] = f"cannot save the result: {e.strerror}"
        try:
            tmp.unlink()
        except OSError:
            pass
        prune(cfg.pqc.keep_days, state_dir, now.date())
        _save_status(rec, state_dir)
        return rec


def _save_status(rec: dict, state_dir: Path) -> None:
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        _write_atomic(state_dir / "last-run.json",
                      json.dumps(rec, ensure_ascii=False).encode("utf-8"))
    except OSError:
        pass


def summarise(doc: dict | None, status: dict | None) -> dict | None:
    """The report's PQC section, from a pqc-compass plan JSON. Pure.

    Uses only: schema_version, tool.version, generated, summary,
    actions[].id/kind/title/findings, findings[].category/algorithm/level/
    detail.not_after, progress, errors."""
    if doc is None and not (status and status.get("error")):
        return None
    out: dict = {"run": status}
    if doc is None:
        return out
    sv = doc.get("schema_version")
    out.update(schema_version=sv, version=(doc.get("tool") or {}).get("version"),
               generated=doc.get("generated"))
    if sv != SCHEMA_VERSION:
        out["unsupported"] = True
        return out
    counts = doc.get("summary") or {}
    out["levels"] = {lv: int(counts.get(lv) or 0) for lv in ("L0", "L1", "L2", "L3")}
    actions = [a for a in (doc.get("actions") or []) if isinstance(a, dict)]
    out["top_actions"] = [{"id": a.get("id"), "title": a.get("title")}
                          for a in actions if a.get("kind") == "fix"][:3]
    deadlines = []
    for a in actions:
        if a.get("id") in DEADLINE_ACTIONS:
            deadlines.append({"id": a["id"], "title": a.get("title"),
                              "count": len(a.get("findings") or [])})
    expiry = sorted(str((f.get("detail") or {}).get("not_after") or "")
                    for f in (doc.get("findings") or [])
                    if isinstance(f, dict) and f.get("category") == "validity")
    expiry = [e for e in expiry if e]
    for d in deadlines:
        if d["id"] == "renew-certificate" and expiry:
            d["earliest"] = expiry[0]
    out["deadlines"] = deadlines
    prog = doc.get("progress")
    if isinstance(prog, dict):
        out["progress"] = {"previous_generated": prog.get("previous_generated"),
                           **{k: len(prog.get(k) or []) for k in ("resolved", "new", "improved")}}
    else:
        out["progress"] = None
    out["errors"] = len(doc.get("errors") or [])
    return out


def for_report(cfg, *, lang: str, state_dir: Path = STATE_DIR, runner=None,
               checker=None) -> dict | None:
    """Run (as root) and summarise for ``kevward report``; None when
    pqc-compass is not installed or disabled. Never raises."""
    from ..util import is_root

    try:
        if not cfg.pqc.enabled:
            return None
        if is_root():
            status = run(cfg, lang=lang, state_dir=state_dir, runner=runner, checker=checker)
            if status.get("skipped") in ("not_installed", "disabled"):
                return None
            if "skipped" in status:
                status = last_run(state_dir)
        else:                     # a manual report as a user: show what is there
            status = last_run(state_dir)
        doc = _read_json(state_dir / "latest.json")
        return summarise(doc, status)
    except Exception as e:  # noqa: BLE001 - never break a report
        return {"run": {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}}


def capability(cfg, role: str, *, state_dir: Path = STATE_DIR, checker=None) -> dict | None:
    """``gate.capabilities`` → ``products.pqc_compass``, or None when it is
    not installed or not at a safe path. Never runs pqc-compass."""
    from ..ssh_gate import GateError

    try:
        check(cfg, checker)
    except GateError:
        return None
    from ..gate_pqc import ops_for

    latest = _read_json(state_dir / "latest.json") or {}
    st = last_run(state_dir) or {}
    inst = installed(state_dir) or {}
    return {"version": (latest.get("tool") or {}).get("version") or inst.get("version"),
            "ops": ops_for(role),
            "schema_version": latest.get("schema_version"),
            "last_run": st.get("time"),
            "last_run_ok": st.get("ok"),
            "enabled": bool(cfg.pqc.enabled)}
