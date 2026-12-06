# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""ssh-gate ``pqc.*`` ops (#356): PQC Compass for FR Security Centre.

- read: ``pqc.report`` — a saved pqc-compass plan JSON, as ``report.get``.
- operate: ``pqc.install`` / ``pqc.uninstall`` (host opt-in ``[pqc]
  remote_install``, self.update's rules) and ``pqc.refresh`` (run now, in its
  own transient unit; rate-limited like ``report.refresh``).

pqc-compass gets its own venv (``/opt/pqc-compass``), never kevward's.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import time
from datetime import datetime, timezone
from pathlib import Path

from .integrations import pqc
from .ssh_gate import (
    _VERSION,
    INDEX_URL,
    UPDATE_TIMEOUT_S,
    GateError,
    _pip_tail,
    _sha,
    _vtuple,
)

READ = ("pqc.report",)
OPERATE = ("pqc.install", "pqc.uninstall", "pqc.refresh")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/root",
        "PIP_CONFIG_FILE": "/dev/null"}
SYSTEM_PYTHON = "/usr/bin/python3"
MIN_PYTHON = (3, 10)
REFRESH_UNIT_PREFIX = "kevward-pqc-refresh"


def ops_for(role: str) -> list[str]:
    return list(READ + OPERATE) if role == "operate" else list(READ)


def _record(changes_file: Path, rec: dict) -> None:
    from .gate_ops import _record as rec_

    rec_(changes_file, rec)


def install_status(cfg, *, truthgate_caps: dict | None = None, py=None,
                   have_venv=None, state_dir: Path = pqc.STATE_DIR) -> dict:
    """``gate.capabilities`` → ``pqc`` (#359): may the console install PQC
    Compass here, and if not, why. Cheap, no subprocess: it is computed on
    every connection. pqc.install checks again, precisely, before it acts."""
    import importlib.util
    import sys

    from .updaters import is_lockdown

    allowed = bool(cfg.pqc.remote_install)
    reason = None
    pyv = py or sys.version_info[:2]
    venv_ok = have_venv() if have_venv else importlib.util.find_spec("ensurepip") is not None
    mode = (truthgate_caps or {}).get("mode")
    if not allowed:
        reason = ("not allowed on this host: run `kevward setup --allow-pqc-install` "
                  "(admin login)")
    elif tuple(pyv) < MIN_PYTHON:
        reason = (f"PQC Compass needs Python {'.'.join(map(str, MIN_PYTHON))}+, "
                  f"this host has {'.'.join(map(str, pyv))}")
    elif not venv_ok:
        reason = "python3-venv is not installed: run `kevward setup --allow-pqc-install` again"
    elif mode and is_lockdown(mode):
        reason = "truthgate is in lockdown"
    auto = auto_state(state_dir) or {}
    want = cfg.pqc.auto_install or None
    state = "off" if not want else (auto.get("state") if auto.get("want") == want
                                    else "pending")
    return {"remote_install": allowed, "installable": reason is None, "reason": reason,
            # the signed policy's desired state (#363)
            "auto_install": want, "install_deps": bool(cfg.pqc.install_deps),
            "state": state, "state_reason": (auto.get("reason") if auto.get("want") == want
                                             else None),
            "checked_at": auto.get("checked_at") if want else None}


# --- pqc.report (read) --------------------------------------------------------

def op_report(cfg, args: dict, *, state_dir: Path = pqc.STATE_DIR, checker=None) -> dict:
    want = args.get("date", "latest")
    if not isinstance(want, str) or not (want == "latest" or _DATE.fullmatch(want)):
        raise GateError("bad_request", 'date must be "latest" or YYYY-MM-DD')
    pqc.check(cfg, checker)            # not_installed / forbidden
    p = state_dir / ("latest.json" if want == "latest" else f"{want}.json")
    try:
        raw = p.read_bytes()
        mtime = p.stat().st_mtime
    except FileNotFoundError:
        raise GateError("not_found", f"no PQC Compass result for {want} yet") from None
    except OSError as e:
        raise GateError("internal", f"cannot read {p}: {e.strerror}") from None
    try:
        content = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise GateError("internal", f"{p} is not valid JSON") from None
    last = pqc.last_run(state_dir)
    gen = content.get("generated") if isinstance(content, dict) else None
    return {"format": "json", "date": want, "path": str(p), "sha256": _sha(raw),
            "mtime": datetime.fromtimestamp(mtime, timezone.utc).isoformat(timespec="seconds"),
            "content": content, "dates": pqc.days(state_dir), "last_run": last,
            # FR Security Centre's first reader (2026-12-06) reads data.plan,
            # data.generated and data.error: the same plan, not a copy of the file
            "plan": content, "generated": gen,
            "error": (last or {}).get("error") if last and last.get("ok") is False else None}


# --- pqc.install / pqc.uninstall (operate) ------------------------------------

def _allowed(cfg) -> None:
    if not cfg.pqc.remote_install:
        raise GateError("forbidden", "pqc.install / pqc.uninstall are not allowed on this "
                        "host; allow them with `kevward setup --allow-pqc-install` "
                        "(admin login), which sets [pqc] remote_install = true")


def _not_locked_down(cfg, tg_status=None) -> None:
    """truthgate's lockdown would block running what pip just wrote; there is
    no window kind for /opt/pqc-compass yet, so refuse rather than half-install."""
    from .updaters import is_lockdown, truthgate_status

    st = (tg_status or truthgate_status)(cfg)
    if st.get("installed") and (not st.get("readable") or is_lockdown(st.get("mode"))):
        raise GateError("precondition_failed", "truthgate is in lockdown (or its status "
                        "cannot be read); install PQC Compass in a maintenance window")


def _python_ok(runner) -> None:
    r = runner([SYSTEM_PYTHON, "-I", "-c",
                "import sys; print('%d.%d' % sys.version_info[:2])"],
               timeout=30, env=_ENV, clean_env=True)
    v = (r.out or "").strip()
    if r.rc != 0 or not re.fullmatch(r"\d+\.\d+", v):
        raise GateError("precondition_failed", f"{SYSTEM_PYTHON} is not available")
    if _vtuple(v) < MIN_PYTHON:
        raise GateError("precondition_failed", f"PQC Compass needs Python "
                        f"{'.'.join(map(str, MIN_PYTHON))}+, this host has {v}")
    r = runner([SYSTEM_PYTHON, "-I", "-c", "import ensurepip, venv"],
               timeout=30, env=_ENV, clean_env=True)
    if r.rc != 0:
        # never apt-install it from here: the host's admin decides
        raise GateError("precondition_failed", "python3-venv is not installed "
                        "(install it on the host: sudo apt install python3-venv)")


def harden_tree(prefix: Path) -> None:
    """Make the venv root-owned and not group/world-writable, so the path check
    before each run passes (and stays meaningful)."""
    for root, dirs, files in os.walk(prefix, followlinks=False):
        for name in [*dirs, *files]:
            p = os.path.join(root, name)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                continue
            if st.st_uid != 0 or st.st_gid != 0:
                os.chown(p, 0, 0)
            if st.st_mode & 0o022:
                os.chmod(p, stat.S_IMODE(st.st_mode) & ~0o022)
    st = os.stat(prefix)
    if st.st_uid != 0 or st.st_gid != 0:
        os.chown(prefix, 0, 0)
    os.chmod(prefix, stat.S_IMODE(st.st_mode) & ~0o022)


def install(want: str, *, runner, prefix: Path, lock_path: Path, harden=harden_tree) -> dict:
    """python3 -m venv (if needed) + pip install pqc-compass==want, checked
    and byte-compiled. Raises GateError."""
    import fcntl

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise GateError("conflict", "another pqc.install / pqc.uninstall is running") \
                from None
        t0 = time.monotonic()
        py = str(prefix / "bin" / "python")
        created = False
        if not (prefix / "bin" / "python").exists():
            r = runner([SYSTEM_PYTHON, "-I", "-m", "venv", str(prefix)],
                       timeout=120, env=_ENV, clean_env=True)
            if r.rc != 0:
                raise GateError("internal", "python3 -m venv failed: "
                                + _pip_tail((r.err or r.out or ""), 5))
            created = True
        r = runner([py, "-I", "-m", "pip", "install", "--isolated", "--no-input",
                    "--disable-pip-version-check", "--index-url", INDEX_URL,
                    f"pqc-compass=={want}"], timeout=UPDATE_TIMEOUT_S, env=_ENV,
                   clean_env=True)
        out = (r.out or "") + ("\n" + r.err if r.err else "")
        if r.rc == 124:
            raise GateError("internal", f"pip timed out after {UPDATE_TIMEOUT_S}s")
        if r.rc != 0:
            if ("No matching distribution found" in out
                    or "Could not find a version that satisfies" in out):
                raise GateError("not_found", f"pqc-compass {want} is not on PyPI")
            raise GateError("internal", "pip failed: " + _pip_tail(out, 15))
        chk = runner([py, "-I", "-c", "import pqc_compass; print(pqc_compass.__version__)"],
                     timeout=30, env=_ENV, clean_env=True)
        got = (chk.out or "").strip()
        if chk.rc != 0 or got != want:
            raise GateError("internal", f"installed, but pqc_compass says {got[:40]!r}, "
                            f"not {want}")
        runner([py, "-I", "-m", "compileall", "-q", "-x", r"/tests?/",
                *[str(p) for p in sorted(prefix.glob("lib/python3*/site-packages/pqc_compass"))]],
               timeout=120, env=_ENV, clean_env=True)
        harden(prefix)
    return {"created": created, "duration_s": round(time.monotonic() - t0, 1),
            "pip_tail": _pip_tail(out)}


def op_install(cfg, args: dict, *, changes_file: Path, client: str, now: datetime,
               runner=None, prefix: Path | None = None, state_dir: Path = pqc.STATE_DIR,
               tg_status=None, start=None, harden=harden_tree, checker=None) -> dict:
    from .util import run as _run

    runner = runner or _run
    prefix = prefix or pqc.PREFIX
    want = args.get("version")
    if not isinstance(want, str) or not _VERSION.fullmatch(want):
        raise GateError("bad_request", "args.version must be a release version like 0.6.0")
    _allowed(cfg)
    floor = cfg.pqc.min_version
    if _vtuple(want) < _vtuple(floor):
        raise GateError("forbidden", f"{want} is below this host's minimum {floor} "
                        "([pqc] min_version)")
    _not_locked_down(cfg, tg_status)
    _python_ok(runner)
    old = (pqc.installed(state_dir) or {}).get("version")
    res = install(want, runner=runner, prefix=prefix, lock_path=state_dir / "install.lock",
                  harden=harden)
    pqc.check(cfg, checker)       # the configured path is now safe to run
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        pqc._write_atomic(state_dir / "install.json", json.dumps(
            {"version": want, "installed_at": now.isoformat(timespec="seconds"),
             "prefix": str(prefix), "client": client}).encode("utf-8"))
    except OSError:
        pass
    _record(changes_file, {"time": now.isoformat(timespec="seconds"), "client": client,
                           "kind": "pqc.install", "old": old, "new": want})
    # the first result: run it now, in its own unit (the console polls pqc.report)
    try:
        refresh = (start or start_refresh)(cfg, runner=runner)
    except GateError as e:
        refresh = {"started": False, "error": e.message}
    return {"old": old, "new": want, **res, "refresh": refresh}


def op_uninstall(cfg, args: dict, *, changes_file: Path, client: str, now: datetime,
                 prefix: Path | None = None, state_dir: Path = pqc.STATE_DIR,
                 tg_status=None, owner: int = 0) -> dict:
    prefix = prefix or pqc.PREFIX
    purge = args.get("purge", False)
    if not isinstance(purge, bool):
        raise GateError("bad_request", "purge must be true or false")
    _allowed(cfg)
    _not_locked_down(cfg, tg_status)
    import fcntl

    state_dir.mkdir(parents=True, exist_ok=True)
    with open(state_dir / "install.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise GateError("conflict", "another pqc.install / pqc.uninstall is running") \
                from None
        removed = False
        if os.path.lexists(prefix):
            st = os.lstat(prefix)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != owner:
                raise GateError("forbidden", f"{prefix} is not a root-owned directory; "
                                "remove it by hand")
            shutil.rmtree(prefix)
            removed = True
        purged = []
        if purge:
            for name in os.listdir(state_dir):
                if name.endswith(".json"):
                    try:
                        os.unlink(state_dir / name)
                        purged.append(name)
                    except OSError:
                        pass
        else:
            try:
                os.unlink(state_dir / "install.json")
            except OSError:
                pass
    _record(changes_file, {"time": now.isoformat(timespec="seconds"), "client": client,
                           "kind": "pqc.uninstall", "purge": purge})
    return {"removed": removed, "prefix": str(prefix), "purged": len(purged)}


# --- pqc.refresh (operate) ----------------------------------------------------

def _last_refresh(changes_file: Path) -> datetime | None:
    try:
        lines = changes_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for ln in reversed(lines):
        try:
            rec = json.loads(ln)
            if rec.get("kind") in ("pqc.refresh", "pqc.install"):
                return datetime.fromisoformat(rec["time"])
        except (ValueError, KeyError, TypeError):
            continue
    return None


def start_refresh(cfg, *, runner=None, config_path: Path | None = None) -> dict:
    """``kevward pqc run`` in a transient unit, sandboxed like the report
    (read-only system, /var/lib/kevward writable). Returns at once."""
    import secrets

    from .gate_apply import _launcher_exe
    from .util import run as _run

    runner = runner or _run
    unit = (f"{REFRESH_UNIT_PREFIX}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
            f"-{secrets.token_hex(3)}.service")
    argv = ["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--no-block",
            "--description=PQC Compass run (ssh-gate pqc.refresh)",
            "-p", "ProtectSystem=strict", "-p", "ReadWritePaths=/var/lib/kevward",
            "-p", "NoNewPrivileges=yes", "-p", f"RuntimeMaxSec={cfg.pqc.timeout_s + 120}",
            _launcher_exe(), "pqc", "run"]
    if config_path:
        argv += ["-c", str(config_path)]
    r = runner(argv, timeout=30)
    if r.rc != 0:
        raise GateError("internal", "could not start the PQC Compass run: "
                        + ((r.err or r.out or "").strip()[-200:] or f"exit {r.rc}"))
    return {"started": True, "unit": unit}


def _running(state_dir: Path) -> bool:
    import fcntl

    try:
        with open(state_dir / "run.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return False
    except BlockingIOError:
        return True
    except OSError:
        return False


def op_refresh(cfg, *, changes_file: Path, client: str, now: datetime, runner=None,
               state_dir: Path = pqc.STATE_DIR, config_path: Path | None = None,
               checker=None, start=None) -> dict:
    pqc.check(cfg, checker)                 # not_installed / forbidden
    if not cfg.pqc.enabled:
        raise GateError("precondition_failed", "PQC Compass runs are disabled on this host "
                        "([pqc] enabled = false)")
    prev = (pqc.last_run(state_dir) or {}).get("time")
    if _running(state_dir):
        return {"started": False, "running": True, "previous_run": prev}
    last = _last_refresh(changes_file)
    gap = cfg.ssh_gate.report_refresh_min_interval_s
    if last is not None and (now - last).total_seconds() < gap:
        wait = int(gap - (now - last).total_seconds())
        raise GateError("conflict", f"PQC Compass last ran on request at "
                        f"{last.isoformat()}; try again in {wait} s")
    res = (start or start_refresh)(cfg, runner=runner, config_path=config_path)
    _record(changes_file, {"time": now.isoformat(timespec="seconds"), "client": client,
                           "kind": "pqc.refresh"})
    return {**res, "running": False, "previous_run": prev}


# --- auto install: the desired state from a signed policy (#363) ---------------

AUTO_FILE = "auto.json"
ENSURE_UNIT_PREFIX = "kevward-pqc-install"


def auto_state(state_dir: Path = pqc.STATE_DIR) -> dict | None:
    return pqc._read_json(state_dir / AUTO_FILE)


def _save_auto(state_dir: Path, rec: dict) -> dict:
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        pqc._write_atomic(state_dir / AUTO_FILE, json.dumps(rec, ensure_ascii=False).encode())
    except OSError:
        pass
    return rec


def install_venv_package(runner) -> None:
    """apt-get install python3-venv (only when a signed policy allows it, or
    on the admin path)."""
    r = runner(["apt-get", "install", "-y", "--no-install-recommends", "python3-venv"],
               timeout=600, env={"DEBIAN_FRONTEND": "noninteractive",
                                 "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    if r.rc != 0:
        raise GateError("internal", "apt-get install python3-venv failed: "
                        + ((r.err or r.out or "").strip()[-300:] or f"exit {r.rc}"))


def ensure(cfg, *, now: datetime, changes_file: Path, runner=None,
           prefix: Path | None = None, state_dir: Path = pqc.STATE_DIR, tg_status=None,
           harden=harden_tree, checker=None, run_after=None) -> dict:
    """Bring PQC Compass to ``[pqc] auto_install`` (#363). Never raises.

    State, kept in ``auto.json`` and shown in ``gate.capabilities.pqc``:
    ``off`` (no version wanted), ``installed`` (that version is there),
    ``held`` (truthgate in lockdown: no install window for /opt/pqc-compass
    yet), ``unsupported`` (Python below 3.10, or python3-venv missing and the
    policy does not allow installing it), ``pending`` (not there yet: the
    last attempt failed, or another install was running; retried with the
    next report)."""
    from .util import run as _run

    runner = runner or _run
    prefix = prefix or pqc.PREFIX
    want = cfg.pqc.auto_install
    ts = now.isoformat(timespec="seconds")

    def done(state, reason=None, **extra):
        return _save_auto(state_dir, {"state": state, "want": want or None, "reason": reason,
                                      "checked_at": ts, **extra})

    if not want:
        return done("off")
    have = (pqc.installed(state_dir) or {}).get("version")
    if have == want:
        try:
            pqc.check(cfg, checker)
            return done("installed", version=have)
        except GateError:
            pass                                   # recorded but gone/unsafe: reinstall
    try:
        _not_locked_down(cfg, tg_status)
    except GateError as e:
        return done("held", e.message)
    try:
        _python_ok(runner)
    except GateError as e:
        if "python3-venv" not in e.message:
            return done("unsupported", e.message)
        if not cfg.pqc.install_deps:
            return done("unsupported", "python3-venv is not installed and the policy does "
                        "not allow installing it (pqc.install_deps)")
        try:
            install_venv_package(runner)
            _python_ok(runner)
        except GateError as e2:
            return done("pending", e2.message)
    try:
        res = install(want, runner=runner, prefix=prefix, lock_path=state_dir / "install.lock",
                      harden=harden)
        pqc.check(cfg, checker)
    except GateError as e:
        return done("pending", ("another install is running" if e.code == "conflict"
                                else e.message), previous=have)
    pqc._write_atomic(state_dir / "install.json", json.dumps(
        {"version": want, "installed_at": ts, "prefix": str(prefix),
         "client": "policy"}).encode("utf-8"))
    _record(changes_file, {"time": ts, "client": "policy", "kind": "pqc.auto_install",
                           "old": have, "new": want})
    first = (run_after or (lambda: pqc.run(cfg, lang=cfg.report.lang, state_dir=state_dir,
                                           checker=checker)))()
    return done("installed", version=want, previous=have,
                duration_s=res.get("duration_s"), first_run_ok=first.get("ok"))


def start_ensure(*, runner=None, config_path: Path | None = None) -> dict:
    """``kevward pqc ensure`` in a transient unit (writes /opt/pqc-compass, so
    not inside the read-only report service). Returns at once."""
    import secrets

    from .gate_apply import _launcher_exe
    from .util import run as _run

    unit = (f"{ENSURE_UNIT_PREFIX}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
            f"-{secrets.token_hex(3)}.service")
    argv = ["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--no-block",
            "--description=PQC Compass auto install (signed policy)",
            "-p", "RuntimeMaxSec=1800", _launcher_exe(), "pqc", "ensure"]
    if config_path:
        argv += ["-c", str(config_path)]
    r = (runner or _run)(argv, timeout=30)
    if r.rc != 0:
        raise GateError("internal", "could not start the PQC Compass install: "
                        + ((r.err or r.out or "").strip()[-200:] or f"exit {r.rc}"))
    return {"started": True, "unit": unit}


def needs_ensure(cfg, state_dir: Path = pqc.STATE_DIR) -> bool:
    """Should the morning report start an ensure run? (cheap)"""
    want = cfg.pqc.auto_install
    if not want:
        return False
    st = auto_state(state_dir) or {}
    return not (st.get("state") == "installed" and st.get("want") == want
                and (pqc.installed(state_dir) or {}).get("version") == want)
