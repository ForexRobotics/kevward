# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""ssh-gate ops for the OS-upgrade diagnosis (#449).

- ``upgrade.check`` (read): the last saved diagnosis.
- ``upgrade.check.refresh`` (operate): run it now in a transient unit (read-only
  system, /var/lib/kevward writable), like ``pqc.refresh``. Returns at once.
"""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from pathlib import Path

from . import upgrade_check as uc

UNIT_PREFIX = "kevward-upgrade-check"
_TARGETS = tuple(v for v, _ in uc.UBUNTU_LTS)


def _gate_error(code, msg):
    from .ssh_gate import GateError
    return GateError(code, msg)


def op_check(args: dict, *, state_dir: Path = uc.STATE_DIR) -> dict:
    mode = args.get("mode", "before")
    if mode not in ("before", "after"):
        raise _gate_error("bad_request", "mode must be before or after")
    p = state_dir / ("after.json" if mode == "after" else "latest.json")
    try:
        content = json.loads(p.read_text())
    except FileNotFoundError:
        raise _gate_error("not_found", "no upgrade diagnosis yet; run upgrade.check.refresh "
                          "or `kevward upgrade-check --save`") from None
    except (OSError, ValueError) as e:
        raise _gate_error("internal", f"cannot read {p}: {e}") from None
    return {"content": content, "generated": content.get("generated"),
            "mtime": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc)
            .isoformat(timespec="seconds")}


def _last(changes_file: Path) -> datetime | None:
    try:
        lines = changes_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for ln in reversed(lines):
        try:
            rec = json.loads(ln)
            if rec.get("kind") == "upgrade.check.refresh":
                return datetime.fromisoformat(rec["time"])
        except (ValueError, KeyError, TypeError):
            continue
    return None


def op_refresh(cfg, args: dict, *, changes_file: Path, client: str, now: datetime,
               config_path: Path | None = None, runner=None) -> dict:
    target = args.get("target", uc.DEFAULT_TARGET)
    if target not in _TARGETS:
        raise _gate_error("bad_request", "target must be one of: " + ", ".join(_TARGETS))
    mode = args.get("mode", "before")
    if mode not in ("before", "after"):
        raise _gate_error("bad_request", "mode must be before or after")
    last = _last(changes_file)
    gap = cfg.ssh_gate.report_refresh_min_interval_s
    if last is not None and (now - last).total_seconds() < gap:
        wait = int(gap - (now - last).total_seconds())
        raise _gate_error("conflict", f"the diagnosis last ran on request at "
                          f"{last.isoformat()}; try again in {wait} s")
    from .gate_apply import _launcher_exe
    from .gate_ops import _record
    from .util import run as _run

    unit = (f"{UNIT_PREFIX}-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
            ".service")
    argv = ["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--no-block",
            "--description=kevward OS upgrade diagnosis (ssh-gate upgrade.check.refresh)",
            "-p", "ProtectSystem=strict", "-p", "ReadWritePaths=/var/lib/kevward",
            "-p", "NoNewPrivileges=yes", "-p", "RuntimeMaxSec=900",
            _launcher_exe(), "upgrade-check", "--save", "--to", target]
    if mode == "after":
        argv.append("--after")
    if config_path:
        argv += ["-c", str(config_path)]
    r = (runner or _run)(argv, timeout=30)
    if r.rc != 0:
        raise _gate_error("internal", "could not start the diagnosis: "
                          + ((r.err or r.out or "").strip()[-200:] or f"exit {r.rc}"))
    _record(changes_file, {"time": now.isoformat(timespec="seconds"), "client": client,
                           "kind": "upgrade.check.refresh", "target": target, "unit": unit})
    return {"started": True, "unit": unit, "target": target, "mode": mode}
