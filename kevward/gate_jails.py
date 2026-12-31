# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""ssh-gate ops for fail2ban jails (#477), so the console can set them up.

- ``jails.plan`` (read): what fits this host, what is on, what is the operator's.
- ``jails.apply`` (operate): apply ``[fail2ban] jails`` as the host has it.
- ``jails.enable`` (operate) ``{"jails": [...]}``: add known jails that fit this
  host to ``[fail2ban] jails`` (config backed up), then apply.

Only adding: there is no ``jails.disable`` here. Turning a jail off weakens
detection, so it stays on the host (``sudo kevward jails disable``), like the
other detection settings. ``[fail2ban] jails`` is not writable by config.set.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from . import jails as jl
from .config import KNOWN_JAILS

MAX_JAILS = len(KNOWN_JAILS)


def _err(code, msg):
    from .ssh_gate import GateError
    return GateError(code, msg)


def _line(p: jl.JailPlan) -> dict:
    return {"jail": p.jail, "state": p.state, "why": p.why, "logpath": p.logpath,
            "wanted": p.wanted, "what": jl.WHAT.get(p.jail, "")}


def op_plan(cfg, *, planner=None) -> dict:
    lines = (planner or jl.host_plan)(cfg)
    return {"jails": list(cfg.fail2ban.jails), "plan": [_line(p) for p in lines],
            "disable": "host only: sudo kevward jails disable JAIL --yes"}


def _apply(cfg, kind: str, *, changes_file: Path, client: str, now: datetime,
           planner, applier, extra: dict | None = None) -> dict:
    from .gate_ops import _record

    lines = (planner or jl.host_plan)(cfg)
    res = (applier or jl.apply)(lines)
    _record(changes_file, {"time": now.isoformat(timespec="seconds"), "client": client,
                           "kind": kind, "written": res["written"],
                           "removed": res["removed"], "errors": res["errors"],
                           **(extra or {})})
    return {**res, "jails": list(cfg.fail2ban.jails), "plan": [_line(p) for p in lines]}


def op_apply(cfg, *, changes_file: Path, client: str, now: datetime,
             planner=None, applier=None) -> dict:
    if not jl.can_manage() and applier is None:
        raise _err("unavailable", "fail2ban-client is not installed here")
    return _apply(cfg, "jails.apply", changes_file=changes_file, client=client, now=now,
                  planner=planner, applier=applier)


def op_enable(cfg, args: dict, *, path: Path, changes_file: Path, client: str,
              now: datetime, planner=None, applier=None) -> dict:
    from .config import tomllib
    from .ssh_gate import replace_config, to_toml, validate_candidate

    names = args.get("jails")
    if not isinstance(names, list) or not names or len(names) > MAX_JAILS \
            or not all(isinstance(n, str) for n in names):
        raise _err("bad_request", "args.jails must be a non-empty list of jail names")
    bad = [n for n in names if n not in KNOWN_JAILS or n == "sshd"]
    if bad:
        raise _err("bad_request", f"not a jail kevward manages: {', '.join(bad)}")
    if not jl.can_manage() and applier is None:
        raise _err("unavailable", "fail2ban-client is not installed here")
    probe = (planner or jl.host_plan)(_with(cfg, list(dict.fromkeys(
        list(cfg.fail2ban.jails) + names))))
    state = {p.jail: p for p in probe}
    unfit = [f"{n} ({state[n].why})" for n in names
             if state[n].state not in ("enable", "enabled", "yours")]
    if unfit:
        raise _err("bad_request", "does not fit this host: " + "; ".join(unfit))
    new = list(cfg.fail2ban.jails) + [n for n in names if n not in cfg.fail2ban.jails]
    backup = None
    if new != list(cfg.fail2ban.jails):
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            raw = b""
        try:
            data = tomllib.loads(raw.decode("utf-8")) if raw else {}
        except (tomllib.TOMLDecodeError, UnicodeDecodeError):
            raise _err("bad_request", "the current config is not valid TOML; fix it on "
                       "the host first") from None
        data.setdefault("fail2ban", {})["jails"] = new
        text = to_toml(data)
        cfg = validate_candidate(path, text)
        backup = replace_config(path, raw, text, now)
    return _apply(cfg, "jails.enable", changes_file=changes_file, client=client, now=now,
                  planner=planner, applier=applier,
                  extra={"enable": names, "backup": str(backup) if backup else None})


def _with(cfg, jails: list[str]):
    import copy

    c = copy.copy(cfg)
    c.fail2ban = copy.copy(cfg.fail2ban)
    c.fail2ban.jails = jails
    return c
