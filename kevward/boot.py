# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Reboots since the previous report, and who scheduled them (#376).

A report written after a reboot used to say "reboot scheduled: none" and
nothing else: the schedule had fired, so the "reboot scheduled for …" line was
gone. This module tells that the host rebooted, when, and whether a kevward
operation (ssh-gate ``reboot.schedule`` or ``apply.start`` with a reboot) asked
for it.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .model import Finding, FindingKind, Severity

#: how far a boot may be from the time a reboot was scheduled for
BEFORE = timedelta(minutes=5)      # booted slightly earlier than "at" (clock, rounding)
AFTER = timedelta(minutes=30)      # shutdown + firmware + boot
_UU_REBOOT = re.compile(r'Unattended-Upgrade::Automatic-Reboot\s+"(true|1|yes)"', re.I)


def boot_info(proc: Path = Path("/proc")) -> dict:
    """``{"at": ISO UTC, "boot_id": str}`` of the running boot; {} when unreadable."""
    out: dict = {}
    try:
        for ln in (proc / "stat").read_text().splitlines():
            if ln.startswith("btime "):
                out["at"] = datetime.fromtimestamp(int(ln.split()[1]), timezone.utc) \
                    .isoformat(timespec="seconds")
                break
    except (OSError, ValueError):
        pass
    try:
        out["boot_id"] = (proc / "sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        pass
    return out


def uu_auto_reboot(apt_conf: Path = Path("/etc/apt/apt.conf.d")) -> bool:
    """Is unattended-upgrades allowed to reboot by itself?"""
    try:
        files = sorted(apt_conf.iterdir())
    except OSError:
        return False
    for f in files:
        try:
            text = f.read_text(errors="ignore")
        except OSError:
            continue
        text = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("//"))
        if _UU_REBOOT.search(text):
            return True
    return False


def _t(s) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _records(changes_file: Path) -> list[dict]:
    try:
        lines = changes_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for ln in lines:
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        if isinstance(r, dict):
            out.append(r)
    return out


def attribute(boot_at: datetime, records: list[dict]) -> dict | None:
    """The kevward record that asked for a reboot at about ``boot_at``. Pure."""
    best = None
    for r in records:
        kind = r.get("kind")
        if kind == "reboot.schedule":
            at = _t(r.get("at"))
        elif kind == "apply.start" and (r.get("reboot") or {}).get("mode") == "if_required":
            at = _t((r.get("reboot") or {}).get("at"))
        else:
            continue
        if at is None or not (at - BEFORE <= boot_at <= at + AFTER):
            continue
        if best is None or abs((boot_at - at).total_seconds()) < best[0]:
            best = (abs((boot_at - at).total_seconds()), r, at)
    if best is None:
        return None
    _, r, at = best
    return {"via": r["kind"], "scheduled_for": at.isoformat(timespec="seconds"),
            "requested_at": r.get("time"), "client": r.get("client"), "key": r.get("key")}


def last_boot(prev: dict | None, boot: dict, records: list[dict], uu: bool = False) -> dict:
    """report.json ``last_boot`` (#376): the running boot, the previous report's
    time, and — when the host booted since then — what asked for it. Pure."""
    out = {"at": boot.get("at"), "boot_id": boot.get("boot_id"),
           "previous_report_at": (prev or {}).get("generated_at"),
           "rebooted_since_previous": False, "via": None, "client": None}
    at, pat = _t(boot.get("at")), _t((prev or {}).get("generated_at"))
    pid = ((prev or {}).get("last_boot") or {}).get("boot_id")
    if at is None or pat is None:
        return out
    rebooted = (pid != boot.get("boot_id")) if pid and boot.get("boot_id") else at > pat
    if not rebooted:
        return out
    out["rebooted_since_previous"] = True
    a = attribute(at, records)
    if a:
        out.update(via=a["via"], client=a["client"], key=a["key"],
                   scheduled_for=a["scheduled_for"], requested_at=a["requested_at"])
    elif uu:
        out["via"] = "unattended-upgrades?"
    else:
        out["via"] = "unknown"
    return out


def reboot_findings(lb: dict) -> list[Finding]:
    """INFO 'rebooted at …' when the host booted since the previous report."""
    if not lb.get("rebooted_since_previous"):
        return []
    via = lb.get("via")
    if via in ("reboot.schedule", "apply.start"):
        key = f"(key {lb['key']}) " if lb.get("key") else ""
        how = (f"scheduled via ssh-gate {via} for {lb.get('scheduled_for')} "
               f"(requested at {lb.get('requested_at') or '?'} {key}"
               f"from {lb.get('client') or 'unknown'})")
    elif via == "unattended-upgrades?":
        how = ("not scheduled through kevward; unattended-upgrades may reboot by itself "
               "here (Unattended-Upgrade::Automatic-Reboot)")
    else:
        how = ("not scheduled through kevward (a manual reboot, the provider, or a crash); "
               "see `last -x reboot` and `journalctl --list-boots`")
    return [Finding(
        service="kevward", kind=FindingKind.CONFIG, severity=Severity.INFO,
        title=f"rebooted at {lb.get('at')} (boot id {(lb.get('boot_id') or '?')[:8]}) — {how}",
        detail=(f"The host booted after the previous report ({lb.get('previous_report_at')}). "
                "If nobody asked for this reboot, check the console's operate key and the "
                "host's logs."))]
