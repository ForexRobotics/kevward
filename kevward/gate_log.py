# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""The ssh-gate change log between two reports (#379).

kevward only ever appends to ``/var/lib/kevward/ssh-gate-changes.jsonl``, so a
log with fewer records than at the previous report was edited or deleted —
the shape of a cleanup after an intrusion. And kevward's own version should
only change through a recorded ``self.update``; a change without one is
still worth a line (an update by hand, or by something else).
"""

from __future__ import annotations

import json
from pathlib import Path

from .model import Finding, FindingKind, Severity


def stats(path: Path) -> dict:
    """``{"records", "bytes", "first"}`` of the change log; zeros when absent."""
    try:
        raw = path.read_bytes()
    except OSError:
        return {"records": 0, "bytes": 0, "first": None}
    lines = [ln for ln in raw.decode("utf-8", "replace").splitlines() if ln.strip()]
    first = None
    for ln in lines:
        try:
            first = json.loads(ln).get("time")
            break
        except (ValueError, AttributeError):
            continue
    return {"records": len(lines), "bytes": len(raw), "first": first}


def findings(prev: dict | None, now: dict, records: list[dict], version: str) -> list[Finding]:
    """MEDIUM when the log shrank or its first record changed since the previous
    report; INFO when kevward's version changed without a self.update record. Pure."""
    out: list[Finding] = []
    if not prev:
        return out
    was = prev.get("gate_log") or {}
    n0, n1 = was.get("records"), now.get("records", 0)
    if isinstance(n0, int) and (n1 < n0 or (n0 and was.get("first") != now.get("first"))):
        out.append(Finding(
            service="kevward", kind=FindingKind.CONFIG, severity=Severity.MEDIUM,
            title=f"ssh-gate change log shrank ({n0} → {n1} records)",
            detail=(f"/var/lib/kevward/ssh-gate-changes.jsonl had {n0} records (first "
                    f"{was.get('first')}) at the previous report "
                    f"({prev.get('generated_at')}) and has {n1} now (first "
                    f"{now.get('first')}). kevward only appends to it: records were "
                    "removed by hand or by someone covering their tracks. Check the "
                    "host's logins (last, journalctl) and the console's keys.")))
    old = prev.get("kevward_version")
    if old and version and old != version and not any(
            r.get("kind") == "self.update" and r.get("new") == version for r in records):
        out.append(Finding(
            service="kevward", kind=FindingKind.CONFIG, severity=Severity.INFO,
            title=f"kevward updated {old} → {version} (not via ssh-gate)",
            detail=("No ssh-gate self.update record for this version: it was installed "
                    "on the host (pip, setup, or a package). If nobody here did this, "
                    "check /opt/kevward and the host's logins.")))
    return out
