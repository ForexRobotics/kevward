# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""What changed since the previous report (#325).

Each finding of this run is compared with the previous ``report.json`` (read
before it is replaced) and labelled:

* ``new_check``: the previous report did not run the plugin this finding comes
  from at all, and kevward's version changed: kevward just learned to look.
* ``new``: the check ran last time, but this finding was not there: the host
  changed (or a check's wording changed).
* ``escalated``: the same finding is more severe now, or a pending package
  update became a security update (``minor_upgrade`` → ``security_update``).

Unchanged findings, and every finding when there is no usable previous report,
get no label. Checks added inside an existing service (e.g. a new ``audit``
check) are labelled ``new`` until checks carry their own "since" version
(#327).

Identity: a pending package update is the same finding while it concerns the
same source package (or package set) of the same service, whatever its kind
or severity. Anything else is the same finding when service, kind and title
match, with digits ignored (counts and versions in titles change daily).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

NEW_CHECK, NEW, ESCALATED = "new_check", "new", "escalated"
_REKEY_MIN = 16   # characters of common title prefix for a re-keyed match
_PKG_KINDS = ("security_update", "minor_upgrade")
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_DIGITS = re.compile(r"\d+")


def _val(x) -> str:
    return x if isinstance(x, str) else getattr(x, "value", str(x))


def _get(f, key: str, default=None):
    return f.get(key, default) if isinstance(f, dict) else getattr(f, key, default)


def finding_key(f) -> tuple:
    """Identity of a finding (a Finding or its dict). Pure."""
    service, kind = _get(f, "service") or "", _val(_get(f, "kind") or "")
    ident = _get(f, "ident")
    if ident:          # #404: a stable identity beats the wording of the title
        return ("id", service, kind, str(ident))
    if kind in _PKG_KINDS:
        pkgs = _get(f, "packages") or []
        ref = _get(f, "ref")
        what = _get(f, "source_package") or ",".join(sorted(pkgs) or ([ref] if ref else []))
        if what:
            return ("pkg", service, what)
    title = _DIGITS.sub("#", (_get(f, "title") or "").strip().lower())
    return ("f", service, kind, title)


def load_previous(path: Path) -> dict | None:
    """The previous report.json, or None when absent or unusable."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("services"), list):
        return None
    return data


def _prev_findings(prev: dict, with_audit: bool = True) -> list[dict]:
    out = []
    for s in prev.get("services") or []:
        if isinstance(s, dict):
            out += [f for f in (s.get("findings") or []) if isinstance(f, dict)]
    if with_audit:
        out += [f for f in (prev.get("audit") or []) if isinstance(f, dict)]
    return out


def _escalated(prev: dict, f) -> bool:
    pk, ck = _val(prev.get("kind") or ""), _val(_get(f, "kind") or "")
    if pk == "minor_upgrade" and ck == "security_update":
        return True
    return _RANK.get(_val(_get(f, "severity") or ""), 0) > _RANK.get(
        _val(prev.get("severity") or ""), 0)


def _norm_title(f) -> str:
    return _DIGITS.sub("#", (_get(f, "title") or "").strip().lower())


def _rekeyed(prev_f, cur) -> bool:
    """After an upgrade: the same finding with a reworded identity — same
    service and kind, and one title is the other plus more text (#404). Pure."""
    if (_get(prev_f, "service") or "") != (_get(cur, "service") or "") \
            or _val(_get(prev_f, "kind") or "") != _val(_get(cur, "kind") or ""):
        return False
    a, b = _norm_title(prev_f), _norm_title(cur)
    short, long_ = (a, b) if len(a) <= len(b) else (b, a)
    return len(short) >= _REKEY_MIN and long_.startswith(short)


def diff_findings(prev: dict | None, current: list, *, plugins: set[str],
                  version: str, audit_ran_before: bool | None = None,
                  audit_now: bool = True) -> dict | None:
    """Label ``current`` findings (Finding objects, changed in place: ``change``,
    ``previous_severity``, ``previous_kind``) against the previous report.

    ``plugins`` are the names of the service plugins of this kevward; only their
    findings can be ``new_check`` (findings the engine adds under other names,
    e.g. ``firewall``, are ``new``). Returns the summary for ``summary.changes``,
    or None when there is nothing to compare with. ``audit_now=False`` (no
    ``--audit`` this time): the previous audit findings are not "resolved"."""
    if not prev:
        return None
    prev_version = str(prev.get("kevward_version") or "")
    ran_before = {s.get("service") for s in prev.get("services") or [] if isinstance(s, dict)}
    if audit_ran_before is None:
        audit_ran_before = prev.get("audit") is not None
    before = {}
    for pf in _prev_findings(prev, with_audit=audit_now):
        before.setdefault(finding_key(pf), pf)
    counts = {NEW_CHECK: 0, NEW: 0, ESCALATED: 0}
    seen = set()
    # #404: after an upgrade, a finding whose identity changed (title reworded,
    # or a stable ident added) pairs with the unmatched previous one.
    rekey: dict[int, tuple] = {}
    if prev_version != version:
        cur_keys = {finding_key(f) for f in current}
        orphans = [(k, pf) for k, pf in before.items() if k not in cur_keys]
        for i, f in enumerate(current):
            if finding_key(f) in before:
                continue
            for j, (k, pf) in enumerate(orphans):
                if _rekeyed(pf, f):
                    rekey[i] = k
                    del orphans[j]
                    break
    rekeyed = 0
    for i, f in enumerate(current):
        key = finding_key(f)
        if i in rekey:
            key = rekey[i]
            rekeyed += 1
        seen.add(key)
        service = _get(f, "service") or ""
        label = None
        pf = before.get(key)
        if pf is not None:
            if _escalated(pf, f):
                label = ESCALATED
                f.previous_severity = _val(pf.get("severity") or "") or None
                f.previous_kind = _val(pf.get("kind") or "") or None
        elif service == "audit" and not audit_ran_before:
            label = None                      # audit did not run last time
        elif service in plugins and service not in ran_before and prev_version != version:
            label = NEW_CHECK
        else:
            label = NEW
        f.change = label
        if label:
            counts[label] += 1
    gone = [pf for k, pf in before.items() if k not in seen]
    resolved_items = [{"service": _get(pf, "service") or "", "title": _get(pf, "title") or "",
                       "severity": _val(_get(pf, "severity") or "")} for pf in gone[:20]]
    return {"previous_generated_at": prev.get("generated_at"),
            "previous_kevward_version": prev_version or None,
            **counts, "resolved": len(gone), "rekeyed": rekeyed,
            "resolved_items": resolved_items}


def _pkg_hit(item: dict, packages: set[str]) -> bool:
    svc = (item.get("service") or "").lower()
    title = (item.get("title") or "").lower()
    return any(p == svc or (len(p) >= 3 and p in title.split()) or title.startswith(p + " ")
               for p in packages)


def annotate_resolved(summary: dict | None, history: list[dict]) -> None:
    """#467: say what took a resolved finding away — the update run (kevward,
    unattended-upgrades or apt by hand) since the previous report that changed
    its package. In place; leaves items without a match alone. Pure."""
    if not summary or not summary.get("resolved_items"):
        return
    since = str(summary.get("previous_generated_at") or "")
    runs = [r for r in history if str(r.get("started") or "") >= since and r.get("items")]
    for item in summary["resolved_items"]:
        for run in sorted(runs, key=lambda r: r.get("started") or ""):
            pkgs = {str(i.get("package") or "").lower().split(":")[0]
                    for i in run.get("items") or []}
            if _pkg_hit(item, pkgs):
                item["by"] = {"source": run.get("source") or "?", "at": run.get("started")}
                break


def apply_changes(result, prev_path: Path) -> dict | None:
    """Label this run's findings against ``prev_path`` and keep the summary on
    the result (``result.changes``). Never raises."""
    from .. import __version__
    from ..plugin import discover

    try:
        prev = load_previous(prev_path)
        findings = [f for s in result.services for f in s.findings] + list(result.audit or [])
        summary = diff_findings(prev, findings, plugins=set(discover()),
                                version=__version__, audit_now=result.audit is not None)
        try:
            if summary and summary.get("resolved_items"):
                from ..apply_history import host_history

                annotate_resolved(summary, host_history())
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001 - a comparison must never break a report
        summary = None
    result.changes = summary
    return summary
