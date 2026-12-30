# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Unheard Bell (``unheardbell``), the backup and restore tool (#455).

A separate package. kevward only:

- relays ssh-gate's ``backup.*`` ops to ``unheardbell ssh-gate --role <role>``
  (one JSON line in, one out), like ``truthgate.*``; unheardbell decides what
  each role may do, runs its jobs and checks a restore's ``expect`` itself;
- puts ``backup.capabilities`` under ``gate.capabilities`` →
  ``products.unheardbell``;
- reads ``unheardbell status`` for the report (no successful backup for
  ``max_age_h``, a failed last run, an old or failed verify) and for
  ``upgrade-check``.

The path is host-only and is checked (root-owned, not writable by others)
before every run.
"""

from __future__ import annotations

import json
import time

from ..model import Finding, FindingKind, Severity

PRODUCT = "unheardbell"
VERIFY_MAX_AGE_S = 8 * 86400


def _gate_error(code, msg):
    from ..ssh_gate import GateError
    return GateError(code, msg)


def checked(cfg, check=None) -> str:
    from ..truthgate import checked_path
    return (check or checked_path)(cfg.backup.path, product=PRODUCT)


def relay(raw: bytes, role: str, cfg, *, client: str, key: str | None,
          timeout: float | None = None, runner=None, check=None):
    """Run ``unheardbell ssh-gate --role <role>`` with ``raw`` on stdin."""
    from ..truthgate import _PATH_ENV, KILL_GRACE_S, MAX_RESPONSE, RawResponse
    from ..util import run_bytes

    exe = checked(cfg, check)
    env = {"PATH": _PATH_ENV, "LANG": "C.UTF-8",
           "UNHEARDBELL_GATE_CLIENT": client or "", "UNHEARDBELL_GATE_ROLE": role}
    if key:
        env["UNHEARDBELL_GATE_KEY_ID"] = key
    limit = timeout if timeout is not None else cfg.backup.timeout_s
    r = (runner or run_bytes)([exe, "ssh-gate", "--role", role], raw, limit, env,
                              kill_grace=KILL_GRACE_S)
    if r.timed_out:
        raise _gate_error("timeout", f"unheardbell did not answer within {limit:g}s")
    out = r.out
    if len(out) > MAX_RESPONSE:
        raise _gate_error("internal", "bad response from unheardbell (too large)")
    line = out[:-1] if out.endswith(b"\n") else out
    if not line or b"\n" in line:
        raise _gate_error("internal", "bad response from unheardbell")
    try:
        data = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _gate_error("internal", "bad response from unheardbell") from None
    if not isinstance(data, dict) or not isinstance(data.get("ok"), bool):
        raise _gate_error("internal", "bad response from unheardbell")
    return RawResponse(data, line + b"\n")


def capability(role: str, cfg, *, client: str, key: str | None, runner=None,
               check=None) -> dict | None:
    """``backup.capabilities`` data, or None (not installed, unsafe, no answer)."""
    try:
        r = relay(b'{"op":"backup.capabilities"}', role, cfg, client=client, key=key,
                  timeout=cfg.backup.capabilities_timeout_s, runner=runner, check=check)
    except Exception:  # noqa: BLE001 - never break the first call of a connection
        return None
    if r.get("ok") and isinstance(r.get("data"), dict):
        return r["data"]
    return None


def status(cfg, *, runner=None, check=None) -> dict | None:
    """``unheardbell status`` as JSON; None when not installed. Raises nothing."""
    from ..util import run

    try:
        exe = checked(cfg, check)
    except Exception as e:  # noqa: BLE001
        # #467: not installed → no backup section; installed but refused (unsafe
        # path) → say the status is unavailable instead of going silent.
        if getattr(e, "code", None) in (None, "not_installed"):
            return None
        return {"error": str(getattr(e, "message", None) or e)[:200]}
    r = (runner or run)([exe, "status"], timeout=60)
    try:
        d = json.loads(r.out or "")
    except ValueError:
        return {"error": (r.err or r.out or f"exit {r.rc}").strip()[-200:]}
    return d if isinstance(d, dict) else {"error": "status is not a JSON object"}


def _age_h(epoch, now: float) -> float | None:
    return (now - epoch) / 3600 if isinstance(epoch, (int, float)) else None


def _iso_epoch(s) -> float | None:
    from datetime import datetime
    try:
        return datetime.fromisoformat(str(s)).timestamp()
    except (TypeError, ValueError):
        return None


def findings(st: dict | None, cfg, now: float | None = None) -> list[Finding]:
    """Report findings from ``unheardbell status``. Pure."""
    if st is None:
        return []
    now = time.time() if now is None else now
    max_h = cfg.backup.max_age_h

    def f(sev, title, detail, ident):
        return Finding(service="backup", kind=FindingKind.CONFIG, severity=sev, title=title,
                       detail=detail, ident=ident)

    if "error" in st and "products" not in st:
        return [f(Severity.MEDIUM, "backup status unavailable: unheardbell could not be read",
                  f"`unheardbell status` failed: {st['error']}", "backup:status")]
    prods = st.get("products")
    if not isinstance(prods, list) or not prods:
        return [f(Severity.LOW, "unheardbell is installed but backs up no product",
                  "No product manifest in /etc/unheardbell/products.d: nothing is backed up.",
                  "backup:none")]
    out = []
    for p in prods:
        if not isinstance(p, dict):
            continue
        name = str(p.get("product") or "?")
        lb = p.get("last_backup") if isinstance(p.get("last_backup"), dict) else {}
        age = _age_h(lb.get("at_epoch"), now)
        if lb.get("result") == "fail":
            out.append(f(Severity.MEDIUM, f"backup of {name} failed",
                         f"Last run {lb.get('failed_at') or '?'}: {lb.get('error') or 'error'}"
                         + (f"; last success {lb.get('at')}" if lb.get("at") else
                            "; it has never succeeded"), f"backup:{name}:fail"))
        if age is None:
            if lb.get("result") != "fail":
                out.append(f(Severity.MEDIUM, f"{name} has never been backed up",
                             "unheardbell has no successful backup of it yet.",
                             f"backup:{name}:never"))
        elif age > max_h:
            out.append(f(Severity.LOW, f"no successful backup of {name} for {age:.0f} h",
                         f"Last success {lb.get('at')} (limit {max_h} h). Check "
                         "unheardbell.timer and the connection to the backup store.",
                         f"backup:{name}:stale"))
        lv = p.get("last_verify") if isinstance(p.get("last_verify"), dict) else None
        if lv:
            ve = _iso_epoch(lv.get("at"))
            if lv.get("result") == "fail":
                out.append(f(Severity.LOW, f"verify of {name}'s backups failed",
                             f"unheardbell verify at {lv.get('at')} failed: the store or the "
                             "latest dump may not restore.", f"backup:{name}:verify"))
            elif ve is not None and now - ve > VERIFY_MAX_AGE_S:
                out.append(f(Severity.LOW, f"{name}'s backups not verified for "
                             f"{(now - ve) / 86400:.0f} days",
                             f"Last verify {lv.get('at')}; unheardbell-verify.timer runs "
                             "weekly.", f"backup:{name}:verify"))
    if not any(f.severity != Severity.INFO for f in out):
        # #467: say it is fine, so a vanished warning reads as fixed, not as unchecked
        last = []
        for p in prods:
            if isinstance(p, dict) and isinstance(p.get("last_backup"), dict):
                last.append(f"{p.get('product')} {p['last_backup'].get('at') or '?'}")
        out.append(f(Severity.INFO, f"backup ok — {len(last)} product(s) backed up within "
                     f"{max_h} h", "Last success: " + "; ".join(last) + ".", "backup:ok"))
    return out


def summary(st: dict | None, cfg, now: float | None = None) -> tuple[str, str, dict]:
    """(status, code, args) for upgrade-check's backup item. Pure."""
    if st is None:
        return "action", "backup_missing", {}
    now = time.time() if now is None else now
    prods = [p for p in (st.get("products") or []) if isinstance(p, dict)]
    if not prods:
        return "action", "backup_no_products", {}
    stale = []
    for p in prods:
        lb = p.get("last_backup") if isinstance(p.get("last_backup"), dict) else {}
        age = _age_h(lb.get("at_epoch"), now)
        if age is None or age > cfg.backup.max_age_h:
            stale.append(str(p.get("product")))
    if stale:
        return "action", "backup_stale", {"products": stale,
                                          "max_age_h": cfg.backup.max_age_h}
    return "ok", "backup_recent", {"products": [str(p.get("product")) for p in prods],
                                   "max_age_h": cfg.backup.max_age_h}
