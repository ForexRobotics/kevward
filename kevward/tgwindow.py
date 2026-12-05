# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Apply inside truthgate's maintenance window (#300, after #247).

In truthgate's lockdown mode (called ``enforce`` before #330), packages may
only change inside an ``apply`` window bound to the unit doing the work.
Order, as agreed with truthgate (#300):

1. ``truthgate.status``. Not installed / not in lockdown → nothing to do.
   Installed but unreadable → refuse (as #247).
2. No window → ``truthgate.maintenance.open`` with ``kind: apply``,
   ``minutes`` (``plan.apply_timeout_s`` rounded up, ≤ 240), ``unit`` (the
   unit this process runs in) and ``expected_policy_version``. A stale
   version (``conflict``): read the status again and retry once.
   A window opened by the console (``kind: apply``, unbound or bound to this
   unit) is used, not opened again. Another kind, or a window for another
   unit → refuse.
3. Wait until ``maintenance.bound`` is true for this unit (status every
   0.5 s, at most 10 s). Not bound → close it (if we opened it), refuse.
4. The caller applies.
5. ``release()``: ``truthgate.maintenance.close`` if we opened it (also after
   a failure). ``incomplete`` → warning, ``selfcheck.ok: false`` → error, both
   kept in the returned record.

kevward opens a window only for its own apply units (``kevward-apply-<job>
.service`` from the console, ``kevward-apply.service`` from the timer, the
shapes in ``gate.selfpaths``): from a login shell the unit is the whole session
scope, and any other unit is not kevward's to loosen.
Authorisation for an unattended open is not decided yet (truthgate #300);
``_open_args`` is the one place to add it.
"""

from __future__ import annotations

import json
import math
import re
import time

from .ssh_gate import GateError
from .updaters import is_lockdown

MAX_MINUTES = 240
_OWN_UNIT = re.compile(r"^kevward-apply(-[A-Za-z0-9_.-]+)?\.service$")
#: self.update runs in a unit of this shape (12/5: truthgate protects
#: /opt/kevward; only a unit bound to a ``self_update`` window may write there)
SELF_UPDATE_UNIT = re.compile(r"^kevward-self-update-[A-Za-z0-9_.-]+\.service$")
BIND_WAIT_S = 10.0
POLL_S = 0.5


def minutes_for(apply_timeout_s: int | None) -> int:
    """Window length for a plan: its upper bound rounded up, at most 240."""
    if not apply_timeout_s:
        return MAX_MINUTES
    return max(1, min(MAX_MINUTES, math.ceil(apply_timeout_s / 60)))


def current_unit(cgroup_text: str | None = None) -> str | None:
    """The systemd unit this process runs in, from /proc/self/cgroup."""
    if cgroup_text is None:
        try:
            with open("/proc/self/cgroup", encoding="utf-8") as fh:
                cgroup_text = fh.read()
        except OSError:
            return None
    for ln in cgroup_text.splitlines():
        parts = ln.split(":", 2)
        if len(parts) != 3:
            continue
        hier, ctrl, path = parts
        if hier == "0" or ctrl == "name=systemd":
            for comp in reversed(path.strip().split("/")):
                if comp.endswith((".service", ".scope")):
                    return comp
    return None


def _call(cfg, op: str, args: dict | None = None) -> dict:
    """One truthgate op as root (operate), through kevward's relay."""
    from .truthgate import relay

    raw = json.dumps({"op": op, "args": args or {}}, separators=(",", ":")).encode()
    return dict(relay(raw, "operate", cfg, client="local", key=None, timeout=30))


class ApplyWindow:
    """A truthgate maintenance window of ``kind`` (``apply`` by default) for
    the unit this process runs in."""

    kind = "apply"
    own_unit = _OWN_UNIT
    own_units_text = ("the console's apply job or kevward-apply.service")
    #: ``precondition_failed`` on open (truthgate stopped enforcing meanwhile):
    #: refuse (apply), or go on without a window (self.update, as truthgate asked)
    proceed_if_not_enforcing = False

    def __init__(self, cfg, *, minutes: int, unit: str | None, call=None,
                 sleep=time.sleep, monotonic=time.monotonic):
        self.cfg, self.minutes, self.unit = cfg, minutes, unit
        self._call = call or (lambda op, args=None: _call(cfg, op, args))
        self._sleep, self._mono = sleep, monotonic
        self.opened = False
        self.info: dict | None = None    # what happened, for the job result

    # --- helpers ----------------------------------------------------------------------
    def _status(self) -> dict:
        r = self._call("truthgate.status")
        if not r.get("ok") or not isinstance(r.get("data"), dict):
            raise _Refuse("truthgate is installed but its status cannot be read ("
                          + str(r.get("error") or r.get("code") or "bad response")[:200]
                          + ")")
        return r["data"]

    def _open_args(self, st: dict) -> dict:
        # The one place to add the console's authorisation when truthgate has it.
        return {"kind": self.kind, "minutes": self.minutes, "unit": self.unit,
                "expected_policy_version": st.get("policy_version")}

    # --- public -----------------------------------------------------------------------
    def acquire(self) -> str | None:
        """None when apply may go on (no truthgate, not in lockdown, or a bound
        window); otherwise why not. Never raises."""
        try:
            return self._acquire()
        except _Refuse as e:
            return str(e)
        except GateError as e:
            if e.code == "not_installed":
                return None
            return f"truthgate could not be asked ({e.code}: {e.message})"

    def _acquire(self) -> str | None:
        st = self._status()
        if not is_lockdown(st.get("mode")):
            return None
        m = st.get("maintenance")
        if not m:
            if not self.unit or not self.own_unit.match(self.unit):
                raise _Refuse("truthgate is in lockdown and no maintenance window is open; "
                              f"kevward opens one only for its own {self.kind} units "
                              f"({self.own_units_text}), not for a login session "
                              f"or another unit ({self.unit or 'none'}). Run it from the "
                              "console")
            m = self._open(st)
            if m is None:                    # stopped enforcing meanwhile: no window
                return None
        if m.get("kind") != self.kind:
            raise _Refuse(f"truthgate's open maintenance window is for {m.get('kind')!r}, "
                          f"not {self.kind}")
        if m.get("unit") and m.get("unit") != self.unit:
            raise _Refuse(f"truthgate's {self.kind} window belongs to {m.get('unit')}, "
                          f"not this unit ({self.unit or 'unknown'})")
        self._wait_bound()
        return None

    def _open(self, st: dict) -> dict | None:
        for attempt in (1, 2):
            r = self._call("truthgate.maintenance.open", self._open_args(st))
            if r.get("ok"):
                self.opened = True
                m = (r.get("data") or {}).get("maintenance") or {}
                self.info = {"opened_by": "kevward", "unit": self.unit,
                             "minutes": self.minutes, "closes_at": m.get("closes_at")}
                return m
            code = r.get("code")
            if code == "conflict" and attempt == 1:
                st = self._status()          # stale policy version, or opened meanwhile
                if st.get("maintenance"):
                    return st["maintenance"]
                continue
            if code == "precondition_failed":
                if self.proceed_if_not_enforcing:
                    self.info = {"opened_by": None, "unit": self.unit,
                                 "skipped": "truthgate is not enforcing"}
                    return None
                raise _Refuse("truthgate left lockdown while kevward was opening a "
                              f"window; run {self.kind} again")
            raise _Refuse("truthgate refused to open a maintenance window ("
                          f"{code}: {str(r.get('error') or '')[:200]})")
        raise _Refuse("truthgate refused to open a maintenance window")

    def _wait_bound(self) -> None:
        t0 = self._mono()
        while True:
            m = self._status().get("maintenance") or {}
            if m.get("bound") and m.get("unit") == self.unit:
                if self.info is None:
                    self.info = {"opened_by": "console", "unit": self.unit}
                self.info["bound_after_s"] = round(self._mono() - t0, 1)
                return
            if m.get("bound") and m.get("unit") != self.unit:
                self.release()
                raise _Refuse(f"truthgate's apply window was bound to {m.get('unit')}, "
                              f"not this unit ({self.unit})")
            if not m:
                raise _Refuse("truthgate's maintenance window closed before it was bound")
            if self._mono() - t0 >= BIND_WAIT_S:
                self.release()
                raise _Refuse(f"truthgate did not bind the maintenance window to "
                              f"{self.unit} within {BIND_WAIT_S:g}s; nothing was installed")
            self._sleep(POLL_S)

    def release(self) -> dict | None:
        """Close the window if kevward opened it. Returns the record. Never raises."""
        if not self.opened:
            return self.info
        self.opened = False
        try:
            r = self._call("truthgate.maintenance.close")
        except GateError as e:
            r = {"ok": False, "code": e.code, "error": e.message}
        info = self.info if self.info is not None else {}
        if r.get("ok"):
            d = r.get("data") or {}
            sc = d.get("selfcheck") or {}
            info["closed"] = {"incomplete": bool(d.get("incomplete")),
                              "selfcheck_ok": sc.get("ok"),
                              "files_written": d.get("files_written")}
            if d.get("incomplete"):
                info["warning"] = ("truthgate's list of written files was full: some "
                                   "files may not be in the policy")
            if sc.get("ok") is False:
                info["error"] = ("truthgate's selfcheck failed after the window: the host "
                                 "fell back to audit")
        elif r.get("code") == "conflict":
            info["closed"] = {"already": True}
        else:
            info["error"] = f"could not close truthgate's window ({r.get('code')})"
        self.info = info
        return info


class _Refuse(Exception):
    pass


class SelfUpdateWindow(ApplyWindow):
    """``kind: self_update`` (truthgate, 12/5): only a unit bound to such a
    window may write /opt/kevward. Opened from the self.update unit; if
    truthgate is not enforcing (``precondition_failed``) the update goes on
    without one."""

    kind = "self_update"
    own_unit = SELF_UPDATE_UNIT
    own_units_text = "the console's self.update unit, kevward-self-update-<id>.service"
    proceed_if_not_enforcing = True
