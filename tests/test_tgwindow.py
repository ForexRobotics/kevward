# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#300: open truthgate's apply window, wait for bound, apply, close."""

from __future__ import annotations

import pytest

from kevward import tgwindow as tw
from kevward.config import Config
from kevward.ssh_gate import GateError

UNIT = "kevward-apply-20261130T010000Z-a1b2c3.service"


class FakeTruthgate:
    """truthgate.status / maintenance.open / .close as agreed in #300."""

    def __init__(self, mode="enforce", maintenance=None, policy_version=42,
                 bind_after=1, open_code=None, stale_once=False, close_data=None,
                 bind_to=None, unreadable=False):
        self.mode, self.m, self.pv = mode, maintenance, policy_version
        self.bind_after, self.open_code, self.stale_once = bind_after, open_code, stale_once
        self.close_data = close_data or {"maintenance": None, "policy_version": 43,
                                         "selfcheck": {"ok": True, "failed": []},
                                         "files_written": 12, "incomplete": False}
        self.bind_to, self.unreadable = bind_to, unreadable
        self.calls, self.polls = [], 0

    def __call__(self, op, args=None):
        self.calls.append((op, args))
        if op == "truthgate.status":
            if self.unreadable:
                return {"ok": False, "error": "agent not running", "code": "unavailable"}
            if self.m and not self.m.get("bound"):
                self.polls += 1
                if self.bind_after is not None and self.polls > self.bind_after:
                    self.m = dict(self.m, bound=True,
                                  unit=self.bind_to or self.m.get("unit") or UNIT)
            return {"ok": True, "data": {"mode": self.mode, "maintenance": self.m,
                                         "policy_version": self.pv}}
        if op == "truthgate.maintenance.open":
            if self.stale_once:
                self.stale_once = False
                self.pv += 1
                return {"ok": False, "error": "stale", "code": "conflict"}
            if self.open_code:
                return {"ok": False, "error": "no", "code": self.open_code}
            assert args["expected_policy_version"] == self.pv
            self.m = {"kind": args["kind"], "unit": args.get("unit"), "bound": False,
                      "closes_at": "2026-11-30T05:00:00Z"}
            return {"ok": True, "data": {"maintenance": self.m, "policy_version": self.pv}}
        if op == "truthgate.maintenance.close":
            if not self.m:
                return {"ok": False, "error": "none", "code": "conflict"}
            self.m = None
            return {"ok": True, "data": self.close_data}
        raise AssertionError(op)

    def ops(self):
        return [c[0].removeprefix("truthgate.") for c in self.calls]


def window(tg, unit=UNIT, minutes=66):
    clock = {"t": 0.0}

    def sleep(s):
        clock["t"] += s
    return tw.ApplyWindow(Config(), minutes=minutes, unit=unit, call=tg, sleep=sleep,
                          monotonic=lambda: clock["t"])


def test_minutes_for():
    assert tw.minutes_for(3900) == 65 and tw.minutes_for(61) == 2
    assert tw.minutes_for(None) == 240 and tw.minutes_for(10 ** 6) == 240


def test_current_unit():
    assert tw.current_unit(f"0::/system.slice/{UNIT}\n") == UNIT
    assert tw.current_unit("0::/user.slice/user-1000.slice/session-3.scope\n") == \
        "session-3.scope"
    assert tw.current_unit("12:name=systemd:/system.slice/kevward-apply.service\n"
                           "0::/\n") == "kevward-apply.service"
    assert tw.current_unit("0::/\n") is None


def test_lockdown_by_its_new_name_opens_a_window():
    tg = FakeTruthgate(mode="lockdown")
    w = window(tg)
    assert w.acquire() is None and w.opened and "maintenance.open" in tg.ops()


def test_not_enforcing_or_not_installed():
    tg = FakeTruthgate(mode="audit")
    assert window(tg).acquire() is None and tg.ops() == ["status"]

    def missing(op, args=None):
        raise GateError("not_installed", "truthgate is not installed on this host")
    assert window(missing).acquire() is None


def test_unreadable_refuses():
    why = window(FakeTruthgate(unreadable=True)).acquire()
    assert "cannot be read" in why


def test_open_wait_apply_close():
    tg = FakeTruthgate(bind_after=2)
    w = window(tg)
    assert w.acquire() is None and w.opened
    args = tg.calls[1][1]
    assert args == {"kind": "apply", "minutes": 66, "unit": UNIT,
                    "expected_policy_version": 42}
    assert tg.ops()[:2] == ["status", "maintenance.open"]
    assert w.info["opened_by"] == "kevward" and w.info["bound_after_s"] == 1.0
    info = w.release()
    assert tg.ops()[-1] == "maintenance.close" and not w.opened
    assert info["closed"] == {"incomplete": False, "selfcheck_ok": True, "files_written": 12}
    assert w.release() == info and tg.ops().count("maintenance.close") == 1   # once


def test_stale_policy_version_retries_once():
    tg = FakeTruthgate(stale_once=True)
    w = window(tg)
    assert w.acquire() is None
    assert tg.ops()[:4] == ["status", "maintenance.open", "status", "maintenance.open"]


def test_console_window_is_used_not_reopened_and_not_closed():
    tg = FakeTruthgate(maintenance={"kind": "apply", "unit": None, "bound": False})
    w = window(tg)
    assert w.acquire() is None and not w.opened
    assert "maintenance.open" not in tg.ops() and w.info["opened_by"] == "console"
    w.release()
    assert "maintenance.close" not in tg.ops()


def test_console_window_already_bound_to_us():
    tg = FakeTruthgate(maintenance={"kind": "apply", "unit": UNIT, "bound": True})
    assert window(tg).acquire() is None


@pytest.mark.parametrize("m,text", [
    ({"kind": "apply", "unit": "kevward-apply-other.service", "bound": True},
     "belongs to kevward-apply-other.service"),
    ({"kind": "apply", "unit": "kevward-apply-other.service", "bound": False},
     "belongs to kevward-apply-other.service"),
    ({"kind": "self_update", "unit": None, "bound": False}, "'self_update', not apply"),
])
def test_foreign_windows_refuse(m, text):
    tg = FakeTruthgate(maintenance=m, bind_after=None)
    why = window(tg).acquire()
    assert text in why and "maintenance.open" not in tg.ops()


def test_bound_to_another_unit_while_waiting():
    tg = FakeTruthgate(bind_to="kevward-apply-intruder.service")
    w = window(tg)
    why = w.acquire()
    assert "bound to kevward-apply-intruder.service" in why
    assert tg.ops()[-1] == "maintenance.close"        # we opened it, we close it


def test_never_bound_closes_and_refuses():
    tg = FakeTruthgate(bind_after=None)
    w = window(tg)
    why = w.acquire()
    assert "within 10s" in why and "nothing was installed" in why
    assert tg.ops()[-1] == "maintenance.close" and not w.opened
    assert tg.polls >= 20                              # every 0.5 s for 10 s


def test_login_session_does_not_open():
    tg = FakeTruthgate()
    why = window(tg, unit="session-3.scope").acquire()
    assert "not for a login session" in why and "maintenance.open" not in tg.ops()
    assert "not for a login session" in window(FakeTruthgate(), unit=None).acquire()
    assert "(nginx.service)" in window(FakeTruthgate(), unit="nginx.service").acquire()
    assert window(FakeTruthgate(), unit="kevward-apply.service").acquire() is None


@pytest.mark.parametrize("code,text", [("precondition_failed", "left lockdown"),
                                       ("forbidden", "refused to open")])
def test_open_errors(code, text):
    assert text in window(FakeTruthgate(open_code=code)).acquire()


def test_close_reports_incomplete_and_selfcheck():
    tg = FakeTruthgate(close_data={"maintenance": None, "incomplete": True,
                                   "selfcheck": {"ok": False, "failed": ["agent"]}})
    w = window(tg)
    assert w.acquire() is None
    info = w.release()
    assert "list of written files was full" in info["warning"]
    assert "fell back to audit" in info["error"]


def test_job_runs_inside_the_window(tmp_path, monkeypatch):
    """run_job: plan → window → install → close; the window lands in the result."""
    import json

    from kevward import gate_apply as ga
    from kevward.engine import RunResult

    monkeypatch.setattr(ga, "compute_plan", lambda cfg, **k: (
        {"plan_hash": "b" * 64, "items": [{"package": "openssl"}], "apply_timeout_s": 600},
        None))
    tg = FakeTruthgate()
    order = []

    def engine_run(cfg, **k):
        order.append(("install", tg.m and tg.m.get("bound")))
        return RunResult(host="h", generated_at="t", os="Linux")

    jobs = tmp_path / "jobs"
    jobs.mkdir()
    (jobs / "20261130T010000Z-a1b2c3.json").write_text(
        json.dumps({"job_id": "20261130T010000Z-a1b2c3", "kind": "apply"}))
    rc = ga.run_job(Config(), expect="b" * 64, job_id="20261130T010000Z-a1b2c3",
                    jobs_dir=jobs, changes_file=tmp_path / "c.jsonl", engine_run=engine_run,
                    lock_path=tmp_path / "lock", redirect=False, reboot_pending=lambda: False,
                    window=lambda cfg, plan: window(tg, minutes=tw.minutes_for(
                        plan["apply_timeout_s"])))
    job = json.loads((jobs / "20261130T010000Z-a1b2c3.json").read_text())
    assert rc == 0 and order == [("install", True)]          # installed only once bound
    assert tg.calls[1][1]["minutes"] == 10
    assert job["result"]["window"]["opened_by"] == "kevward"
    assert job["result"]["window"]["closed"]["selfcheck_ok"] is True
    assert tg.ops()[-1] == "maintenance.close"


def test_job_with_nothing_to_install_opens_no_window(tmp_path, monkeypatch):
    from kevward import gate_apply as ga
    from kevward.engine import RunResult

    monkeypatch.setattr(ga, "compute_plan", lambda cfg, **k: (
        {"plan_hash": "c" * 64, "items": [], "apply_timeout_s": 300}, None))
    tg = FakeTruthgate()
    rc = ga.run_job(Config(), expect="c" * 64, job_id=None, jobs_dir=tmp_path,
                    changes_file=tmp_path / "c.jsonl",
                    engine_run=lambda cfg, **k: RunResult(host="h", generated_at="t", os="L"),
                    lock_path=tmp_path / "lock", redirect=False, reboot_pending=lambda: False,
                    window=lambda cfg, plan: window(tg))
    assert rc == 0 and tg.calls == []


# --- self.update window (truthgate protects /opt/kevward, 12/5) --------------------------

SU_UNIT = "kevward-self-update-20261205T060000Z-abc123.service"


def su_window(tg, unit=SU_UNIT):
    clock = {"t": 0.0}

    def sleep(s):
        clock["t"] += s
    return tw.SelfUpdateWindow(Config(), minutes=9, unit=unit, call=tg, sleep=sleep,
                               monotonic=lambda: clock["t"])


def test_self_update_window_opens_kind_self_update():
    tg = FakeTruthgate(mode="lockdown")
    w = su_window(tg)
    assert w.acquire() is None and w.opened
    assert tg.calls[1] == ("truthgate.maintenance.open",
                           {"kind": "self_update", "minutes": 9, "unit": SU_UNIT,
                            "expected_policy_version": 42})
    w.release()
    assert tg.ops()[-1] == "maintenance.close"


def test_self_update_goes_on_without_window_when_not_enforcing():
    tg = FakeTruthgate(mode="lockdown", open_code="precondition_failed")
    w = su_window(tg)
    assert w.acquire() is None and not w.opened
    assert w.info["skipped"] == "truthgate is not enforcing"
    assert su_window(FakeTruthgate(mode="audit")).acquire() is None


def test_self_update_only_from_its_own_unit():
    assert "self_update units" in su_window(FakeTruthgate(), unit=UNIT).acquire()
    assert "login session" in su_window(FakeTruthgate(), unit="session-3.scope").acquire()
    # an apply window open elsewhere is not ours
    tg = FakeTruthgate(maintenance={"kind": "apply", "unit": None, "bound": False})
    assert "'apply', not self_update" in su_window(tg).acquire()


def test_apply_still_refuses_on_precondition_failed():
    assert "run apply again" in window(FakeTruthgate(open_code="precondition_failed")).acquire()
