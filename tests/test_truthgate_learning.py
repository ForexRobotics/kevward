# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#443: guidance while truthgate learns (boot learning, early start)."""

from types import SimpleNamespace

from kevward import cli
from kevward import updaters as up
from kevward.model import Severity


def st(mode="learn", **items):
    return {"installed": True, "readable": True, "mode": mode, "maintenance": None,
            "learning_checklist": [{"item": k, **v} for k, v in items.items()]}


def test_pending_kevward_timers():
    s = st(timers={"pending": ["kevward-report.timer", "apt-daily.timer"],
                   "unknown": [{"unit": "kevward-apply.timer"}]})
    (f,) = up.learning_findings(s, set())
    assert f.severity == Severity.LOW
    assert "kevward-apply.timer, kevward-report.timer" in f.title
    assert "apt-daily" not in f.title
    assert "systemctl start kevward-apply.service kevward-report.service" in f.detail


def test_boot_not_learned_only_with_boot_units():
    s = st(boot={"done": False}, timers={"pending": []})
    assert up.learning_findings(s, set()) == []
    (f,) = up.learning_findings(s, {"kevward-firewall.service"})
    assert "kevward-firewall.service" in f.title and "Reboot once" in f.detail
    s = st(boot={"status": "done"})
    assert up.learning_findings(s, {"kevward-firewall.service"}) == []


def test_nothing_outside_learn_or_unknown_shape():
    s = st(mode="lockdown", timers={"pending": ["kevward-report.timer"]})
    assert up.learning_findings(s, set()) == []
    assert up.learning_findings({"mode": "learn", "learning_checklist": None}, set()) == []
    assert up.learning_findings(st(boot={"whatever": 1}), {"kevward-harden.service"}) == []


def test_status_keeps_checklist(monkeypatch):
    import kevward.truthgate as tg
    monkeypatch.setattr(tg, "relay", lambda *a, **k: {"ok": True, "data": {
        "mode": "learn", "learning_checklist": [{"item": "timers", "pending": []}]}})
    cfg = SimpleNamespace(ssh_gate=SimpleNamespace(truthgate_timeout_s=5))
    assert up.truthgate_status(cfg)["learning_checklist"] == [{"item": "timers", "pending": []}]


def test_host_findings_in_learn_mode():
    def run(argv, timeout=None):
        en = argv[-1] == "kevward-firewall.service"
        return SimpleNamespace(rc=0 if en else 1, out="enabled" if en else "disabled",
                               err="")
    s = st(boot={"done": False}, timers={"pending": ["kevward-report.timer"]})
    titles = [f.title for f in up.host_findings(None, status=s, run=run,
                                                uu_log=up.Path("/nonexistent"),
                                                refused=up.Path("/nonexistent"))]
    assert any("timer(s) have not run" in t for t in titles)
    assert any("boot was not learned" in t for t in titles)


def test_setup_notes():
    s = st(timers={"pending": ["kevward-report.timer"]})
    run = lambda argv, timeout=None: SimpleNamespace(rc=1, out="", err="")  # noqa: E731
    (n,) = cli._truthgate_learning_notes(object(), status=s, run=run)
    assert "kevward-report.timer" in n["title"]
    assert cli._truthgate_learning_notes(object(), status=st(mode="lockdown"), run=run) == []
