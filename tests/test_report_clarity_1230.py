# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Report clarity, 2026-12-30 (#467): apt by hand, resolved reasons, backup ok /
unavailable, fail2ban start time, ssh-gate ack from the CLI."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from kevward import apply_history as ah
from kevward import cli
from kevward.config import Config
from kevward.integrations import unheardbell as ub
from kevward.model import Severity
from kevward.reporting.changes import annotate_resolved
from kevward.reporting.html import _changes_line, _jail_line
from kevward.reporting.i18n import translator
from kevward.ssh_gate import GateError

HIST = """Start-Date: 2026-12-28  10:00:00
Commandline: apt install --only-upgrade openssl
Requested-By: kt (1000)
Upgrade: openssl:amd64 (3.0.2-0ubuntu1.18, 3.0.2-0ubuntu1.19)
End-Date: 2026-12-28  10:00:09

Start-Date: 2026-12-28  06:25:11
Commandline: /usr/bin/unattended-upgrade
Upgrade: libssl3:amd64 (3.0.2-0ubuntu1.18, 3.0.2-0ubuntu1.19)
End-Date: 2026-12-28  06:25:20
"""
NOW = datetime(2026, 12, 30, tzinfo=timezone.utc)


def test_manual_apt_is_info_with_who():
    h = ah.build([], ah.parse_apt_history(HIST), NOW, days=7, with_who=True)
    fs = ah.manual_findings(h)
    assert len(fs) == 1 and fs[0].severity == Severity.INFO
    assert "by kt (1000)" in fs[0].title and "outside kevward" in fs[0].title
    assert "apt install --only-upgrade openssl" in fs[0].detail and "openssl" in fs[0].detail
    # report.json's history keeps no user names
    assert "requested_by" not in ah.build([], ah.parse_apt_history(HIST), NOW)[0]


def test_manual_apt_inside_a_kevward_run_is_not_manual():
    a = "2026-12-28T09:59:00"
    local = datetime.fromisoformat(a).astimezone()
    run = {"id": "r1", "started": local.isoformat(),
           "finished": local.replace(minute=59, second=59).replace(hour=10, minute=1).isoformat(),
           "source": "job", "state": "succeeded"}
    h = ah.build([run], ah.parse_apt_history(HIST), NOW, days=7, with_who=True)
    assert ah.manual_findings(h) == []


def test_resolved_items_say_what_installed_them():
    h = ah.build([], ah.parse_apt_history(HIST), NOW)
    summary = {"previous_generated_at": "2026-12-27T00:00:00Z", "resolved": 2,
               "resolved_items": [{"service": "openssl", "title": "openssl: 2 updates",
                                   "severity": "LOW"},
                                  {"service": "nginx", "title": "nginx: 1 update",
                                   "severity": "LOW"}]}
    annotate_resolved(summary, h)
    assert summary["resolved_items"][0]["by"]["source"] == "apt"
    assert "by" not in summary["resolved_items"][1]
    res = SimpleNamespace(changes={**summary, "new_check": 0, "new": 0, "escalated": 0,
                                   "previous_kevward_version": "0.44.0"})
    ja = _changes_line(res, translator("ja"))
    assert "更新で解消: openssl: 2 updates（入った: 手動の apt, 2026-12-28" in ja


def test_backup_unavailable_when_refused():
    def refuse(cfg, check=None):
        raise GateError("unsafe_path", "unheardbell is not root-owned")
    orig = ub.checked
    try:
        ub.checked = refuse
        st = ub.status(Config())
        assert st == {"error": "unheardbell is not root-owned"}
        ub.checked = lambda cfg, check=None: (_ for _ in ()).throw(
            GateError("not_installed", "no"))
        assert ub.status(Config()) is None
    finally:
        ub.checked = orig


def test_jail_line_says_when_fail2ban_started():
    sshd = {"total_failed": 120, "total_banned": 9, "started_at": "2026-12-29T03:00:12+09:00"}
    en = _jail_line({"sshd": sshd}, {})
    assert "since it started 2026-12-29 03:00" in en
    ja = _jail_line({"sshd": sshd}, {}, translator("ja"))
    assert "2026-12-29 03:00" in ja and "24" in ja


def test_ssh_gate_ack_cli(monkeypatch, tmp_path, capsys):
    from kevward import gate_sources as gs

    monkeypatch.setattr(gs, "ACKS_FILE", tmp_path / "acks.json")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.delenv("SSH_ORIGINAL_COMMAND", raising=False)
    monkeypatch.setenv("SUDO_USER", "kt")
    p = cli.build_parser()
    args = p.parse_args(["ssh-gate", "ack", "103.5.140.185", "--note", "moving, Wi2"])
    assert args.func(args) == 0
    acks = gs.read_acks(tmp_path / "acks.json")
    assert acks[0]["address"] == "103.5.140.185" and acks[0]["by"] == "kt"
    # never through ssh-gate
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "x")
    assert args.func(args) == 2
    monkeypatch.delenv("SSH_ORIGINAL_COMMAND")
    bad = p.parse_args(["ssh-gate", "ack", "not-an-ip"])
    assert bad.func(bad) == 2
    # the forced command still needs --role
    assert p.parse_args(["ssh-gate", "--role", "read"]).action is None
