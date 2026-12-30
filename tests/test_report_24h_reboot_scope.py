# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#371: real last-24h source lists and fail2ban's bantime in the report;
#372: a reboot after updates only kevward's apply would install."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from kevward.config import Config
from kevward.engine import RunResult, reboot_scope
from kevward.integrations import fail2ban as fb
from kevward.integrations.logwatch import summarize_failures
from kevward.model import Finding, FindingKind, ServiceReport, Severity
from kevward.reporting.html import _jail_line, render

NOW = datetime(2026, 12, 7, 12, 0, 0)


def test_fail2ban_ban_events_24h():
    lines = [
        "2026-11-20 10:00:00,123 fail2ban.actions [1]: NOTICE  [sshd] Ban 198.51.100.1",
        "2026-11-20 10:05:00,123 fail2ban.actions [1]: NOTICE  [sshd] Ban 198.51.100.1",
        "2026-12-07 01:00:00,123 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.9",
        "2026-12-07 11:59:00,123 fail2ban.actions [1]: NOTICE  [sshd] Unban 203.0.113.9",
        "2026-12-06 12:30:00,123 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.9",
    ]
    s = fb.summarize_bans(lines, NOW)
    assert s["counts"] == Counter({"198.51.100.1": 2, "203.0.113.9": 2})
    assert s["counts_24h"] == Counter({"203.0.113.9": 2})
    assert s["first"] == datetime(2026, 11, 20, 10, 0) and s["last"] == datetime(2026, 12, 7, 1)


def test_sshd_top_sources_24h():
    now = datetime(2026, 12, 7, 12, 0, 0, tzinfo=timezone.utc)
    lines = [
        "2026-11-20T10:00:00+00:00 h sshd[1]: Failed password for root from 198.51.100.1 port 1",
        "2026-12-07T11:00:00+00:00 h sshd[1]: Failed password for root from 203.0.113.9 port 1",
        "2026-12-07T11:01:00+00:00 h sshd[1]: Invalid user a from 203.0.113.9 port 2",
    ]
    agg = summarize_failures(lines, now)
    assert agg["counts"]["198.51.100.1"] == 1
    assert agg["counts_24h"] == Counter({"203.0.113.9": 2})


def _result(**att):
    r = RunResult(host="h", generated_at="2026-12-07T03:00:00+00:00", os="Ubuntu 24.04")
    r.attackers = att
    return r


def test_report_shows_24h_first_and_folds_all_logs():
    f2b = {"live_total": 0, "unique_ips": 2,
           "top_offenders": [["198.51.100.1", 40]], "top_offenders_24h": [["203.0.113.9", 3]],
           "ban_events_24h": 3, "history_start": "2026-11-01T00:00:00",
           "history_end": "2026-12-07T01:00:00",
           "sshd": {"total_failed": 62, "total_banned": 6, "bantime": 600, "findtime": 600,
                    "maxretry": 5}}
    lw = {"ssh_failed_logins": [["198.51.100.7", 900]],
          "ssh_failed_logins_24h": [["203.0.113.50", 12]],
          "ssh_total_attempts": 900, "ssh_unique_sources": 1,
          "ssh_window_start": "2026-11-01T00:00:00+00:00",
          "ssh_window_end": "2026-12-07T02:00:00+00:00",
          "ssh_attempts_24h": 12, "ssh_sources_24h": 1}
    html = render(_result(fail2ban=f2b, logwatch=lw))
    i24, iall = html.index("203.0.113.9"), html.index("198.51.100.1")
    assert i24 < iall and "<details>" in html[i24:iall + 200]
    assert "all rotated logs (2026-11-01 → 2026-12-07): top sources" in html
    assert html.index("203.0.113.50") < html.index("198.51.100.7")
    assert "last 24 h: <b>3</b> ban events from <b>1</b> IPs" in html
    ja = render(_result(fail2ban=f2b, logwatch=lw), lang="ja")
    assert "直近24時間: BAN <b>3</b> 回" in ja and "BAN 10 分" in ja


def test_old_attackers_data_still_renders():
    html = render(_result(fail2ban={"top_offenders": [["198.51.100.1", 4]]},
                          logwatch={"ssh_failed_logins": [["198.51.100.7", 9]]}))
    assert "198.51.100.1" in html and "<details>" not in html


def test_jail_line_bantime():
    sshd = {"total_failed": 62, "total_banned": 6, "bantime": 600, "findtime": 600,
            "maxretry": 5}
    line = _jail_line({"sshd": sshd, "live_total": 0}, {})
    assert "ban 10 min · 5 failures in 10 min" in line
    assert "short bans have already expired" in line
    line = _jail_line({"sshd": {**sshd, "bantime": -1, "findtime": 86400}, "live_total": 3}, {})
    assert "ban permanent · 5 failures in 1 d" in line and "expired" not in line
    assert "ban" not in _jail_line({"sshd": {"total_failed": 1, "total_banned": 0}}, {}) \
        .split("since fail2ban started")[1]


def _finding(pkg, kind, reboot=True):
    return Finding(service="apt", severity=Severity.MEDIUM, kind=kind, title=f"{pkg} x → y",
                   ref=pkg, reboot_required=reboot)


def test_reboot_scope_and_status():
    svc = ServiceReport(service="apt", present=True, findings=[
        _finding("linux-image-generic", FindingKind.MINOR_UPGRADE),
        _finding("systemd", FindingKind.MINOR_UPGRADE),
        _finding("curl", FindingKind.SECURITY_UPDATE, reboot=False)])
    cfg = Config()
    sc = reboot_scope([svc], cfg)
    assert sc == {"in_scope": [], "out_of_scope": ["linux-image-generic", "systemd"]}
    r = RunResult(host="h", generated_at="2026-12-07T03:00:00+00:00", os="Ubuntu 24.04",
                  services=[svc], reboot_after=sc)
    assert r.reboot_required is True                      # unchanged meaning
    assert r.reboot_status == "after-excluded-updates"
    d = r.to_dict()
    assert d["reboot_after_updates"] == "out_of_scope"
    assert d["reboot_after_packages"] == ["linux-image-generic", "systemd"]
    html = render(r)
    assert "only after updates this host&#x27;s settings leave out of apply" in html \
        or "only after updates this host's settings leave out of apply" in html
    assert "このホストの設定で適用しない更新を入れたときだけ必要" in render(r, lang="ja")
    # apply_minor on: in scope, the usual wording
    on = Config.from_dict({"policy": {"apply_minor": True}})
    r.reboot_after = reboot_scope([svc], on)
    assert r.to_dict()["reboot_after_updates"] == "in_scope"
    assert r.reboot_status == "after-updates" and "after pending updates" in render(r)
    # security kernel (jammy): in scope by default
    sec = ServiceReport(service="apt", present=True, findings=[
        _finding("linux-generic", FindingKind.SECURITY_UPDATE)])
    assert reboot_scope([sec], cfg) == {"in_scope": ["linux-generic"], "out_of_scope": []}
    none = RunResult(host="h", generated_at="x", os="y")
    assert none.to_dict()["reboot_after_updates"] is None and none.reboot_status == "no"
