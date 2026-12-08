# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#375: a fail2ban sshd jail that matches few of sshd's failures;
#376: reboots since the previous report, and who scheduled them."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from kevward import boot
from kevward.integrations import fail2ban as fb
from kevward.integrations.logwatch import summarize_failures
from kevward.model import Severity

# --- #375 -----------------------------------------------------------------------

JM = ["_SYSTEMD_UNIT=sshd.service + _COMM=sshd"]


def test_client_list_parses_fail2ban_client_output():
    out = "Current monitored log file(s):\n|- /var/log/auth.log\n`- /var/log/secure\n"
    assert fb._client_list(out) == ["/var/log/auth.log", "/var/log/secure"]
    assert fb._client_list("Current journal match filter:\n`- " + JM[0] + "\n") == JM


def test_coverage_medium_with_ubuntu_unit_hint():
    sshd = {"total_failed": 51, "started_at": "2026-12-07T02:00:00+09:00", "journalmatch": JM}
    f = fb.jail_findings(sshd, 1429, since_start=1700,
                         unit_exists=lambda u: u == "ssh.service")
    assert len(f) == 1 and f[0].severity == Severity.MEDIUM
    assert f[0].title == "fail2ban sshd jail is not matching most sshd failures"
    assert "1700" in f[0].detail and "51 (3.0%)" in f[0].detail
    assert "systemd journal (_SYSTEMD_UNIT=sshd.service" in f[0].detail
    assert "ssh.service (Ubuntu/Debian)" in f[0].detail


def test_coverage_quiet_when_matching_or_too_few():
    ok = {"total_failed": 540, "started_at": "2026-12-07T02:00:00+09:00",
          "logpath": ["/var/log/auth.log"]}
    assert fb.jail_findings(ok, 379, since_start=1200) == []         # 45 %
    few = {"total_failed": 0, "started_at": "2026-12-08T06:59:00+09:00"}
    assert fb.jail_findings(few, 400, since_start=12) == []          # just restarted
    # without fail2ban's start time: #336's rule (zero counted) still applies
    legacy = fb.jail_findings({"total_failed": 0, "logpath": ["/var/log/auth.log"]}, 64)
    assert legacy and legacy[0].severity == Severity.LOW
    assert "log file(s) /var/log/auth.log" in legacy[0].detail


def test_failures_since():
    now = datetime(2026, 12, 8, 7, 0, tzinfo=timezone.utc)
    lines = [
        "2026-12-06T10:00:00+00:00 h sshd[1]: Failed password for root from 198.51.100.1 port 1",
        "2026-12-07T19:00:00+00:00 h sshd[1]: Invalid user a from 203.0.113.9 port 2",
        "2026-12-08T01:00:00+00:00 h sshd[1]: Invalid user b from 203.0.113.9 port 3",
    ]
    since = datetime(2026, 12, 7, 17, 0, tzinfo=timezone.utc)
    assert summarize_failures(lines, now, since)["attempts_since"] == 2
    assert summarize_failures(lines, now)["attempts_since"] is None


# --- #376 -----------------------------------------------------------------------

BOOT = {"at": "2026-12-07T18:00:40+00:00", "boot_id": "b" * 32}
PREV = {"generated_at": "2026-12-07T04:12:00+00:00", "last_boot": {"boot_id": "a" * 32}}


def test_reboot_scheduled_via_ssh_gate():
    recs = [{"time": "2026-12-07T04:13:00+00:00", "client": "106.73.233.64",
             "key": "console-operate", "kind": "reboot.schedule",
             "at": "2026-12-07T18:00:00+00:00"},
            {"time": "2026-12-01T00:00:00+00:00", "kind": "reboot.schedule",
             "at": "2026-12-01T18:00:00+00:00"}]
    lb = boot.last_boot(PREV, BOOT, recs)
    assert lb["rebooted_since_previous"] and lb["via"] == "reboot.schedule"
    assert lb["client"] == "106.73.233.64" and lb["scheduled_for"] == "2026-12-07T18:00:00+00:00"
    f = boot.reboot_findings(lb)
    assert f[0].severity == Severity.INFO
    assert f[0].title.startswith("rebooted at 2026-12-07T18:00:40+00:00 (boot id bbbbbbbb)")
    assert "via ssh-gate reboot.schedule" in f[0].title and "106.73.233.64" in f[0].title


def test_reboot_via_apply_and_unattributed():
    recs = [{"time": "2026-12-07T04:09:00+00:00", "client": "106.73.233.64",
             "kind": "apply.start", "reboot": {"mode": "if_required",
                                               "at": "2026-12-07T17:55:00+00:00"}}]
    assert boot.last_boot(PREV, BOOT, recs)["via"] == "apply.start"
    assert boot.last_boot(PREV, BOOT, [])["via"] == "unknown"
    assert boot.last_boot(PREV, BOOT, [], uu=True)["via"] == "unattended-upgrades?"
    assert "not scheduled through kevward" in boot.reboot_findings(
        boot.last_boot(PREV, BOOT, []))[0].title


def test_no_reboot_and_first_report():
    same = {"generated_at": "2026-12-08T07:00:00+00:00", "last_boot": {"boot_id": "b" * 32}}
    lb = boot.last_boot(same, BOOT, [])
    assert lb["rebooted_since_previous"] is False and boot.reboot_findings(lb) == []
    # previous report without a boot id: compare times
    assert boot.last_boot({"generated_at": "2026-12-07T04:12:00+00:00"}, BOOT, [])[
        "rebooted_since_previous"] is True
    assert boot.last_boot({"generated_at": "2026-12-08T07:00:00+00:00"}, BOOT, [])[
        "rebooted_since_previous"] is False
    assert boot.last_boot(None, BOOT, [])["rebooted_since_previous"] is False


def test_boot_info_and_uu(tmp_path):
    (tmp_path / "sys/kernel/random").mkdir(parents=True)
    (tmp_path / "stat").write_text("cpu 1 2 3\nbtime 1796666440\n")
    (tmp_path / "sys/kernel/random/boot_id").write_text("abc\n")
    assert boot.boot_info(tmp_path) == {"at": "2026-12-07T18:00:40+00:00", "boot_id": "abc"}
    conf = tmp_path / "apt"
    conf.mkdir()
    (conf / "50unattended-upgrades").write_text(
        '//Unattended-Upgrade::Automatic-Reboot "true";\n')
    assert boot.uu_auto_reboot(conf) is False
    (conf / "52local").write_text('Unattended-Upgrade::Automatic-Reboot "true";\n')
    assert boot.uu_auto_reboot(conf) is True
    assert json.dumps(boot.last_boot(None, {}, []))     # serialisable
