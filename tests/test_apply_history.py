# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#410: apply_history in report.json — every update run with real versions."""

import json
from datetime import datetime, timedelta, timezone

from kevward import apply_history as ah
from kevward.apply_history import host_history as real_host_history  # conftest stubs it
from kevward.apply_history import record_run as real_record_run
from kevward.gate_apply import write_job

LOCAL = datetime(2026, 12, 20, 3, 10).astimezone().tzinfo

HISTORY = """
Start-Date: 2026-12-20  03:10:05
Commandline: apt-get install -y --only-upgrade openssh-server linux-image-generic
Upgrade: openssh-server:amd64 (1:9.6p1-3ubuntu13.5, 1:9.6p1-3ubuntu13.8), \
linux-image-generic:amd64 (6.8.0-49.49, 6.8.0-51.52)
Install: linux-image-6.8.0-51-generic:amd64 (6.8.0-51.52, automatic)
End-Date: 2026-12-20  03:12:30

Start-Date: 2026-12-19  06:25:11
Commandline: /usr/bin/unattended-upgrade
Upgrade: libssl3t64:amd64 (3.0.13-0ubuntu3.5, 3.0.13-0ubuntu3.6)
End-Date: 2026-12-19  06:25:20

Start-Date: 2026-12-18  10:00:00
Commandline: apt install htop
Requested-By: ktakahashi (1000)
Install: htop:amd64 (3.3.0-4build1)
End-Date: 2026-12-18  10:00:05

Start-Date: 2026-12-17  10:00:00
Commandline: apt remove foo
Remove: foo:amd64 (1.0)
End-Date: 2026-12-17  10:00:05
"""


def _local(*a):
    return datetime(*a, tzinfo=LOCAL)


def test_parse_apt_history():
    es = ah.parse_apt_history(HISTORY)
    assert len(es) == 4
    e = es[0]
    assert e["start"] == _local(2026, 12, 20, 3, 10, 5)
    assert e["items"] == [
        {"package": "openssh-server", "from": "1:9.6p1-3ubuntu13.5", "to": "1:9.6p1-3ubuntu13.8"},
        {"package": "linux-image-generic", "from": "6.8.0-49.49", "to": "6.8.0-51.52"},
        {"package": "linux-image-6.8.0-51-generic", "from": None, "to": "6.8.0-51.52"}]
    assert es[3]["items"] == []


def _job_run():
    a = _local(2026, 12, 20, 3, 10, 0)
    return {"id": "20261219T181000Z-abc123", "job_id": "20261219T181000Z-abc123",
            "started": a.isoformat(), "finished": (a + timedelta(minutes=3)).isoformat(),
            "source": "job", "state": "succeeded",
            "planned": {"openssh-server": {"service": "openssh", "kind": "security",
                                           "origin": "Ubuntu:24.04/noble-security"},
                        "linux-image-generic": {"service": "apt", "kind": "security"}},
            "failed": [], "reboot_required": True, "reboot": {"at": "2026-12-20T18:00:00Z"}}


def test_build_attributes_and_sources():
    now = datetime(2026, 12, 21, tzinfo=timezone.utc)
    h = ah.build([_job_run()], ah.parse_apt_history(HISTORY), now)
    assert [r["source"] for r in h] == ["job", "unattended-upgrades", "apt"]
    job = h[0]
    assert job["job_id"] == "20261219T181000Z-abc123" and job["reboot_required"] is True
    assert job["items"][0] == {"package": "openssh-server", "service": "openssh",
                               "from": "1:9.6p1-3ubuntu13.5", "to": "1:9.6p1-3ubuntu13.8",
                               "ok": True, "kind": "security",
                               "origin": "Ubuntu:24.04/noble-security"}
    assert [i["service"] for i in job["items"]] == ["openssh", "kernel", "kernel"]
    uu = h[1]
    assert uu["state"] == "succeeded" and uu["items"][0]["to"] == "3.0.13-0ubuntu3.6"
    assert "kind" not in uu["items"][0]
    assert h[2]["items"][0]["package"] == "htop" and "requested_by" not in h[2]
    assert json.dumps(h)          # JSON-serialisable


def test_window_limit_and_refused():
    now = datetime(2026, 12, 21, tzinfo=timezone.utc)
    refused = {"id": "x-systemd", "started": "2026-12-20T20:00:00+00:00",
               "finished": "2026-12-20T20:00:01+00:00", "source": "systemd",
               "state": "refused", "error": "truthgate lockdown"}
    h = ah.build([refused], [], now)
    assert h[0]["state"] == "refused" and h[0]["items"] == [] and h[0]["error"]
    assert ah.build([], ah.parse_apt_history(HISTORY), now + timedelta(days=40)) == []
    many = [dict(refused, id=f"r{i}", started=f"2026-12-20T{i % 24:02d}:00:00+00:00")
            for i in range(80)]
    assert len(ah.build(many, [], now)) == 50


def test_failed_packages_are_not_ok():
    run = _job_run()
    run["state"] = "failed"
    run["failed"] = [{"service": "apt", "packages": ["linux-image-generic"], "error": "x"}]
    h = ah.build([run], ah.parse_apt_history(HISTORY), datetime(2026, 12, 21, tzinfo=timezone.utc))
    assert {i["package"]: i["ok"] for i in h[0]["items"]}["linux-image-generic"] is False


def test_service_of():
    assert ah.service_of("linux-image-6.8.0-51-generic") == "kernel"
    assert ah.service_of("linux-generic") == "kernel"
    assert ah.service_of("nginx", "nginx") == "nginx"
    assert ah.service_of("libfoo") == "apt"


def test_record_run_and_host_history(tmp_path):
    runs = tmp_path / "apply-runs.jsonl"
    a = _local(2026, 12, 20, 3, 10, 0)
    real_record_run(a, a + timedelta(minutes=3), "systemd", "succeeded",
                    planned={"openssh-server": {"service": "openssh", "kind": "security"}},
                    path=runs)
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    write_job(jobs, {"job_id": "20261218T000000Z-aaaaaa", "kind": "apply",
                     "state": "failed", "started": "2026-12-18T00:00:00+00:00",
                     "finished": "2026-12-18T00:00:02+00:00", "exit_code": 5,
                     "error": "lockdown; nothing was installed", "result": None})
    apt = tmp_path / "history.log"
    apt.write_text(HISTORY)
    h = real_host_history(now=datetime(2026, 12, 21, tzinfo=timezone.utc), jobs_dir=jobs,
                          runs_file=runs, apt_path=str(apt))
    srcs = {r["source"]: r for r in h}
    assert srcs["systemd"]["items"][0]["service"] == "openssh"
    assert srcs["job"]["state"] == "refused"
    assert real_host_history(jobs_dir=tmp_path / "none", runs_file=tmp_path / "none",
                             apt_path=str(tmp_path / "none")) == []
    assert ah.running_kernel()
