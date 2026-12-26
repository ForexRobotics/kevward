# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#464: end of OS security support; upgrade-check --after."""

import json
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from kevward import gate_upgrade as gu
from kevward import os_support as o
from kevward import upgrade_check as uc
from kevward.os_support import status as real_status  # before conftest stubs it

JAMMY = {"id": "ubuntu", "codename": "jammy", "version": "22.04", "name": "Ubuntu 22.04 LTS"}


@pytest.mark.parametrize("today, sev", [
    (date(2026, 11, 1), None),                 # 212 days
    (date(2026, 12, 26), "LOW"),               # 157
    (date(2027, 3, 15), "MEDIUM"),             # 78
    (date(2027, 5, 20), "HIGH"),               # 12
    (date(2027, 7, 1), "HIGH"),                # ended
])
def test_ubuntu_schedule(tmp_path, today, sev):
    st = real_status(JAMMY, today=today, root=str(tmp_path))      # no CSV: builtin copy
    assert st["source"] == "builtin" and st["end"] == "2027-06-01"
    fs = o.findings(st)
    assert (fs[0].severity.name if fs else None) == sev
    if fs:
        assert fs[0].ident == "os:eol:ubuntu:jammy"
        assert "Ubuntu Pro for ESM security updates until 2032-04-21" in fs[0].detail
    if today == date(2027, 7, 1):
        assert "ended 30 day(s) ago" in fs[0].title


def test_esm_moves_the_end(tmp_path):
    st = real_status(JAMMY, today=date(2027, 7, 1), root=str(tmp_path), esm=True)
    assert st["covered_by"] == "esm" and st["end"] == "2032-04-21"
    assert o.findings(st) == []


def test_reads_distro_info_csv(tmp_path):
    p = tmp_path / "usr/share/distro-info"
    p.mkdir(parents=True)
    (p / "ubuntu.csv").write_text(
        "version,codename,series,created,release,eol,eol-server,eol-esm\n"
        "22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,2027-05-01,2027-05-01,"
        "2032-05-01\n")
    st = real_status(JAMMY, today=date(2026, 12, 26), root=str(tmp_path))
    assert st["source"] == "distro-info" and st["end"] == "2027-05-01"


def test_debian_lts(tmp_path):
    st = real_status({"id": "debian", "codename": "bookworm", "name": "Debian 12"},
                  today=date(2028, 3, 1), root=str(tmp_path))
    assert st["covered_by"] == "lts" and st["end"] == "2028-06-30"
    assert o.findings(st)[0].title.startswith("Debian 12: Debian LTS support ends in")


def test_unknown_release_and_other_os(tmp_path):
    assert real_status({"id": "ubuntu", "codename": "zesty"}, root=str(tmp_path))["known"] is \
        False
    assert real_status({"id": "fedora", "codename": "x"}) is None


def test_pro_esm():
    out = json.dumps({"attached": True, "services": [{"name": "esm-infra",
                                                      "status": "enabled"}]})
    assert o.pro_esm(lambda a, timeout=None: SimpleNamespace(out=out, rc=0))
    assert not o.pro_esm(lambda a, timeout=None: SimpleNamespace(out="", rc=127))


# --- upgrade-check --after ------------------------------------------------------------

def after_env(tmp_path, version, running, failed="", disabled=False):
    r = tmp_path / "root"
    (r / "etc/apt/sources.list.d").mkdir(parents=True, exist_ok=True)
    (r / "etc/os-release").write_text(f'ID=ubuntu\nVERSION_ID="{version}"\n'
                                      "VERSION_CODENAME=noble\n")
    if disabled:
        (r / "etc/apt/sources.list.d/ondrej.list").write_text(
            "# deb https://ppa x jammy main # disabled on upgrade to noble\n")

    def runner(argv, timeout=None):
        if "--failed" in argv:
            return SimpleNamespace(rc=0, out=failed, err="")
        return SimpleNamespace(rc=0, out="".join(f"{u} loaded active running x\n"
                                                 for u in running), err="")

    return uc.Env(root=str(r), runner=runner, state_dir=tmp_path / "state",
                  now=datetime(2026, 12, 27, tzinfo=timezone.utc))


def test_after_compares_with_baseline(tmp_path):
    base = {"generated": "2026-12-26T00:00:00+00:00", "host": {"version": "22.04"},
            "items": [{"id": "services", "details": ["nginx.service", "php8.1-fpm.service",
                                                     "postgresql@14-main.service"]}]}
    uc.save(base, tmp_path / "state")
    assert (tmp_path / "state/baseline-22.04.json").exists()
    env = after_env(tmp_path, "24.04", ["nginx.service", "postgresql@16-main.service"],
                    failed="php8.3-fpm.service loaded failed failed x\n", disabled=True)
    res = uc.after(env=env)
    it = {i["id"]: i for i in res["items"]}
    assert it["after.version"]["code"] == "upgraded"
    assert it["after.services"]["details"] == ["php8.1-fpm.service"]   # postgresql@ renamed
    assert it["after.failed"]["details"] == ["php8.3-fpm.service"]
    assert it["after.repos"]["details"] == ["/etc/apt/sources.list.d/ondrej.list"]
    assert res["mode"] == "after" and res["items"][0]["status"] == "action"
    uc.save(res, tmp_path / "state")
    assert gu.op_check({"mode": "after"}, state_dir=tmp_path / "state")["content"]["mode"] \
        == "after"


def test_after_without_baseline(tmp_path):
    res = uc.after(env=after_env(tmp_path, "24.04", []))
    assert res["items"][0]["code"] in ("no_baseline", "no_failed_units")
    assert any(i["code"] == "no_baseline" for i in res["items"])


def test_refresh_after_flag(tmp_path):
    calls = []
    cfg = SimpleNamespace(ssh_gate=SimpleNamespace(report_refresh_min_interval_s=1))
    gu.op_refresh(cfg, {"mode": "after"}, changes_file=Path(tmp_path / "c.jsonl"),
                  client="x", now=datetime(2026, 12, 27, tzinfo=timezone.utc),
                  runner=lambda a, timeout=None: calls.append(a) or SimpleNamespace(
                      rc=0, out="", err=""))
    assert calls[0][-1] == "--after"
