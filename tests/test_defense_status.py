# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#353: defense.status, the blocklist's expiry, fail2ban's jail settings."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from kevward import firewall as fw
from kevward import ssh_gate as g
from kevward.integrations import fail2ban as fb
from kevward.util import Cmd

LISTING = """table inet kevward {
\tset blocklist4 {
\t\ttype ipv4_addr
\t\tflags timeout
\t\telements = { 23.132.164.184 timeout 14d expires 13d23h59m2s,
\t\t\t     78.128.112.74 timeout 14d expires 6d1h,
\t\t\t     1.15.231.179 timeout 14d expires 20h3m500ms }
\t}
}
"""
NOW = int(datetime(2026, 12, 6, tzinfo=timezone.utc).timestamp())


def test_parse_expires_and_summary():
    left = fw.parse_expires(LISTING)
    assert left == [13 * 86400 + 23 * 3600 + 59 * 60 + 2, 6 * 86400 + 3600, 20 * 3600 + 180]
    s = fw.expiry_summary(left, NOW)
    assert s == {"entries": 3, "earliest": "2026-12-06T20:03:00+00:00",
                 "within_1d": 1, "within_7d": 2, "repeat_entries": 0}
    assert fw.expiry_summary([], NOW) == {"entries": 0, "earliest": None,
                                          "within_1d": 0, "within_7d": 0,
                                          "repeat_entries": 0}


def test_jail_settings(monkeypatch):
    vals = {"bantime": "600\n", "findtime": "600\n", "maxretry": "5\n"}
    monkeypatch.setattr(fb, "have", lambda c: True)
    monkeypatch.setattr(fb, "is_root", lambda: True)
    monkeypatch.setattr(fb, "run", lambda argv, timeout=10: Cmd(0, vals[argv[-1]], ""))
    assert fb.jail_settings() == {"bantime": 600, "findtime": 600, "maxretry": 5}
    monkeypatch.setattr(fb, "is_root", lambda: False)
    assert fb.jail_settings() == {}


ATT = {"firewall_state": {"table": True, "unit": "enabled", "in_use": True},
       "firewall_sizes": {"blocklist4": 64, "blocklist6": 0, "blockcidr4": 3},
       "firewall_expiry": {"entries": 64, "earliest": "2026-12-20T07:30:00+00:00",
                           "within_1d": 0, "within_7d": 0},
       "firewall": {"blocklist4": [2265, 135900]},
       "firewall_since": "2026-11-20T14:40:50+00:00",
       "firewall_saved_at": "2026-12-06T07:31:00+00:00",
       "firewall_refresh": {"added": 0, "refreshed": 64, "persisted": True, "errors": []},
       "fail2ban": {"available": True, "live_total": 3,
                    "live_by_jail": {"sshd": ["a", "b", "c"]},
                    "sshd": {"total_failed": 62, "total_banned": 20, "bantime": 600}}}


def test_defense_view():
    v = g.defense_view(ATT)
    assert v["firewall"]["sizes"]["blocklist4"] == 64
    assert v["firewall"]["expiry"]["earliest"].startswith("2026-12-20")
    assert v["firewall"]["refresh"]["refreshed"] == 64
    assert v["fail2ban"] == {"available": True, "banned_now": 3,
                             "banned_by_jail": {"sshd": 3},
                             "sshd": {"total_failed": 62, "total_banned": 20, "bantime": 600}}


@pytest.fixture
def env(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'report_dir = "{tmp_path}/rep"\n[ssh_gate]\nenabled = true\n')
    (tmp_path / "rep").mkdir()
    return cfg, tmp_path / "rep"


def call(cfg, req, role="read", live=None):
    opts = {"defense": {"live": live}} if live else None
    return g.handle(json.dumps(req).encode(), role, path=cfg, changes_file=cfg.parent / "c",
                    op_opts=opts)


def test_from_report_read_role(env):
    cfg, rep = env
    assert call(cfg, {"op": "defense.status"})["code"] == "not_found"
    (rep / "report.json").write_text(json.dumps({"generated_at": "2026-12-06T07:30:00+00:00",
                                                 "attackers": ATT}))
    d = call(cfg, {"op": "defense.status"})["data"]
    assert d["source"] == "report" and d["generated_at"] == "2026-12-06T07:30:00+00:00"
    assert d["fail2ban"]["banned_now"] == 3


def test_live_needs_operate(env):
    cfg, _ = env
    r = call(cfg, {"op": "defense.status", "args": {"live": True}})
    assert r["code"] == "forbidden"
    d = call(cfg, {"op": "defense.status", "args": {"live": True}}, role="operate",
             live=lambda: ATT)["data"]
    assert d["source"] == "live" and d["firewall"]["sizes"]["blocklist4"] == 64


def test_listed_in_capabilities(env):
    cfg, _ = env
    caps = call(cfg, {"op": "gate.capabilities"})["data"]
    assert "defense.status" in caps["products"]["kevward"]["ops"]
