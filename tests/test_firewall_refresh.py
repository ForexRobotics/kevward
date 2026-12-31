# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""2026-12-05: the evidence blocklist expired all at once 14 days after a
reboot and nothing refilled it. TTL refresh, daily top-up, and a warning."""

from __future__ import annotations

import pytest

from kevward import firewall as fw
from kevward.model import Severity
from kevward.util import Cmd

# these tests call the real top_up (with its parts stubbed below)
pytestmark = pytest.mark.host_state


def test_refresh_script_is_one_transaction():
    s = fw.refresh_script(["198.51.100.7", "2001:db8::9", "203.0.113.5"], 1209600)
    assert s == (
        "delete element inet kevward blocklist4 { 198.51.100.7, 203.0.113.5 }\n"
        "add element inet kevward blocklist4 { 198.51.100.7 timeout 1209600s, "
        "203.0.113.5 timeout 1209600s }\n"
        "delete element inet kevward blocklist6 { 2001:db8::9 }\n"
        "add element inet kevward blocklist6 { 2001:db8::9 timeout 1209600s }\n")
    assert fw.refresh_script([], 60) == ""


def test_refresh_elements_uses_nft_f(monkeypatch):
    calls = []
    monkeypatch.setattr(fw, "_nft", lambda args, input_=None: calls.append((args, input_))
                        or Cmd(0, "", ""))
    assert fw.refresh_elements(["198.51.100.7"], 60) == (1, [])
    assert calls[0][0] == ["-f", "-"] and "delete element" in calls[0][1]
    monkeypatch.setattr(fw, "_nft", lambda args, input_=None: Cmd(1, "", "No such file"))
    assert fw.refresh_elements(["198.51.100.7"], 60) == (0, ["No such file"])


def _plan(to_add, present, covered=None):
    return {"to_add": [fw.Candidate(ip, "fail2ban", 100) for ip in to_add],
            "already_present": present, "cidr_covered": covered or {}}


@pytest.fixture
def host(monkeypatch):
    st = {"nft": True, "root": True, "in_use": True, "table": True, "calls": []}
    monkeypatch.setattr(fw, "nft_available", lambda: st["nft"])
    monkeypatch.setattr(fw, "is_root", lambda: st["root"])
    monkeypatch.setattr(fw, "in_use", lambda *a: st["in_use"])
    monkeypatch.setattr(fw, "_nft", lambda args, input_=None: Cmd(0 if st["table"] else 1,
                                                                   "", ""))
    monkeypatch.setattr(fw, "add_elements",
                        lambda ips, ttl: st["calls"].append(("add", ips, ttl)) or (len(ips), []))
    monkeypatch.setattr(fw, "refresh_elements",
                        lambda ips, ttl: st["calls"].append(("refresh", ips, ttl))
                        or (len(ips), []))
    monkeypatch.setattr(fw, "persist_ruleset",
                        lambda: st["calls"].append(("persist",)) or (True, "ok"))
    return st


def test_top_up_adds_refreshes_and_saves(host, monkeypatch):
    monkeypatch.setattr(fw, "_plan_data", lambda m, a, b, *r: _plan(
        ["203.0.113.5"], ["198.51.100.7", "198.51.100.8"], {"198.51.100.8": "198.51.100.0/24"}))
    res = fw.top_up(ttl_days=14, min_sshd=20, extra_allow=[], block=[], persist=True,
                    gateways=[])
    assert res == {"added": 1, "refreshed": 1, "persisted": True, "repeat": 0, "errors": []}
    assert host["calls"] == [("add", ["203.0.113.5"], 1209600),
                             ("refresh", ["198.51.100.7"], 1209600), ("persist",)]


@pytest.mark.parametrize("key", ["nft", "root", "in_use", "table"])
def test_top_up_only_where_the_blocklist_is_used(host, monkeypatch, key):
    host[key] = False
    monkeypatch.setattr(fw, "_plan_data", lambda *a: pytest.fail("must not plan"))
    assert fw.top_up(ttl_days=14, min_sshd=20, extra_allow=[], block=[], persist=True,
                     gateways=[]) is None


def test_top_up_never_raises(host, monkeypatch):
    def boom(*a):
        raise RuntimeError("fail2ban-client exploded")
    monkeypatch.setattr(fw, "_plan_data", boom)
    res = fw.top_up(ttl_days=14, min_sshd=20, extra_allow=[], block=[], persist=True,
                    gateways=[])
    assert res["added"] == 0 and "exploded" in res["errors"][0]


def S(n4, n6=0):
    return {"blocklist4": n4, "blocklist6": n6, "blockcidr4": 3}


@pytest.mark.parametrize("prev,cur,banned,title", [
    (S(56), S(0), 0, "kevward evidence blocklist emptied (was 56)"),
    (S(80, 22), S(40), 0, "kevward evidence blocklist dropped from 102 to 40"),
    (None, S(0), 19, "kevward evidence blocklist is empty although fail2ban has 19 IP(s) banned"),
    (S(5), S(0), 0, None),                 # too small to judge
    (S(60), S(45), 0, None),               # normal churn
    (S(0), S(0), 0, None),                 # never had any, nothing banned
])
def test_evidence_drop_findings(prev, cur, banned, title):
    fs = fw.evidence_drop_findings(prev, cur, banned, True)
    assert [f.title for f in fs] == ([title] if title else [])
    assert all(f.severity == Severity.MEDIUM and f.service == "firewall" for f in fs)


def test_no_warning_when_firewall_not_used():
    assert fw.evidence_drop_findings(S(56), S(0), 19, False) == []
    assert fw.evidence_drop_findings(S(56), {}, 19, True) == []


def test_apply_refreshes_present_ips(monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(fw, "_plan_data", lambda m, a, b, *r: _plan(
        ["203.0.113.5"], ["198.51.100.7"]) | {
        "nft_available": True, "root": True, "candidates": 2, "selected": [],
        "allowlisted_skipped": [], "block_cidrs": []})
    monkeypatch.setattr(fw, "ensure_table", lambda: (True, "ok"))
    monkeypatch.setattr(fw, "apply_allowset", lambda c: (0, []))
    monkeypatch.setattr(fw, "apply_blockset", lambda c: (0, []))
    monkeypatch.setattr(fw, "add_elements", lambda ips, ttl: (len(ips), []))
    monkeypatch.setattr(fw, "refresh_elements",
                        lambda ips, ttl: calls.append(ips) or (len(ips), []))
    monkeypatch.setattr(fw, "prune_covered", lambda c: (0, []))
    monkeypatch.setattr(fw, "current_block_cidrs", lambda: [])
    monkeypatch.setattr(fw, "mark_in_use", lambda **k: None)
    monkeypatch.setattr(fw, "persist_ruleset", lambda: (True, "enabled"))
    monkeypatch.setattr(fw, "session_admin_ips", lambda: set())
    rc = fw.run_cli("apply", ttl_days=14, min_sshd=20, extra_allow=[], yes=True,
                    use_json=False, gateways=[])
    out = capsys.readouterr().out
    assert rc == 0 and calls == [["198.51.100.7"]]
    assert "refreshed the TTL of 1 IP(s) still backed by evidence." in out
