# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Repeat offenders get a longer TTL; no top-50 cap on the refill (#470)."""

from __future__ import annotations

from collections import Counter

from kevward import firewall as fw


def _gather(bans, live=None, lw=None, n=3):
    return {c.ip: c for c in fw.gather_candidates(
        20, n, fb={"live_by_jail": live or {}}, bans=Counter(bans),
        lw=lw or {"ssh_failed_logins": []})}


def test_every_banned_ip_qualifies_not_just_top_50():
    bans = {f"203.0.113.{i}": 1 for i in range(1, 120)}
    c = _gather(bans)
    assert len(c) == 119 and not any(x.repeat for x in c.values())


def test_repeat_by_count_and_recidive():
    c = _gather({"198.51.100.1": 3, "198.51.100.2": 2, "198.51.100.3": 1},
                live={"recidive": ["198.51.100.3"], "sshd": ["198.51.100.2"]})
    assert c["198.51.100.1"].repeat and "x3" in c["198.51.100.1"].reason
    assert not c["198.51.100.2"].repeat                 # banned now, 2 bans
    assert c["198.51.100.3"].repeat and "recidive" in c["198.51.100.3"].reason
    assert not _gather({"198.51.100.1": 3}, n=5)["198.51.100.1"].repeat


def test_repeat_ttl_is_bounded():
    assert fw.repeat_ttl(90) == 90 and fw.repeat_ttl(10000) == 365
    assert fw.repeat_ttl(0) == 1 and fw.repeat_ttl("x") == 90


LISTING = """table inet kevward {
\tset blocklist4 {
\t\ttype ipv4_addr
\t\tflags timeout
\t\telements = { 192.0.2.1 timeout 14d expires 13d2h, 192.0.2.2 timeout 90d expires 89d,
\t\t\t     192.0.2.3 timeout 90d expires 3d }
\t}
}
"""


def test_parse_elements_and_repeat_entries():
    el = fw.parse_elements(LISTING)
    assert el["192.0.2.1"] == (14 * 86400, 13 * 86400 + 2 * 3600)
    assert el["192.0.2.2"][0] == 90 * 86400
    s = fw.expiry_summary([v[1] for v in el.values()], 0,
                          timeouts=[v[0] for v in el.values()], ttl_s=fw.ttl_seconds(14))
    assert s["repeat_entries"] == 2 and s["within_7d"] == 1


def test_refresh_never_shortens():
    el = fw.parse_elements(LISTING)
    ttl = fw.ttl_seconds(14)
    normal, rep = fw.split_refresh(["192.0.2.1", "192.0.2.2", "192.0.2.3"], {"192.0.2.3"},
                                   el, ttl)
    # .2 has 89 days left and is no longer a repeat offender: left alone
    assert normal == ["192.0.2.1"] and rep == ["192.0.2.3"]


def test_add_and_refresh_routes_ttls(monkeypatch):
    calls = []
    monkeypatch.setattr(fw, "add_elements",
                        lambda ips, t: calls.append(("add", ips, t)) or (len(ips), []))
    monkeypatch.setattr(fw, "refresh_elements",
                        lambda ips, t: calls.append(("ref", ips, t)) or (len(ips), []))
    monkeypatch.setattr(fw, "element_times", lambda: {})
    sel = [fw.Candidate("192.0.2.9", "x", 90, repeat=True),
           fw.Candidate("192.0.2.8", "x", 90),
           fw.Candidate("192.0.2.7", "x", 90, repeat=True)]
    data = {"selected": sel, "to_add": sel[:2], "already_present": ["192.0.2.7"],
            "cidr_covered": {}}
    added, refreshed, errors = fw._add_and_refresh(data, 14, 90)
    assert (added, refreshed, errors) == (2, 1, [])
    d14, d90 = fw.ttl_seconds(14), fw.ttl_seconds(90)
    assert ("add", ["192.0.2.8"], d14) in calls and ("add", ["192.0.2.9"], d90) in calls
    assert ("ref", ["192.0.2.7"], d90) in calls
