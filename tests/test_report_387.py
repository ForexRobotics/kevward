# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#387: the kind's key next to its translation; 'not checked 0' always shown;
a weak fail2ban sshd jail."""

from __future__ import annotations

from kevward.engine import RunResult
from kevward.integrations import fail2ban as fb
from kevward.model import Finding, FindingKind, ServiceReport, Severity
from kevward.reporting.html import render


def _result(**kw):
    r = RunResult(host="h", generated_at="2026-12-13T07:00:00+00:00", os="Ubuntu 24.04")
    r.services = [ServiceReport(service="apt", present=True, findings=[
        Finding("apt", FindingKind.MINOR_UPGRADE, Severity.LOW, "systemd 255.4-1 → 255.4-2")])]
    for k, v in kw.items():
        setattr(r, k, v)
    return r


def test_kind_key_next_to_translation():
    ja = render(_result(), lang="ja")
    assert "マイナー更新 <span class='muted' style='font-size:11px'>minor_upgrade</span>" in ja
    en = render(_result())
    assert "<td class='kind' title='minor_upgrade'>minor_upgrade</td>" in en   # no repeat


def test_not_checked_always_shown():
    trends = {"kev_count": 1826, "match_count": 34, "applicable_count": 0, "fixed_count": 12,
              "unchecked_count": 0, "items": [], "version_aware": True}
    en = render(_result(attackers={'trends': trends}))
    assert " · 0 not checked" in en
    assert " · 未確認 0" in render(_result(attackers={'trends': trends}), lang="ja")
    trends["unchecked_count"] = 3
    out = render(_result(attackers={"trends": trends}))
    assert "<b style='color:#b8860b'>3</b> not checked" in out


def test_weak_jail():
    weak = fb.weak_jail_findings({"bantime": 600, "findtime": 600, "maxretry": 5})
    assert len(weak) == 1 and weak[0].severity == Severity.LOW
    assert weak[0].title == "fail2ban sshd jail weaker than recommended (bantime 10 min)"
    assert "Now: bantime 10 min, findtime 10 min, maxretry 5" in weak[0].detail
    assert "jail.local" in weak[0].detail
    assert fb.weak_jail_findings({"bantime": 3600, "findtime": 86400, "maxretry": 3}) == []
    assert fb.weak_jail_findings({"bantime": -1, "findtime": 600, "maxretry": 3}) == []
    t = fb.weak_jail_findings({"bantime": 7200, "findtime": 600, "maxretry": 10})[0].title
    assert t.endswith("(maxretry 10)")
    assert fb.weak_jail_findings({"total_failed": 3}) == []          # settings unreadable
    assert fb.weak_jail_findings(None) == []


def test_possible_always_shown():
    """#452: the legend explains 'possible'; the count is there even when 0."""
    trends = {"kev_count": 1867, "match_count": 49, "applicable_count": 0, "fixed_count": 20,
              "unchecked_count": 0, "items": [], "version_aware": True}
    assert " · 0 possible · 20 already fixed" in render(_result(attackers={"trends": trends}))
    ja = render(_result(attackers={"trends": trends}), lang="ja")
    assert "該当 <b>0</b> · 可能性あり 0 · 修正済み 20" in ja
    trends["possible_count"] = 2
    assert " · 2 possible" in render(_result(attackers={"trends": trends}))
