# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#404: findings re-keyed by an upgrade are not "new"; stable identities for
ssh-gate lines; a sudden fall in sshd failures is mentioned."""

from kevward import engine
from kevward import gate_sources as gs
from kevward.engine import RunResult
from kevward.model import Finding, FindingKind, Severity
from kevward.reporting import changes as C
from kevward.reporting.html import render

OLD = "packages applied via ssh-gate (job 20261212T062112Z-8c5747) at t from c"


def _prev(version, *titles):
    return {"kevward_version": version, "generated_at": "2026-12-18T22:00:00+00:00",
            "services": [{"service": "kevward", "present": True, "findings": [
                {"service": "kevward", "kind": "config", "severity": "info", "title": t}
                for t in titles]}]}


def _f(title, **kw):
    return Finding(service="kevward", kind=FindingKind.CONFIG, severity=Severity.INFO,
                   title=title, **kw)


def test_reworded_title_after_upgrade_is_rekeyed_not_new():
    cur = [_f(OLD + ": rsync 3.2.8, vim (+12 more)"), _f("kevward setup changed 2 item(s)")]
    s = C.diff_findings(_prev("0.32.2", OLD), cur, plugins=set(), version="0.33.0")
    assert s["rekeyed"] == 1 and s["new"] == 1 and s["resolved"] == 0
    assert cur[0].change is None and cur[1].change == "new"


def test_same_version_reword_stays_new():
    cur = [_f(OLD + ": rsync")]
    s = C.diff_findings(_prev("0.33.0", OLD), cur, plugins=set(), version="0.33.0")
    assert s["rekeyed"] == 0 and s["new"] == 1 and s["resolved"] == 1


def test_short_or_different_titles_are_not_paired():
    cur = [_f("kevward updated x")]
    s = C.diff_findings(_prev("0.32.2", "kevward"), cur, plugins=set(), version="0.33.0")
    assert s["rekeyed"] == 0 and s["new"] == 1


def test_ident_wins_over_title():
    a = _f("NEW source: a via ssh-gate from 1.2.3.4", ident="gate-source:new:1.2.3.4")
    prev = {"kevward_version": "0.35.0", "services": [{"service": "kevward", "findings": [
        {**a.to_dict(), "title": "totally different wording"}]}]}
    s = C.diff_findings(prev, [a], plugins=set(), version="0.35.0")
    assert s["new"] == 0 and s["resolved"] == 0


def test_gate_findings_carry_idents():
    rec = {"time": "t", "client": "c", "kind": "apply.finish", "job_id": "J1",
           "state": "succeeded", "result": {"installed": ["a"]}}
    assert engine.gate_change_findings([rec])[0].ident == "gate:apply.finish:J1"
    from datetime import datetime, timezone
    now = datetime(2026, 12, 16, tzinfo=timezone.utc)
    fs = gs.new_source_findings([{"time": "2026-12-15T02:01:00+00:00", "client": "9.9.9.9",
                                  "kind": "apply.start"}], now, lambda a: False)
    assert fs[0].ident == "gate-source:new:9.9.9.9"


def test_rekeyed_in_header():
    r = RunResult(host="h", generated_at="2026-12-19T22:00:00+00:00", os="Linux")
    r.changes = {"previous_kevward_version": "0.32.2", "new_check": 0, "new": 0,
                 "escalated": 0, "resolved": 1, "rekeyed": 5}
    from kevward import __version__
    assert f"5 re-keyed after upgrade 0.32.2 → {__version__}" in render(r)
    assert "5 件は更新 0.32.2" in render(r, "ja")


def _att(cur, before, n7, mtime="2026-12-19T07:29:00+09:00"):
    return {"logwatch": {"ssh_attempts_24h": cur, "ssh_attempts_7d": n7,
                         "auth_log_mtime": mtime},
            "previous": {"ssh_failed_24h": before}}


def test_drop_both_bases():
    fs = engine.ssh_drop_findings(_att(16, 84, 749))
    assert len(fs) == 1 and fs[0].severity == Severity.INFO
    assert fs[0].title == ("sshd failed logins dropped to 16 in the last 24 h (previous "
                           "report: 84, -81%; 7-day average: 107/day) — check that auth "
                           "logging still works")
    assert "auth log last written 2026-12-19 07:29" in fs[0].detail


def test_no_drop_when_one_base_is_low_or_small():
    assert engine.ssh_drop_findings(_att(16, 84, 140)) == []     # week average 20
    assert engine.ssh_drop_findings(_att(30, 70, 700)) == []     # 40 fewer only
    assert engine.ssh_drop_findings(_att(40, 100, 1000)) == []   # not a third
    assert engine.ssh_drop_findings({"logwatch": {}}) == []
