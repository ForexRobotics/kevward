# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#379: one unreadable change-log record must not hide the others; the log
only grows; kevward's version changes leave a line."""

from __future__ import annotations

import json

from kevward import gate_log
from kevward.engine import gate_change_findings
from kevward.model import Severity

T = "2026-12-08T14:35:00+00:00"
POLICY = {"time": T, "client": "124.45.166.182", "key": "console-operate",
          "kind": "policy.apply", "signed": True, "signer": "sha256:" + "a" * 64,
          "serial": 3, "changes": [{"key": "reboot.allow", "old": False, "new": True}]}
WEEK = [
    {"time": "2026-12-03T01:26:00+00:00", "client": "106.73.233.64", "kind": "self.update",
     "old": "0.28.0", "new": "0.29.1"},
    {"time": "2026-12-04T02:00:00+00:00", "client": "124.45.166.182", "kind": "client.exempt",
     "address": "124.45.166.182"},
    POLICY,
    {"time": T, "client": "124.45.166.182", "kind": "reboot.schedule",
     "at": "2026-12-08T17:00:00+00:00"},
]


def test_policy_record_no_longer_hides_the_week():
    titles = [f.title for f in gate_change_findings(WEEK)]
    assert len(titles) == 4
    assert titles[0].startswith("kevward updated 0.28.0 → 0.29.1 via ssh-gate")
    assert titles[2] == ("signed policy serial 3 applied via ssh-gate at "
                         f"{T} (key console-operate) from 124.45.166.182")
    assert titles[3].startswith("reboot scheduled for 2026-12-08T17:00:00+00:00")
    f = gate_change_findings([POLICY])[0]
    assert "reboot.allow: False → True" in f.detail and "sha256:aaaa" in f.detail


def test_a_broken_record_is_listed_not_fatal():
    bad = {"time": T, "kind": "apply.finish", "result": "not a dict", "state": "succeeded",
           "job_id": "j1"}
    fs = gate_change_findings([bad] + WEEK)
    assert len(fs) == 5
    assert fs[0].severity == Severity.LOW and "could not be summarised" in fs[0].title
    assert gate_change_findings(["junk"])[0].title.startswith("ssh-gate change at ?")


def test_pqc_records():
    recs = [{"time": T, "client": "c", "kind": "pqc.install", "old": None, "new": "0.6.0"},
            {"time": T, "client": "c", "kind": "pqc.refresh"},
            {"time": T, "client": "policy", "kind": "pqc.auto_install", "old": "0.6.0",
             "new": "0.7.0"},
            {"time": T, "client": "c", "kind": "pqc.uninstall", "purge": True}]
    t = [f.title for f in gate_change_findings(recs)]
    assert t == [f"PQC Compass none → 0.6.0 installed via ssh-gate at {T} from c",
                 f"PQC Compass 0.6.0 → 0.7.0 installed by the signed policy at {T}",
                 f"PQC Compass removed (results purged) via ssh-gate at {T} from c"]


def test_log_stats_and_shrink(tmp_path):
    p = tmp_path / "c.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in WEEK))
    st = gate_log.stats(p)
    assert st["records"] == 4 and st["first"] == "2026-12-03T01:26:00+00:00"
    prev = {"generated_at": "2026-12-08T22:00:00+00:00", "gate_log": st,
            "kevward_version": "0.31.1"}
    assert gate_log.findings(prev, st, WEEK, "0.31.1") == []
    p.write_text(json.dumps(WEEK[-1]) + "\n")                   # truncated
    fs = gate_log.findings(prev, gate_log.stats(p), [WEEK[-1]], "0.31.1")
    assert fs[0].severity == Severity.MEDIUM
    assert fs[0].title == "ssh-gate change log shrank (4 → 1 records)"
    p.unlink()                                                  # deleted
    assert gate_log.stats(p) == {"records": 0, "bytes": 0, "first": None}
    assert "4 → 0" in gate_log.findings(prev, gate_log.stats(p), [], "0.31.1")[0].title
    # same count but the head replaced: also edited
    edited = dict(st, first="2026-12-05T00:00:00+00:00")
    assert gate_log.findings(prev, edited, WEEK, "0.31.1")[0].severity == Severity.MEDIUM
    # an older report without gate_log: nothing to compare
    assert gate_log.findings({"generated_at": "x"}, st, WEEK, "0.31.1") == []


def test_version_change_without_self_update():
    prev = {"generated_at": "x", "kevward_version": "0.30.0"}
    fs = gate_log.findings(prev, {"records": 0}, [], "0.31.1")
    assert fs[0].title == "kevward updated 0.30.0 → 0.31.1 (not via ssh-gate)"
    rec = {"kind": "self.update", "old": "0.30.0", "new": "0.31.1"}
    assert gate_log.findings(prev, {"records": 0}, [rec], "0.31.1") == []


def test_ja_wording_matches_table():
    from kevward.reporting.i18n import JA

    assert JA[" · {n} n/a by host config"] == " · 対象外（設定） {n}"
    assert JA[" · {n} n/a for this release"] == " · 対象外（リリース） {n}"
    assert JA["n/a (config)"] == "対象外（設定）" and JA["n/a (release)"] == "対象外（リリース）"
    assert not any("設定により対象外" in v or "このリリースは対象外" in v for v in JA.values())
