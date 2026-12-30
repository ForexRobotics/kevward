# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#325: findings compared with the previous report (new check / new / escalated)."""

from __future__ import annotations

import json

from kevward import cli
from kevward.engine import RunResult
from kevward.model import Finding, FindingKind, ServiceReport, Severity
from kevward.reporting import changes as C
from kevward.reporting import data as D
from kevward.reporting.html import render

PLUGINS = {"apt", "mosquitto", "postfix", "nginx", "sshd"}


def fd(service, kind, sev, title, **kw):
    return {"service": service, "kind": kind, "severity": sev, "title": title, **kw}


def F(service, kind, sev, title, **kw):
    return Finding(service, FindingKind(kind), Severity(sev), title, **kw)


def prev_report(version="0.24.0", services=None, audit=None):
    services = services if services is not None else [
        {"service": "apt", "present": True, "findings": [
            fd("apt", "minor_upgrade", "low", "libsqlite3-0 3.45.1-1ubuntu2.9 -> 2.12",
               source_package="sqlite3", packages=["libsqlite3-0"])]},
        {"service": "nginx", "present": True, "findings": [
            fd("nginx", "config", "medium", "server_tokens on (version leak)")]},
        {"service": "sshd", "present": True, "findings": []},
        {"service": "postfix", "present": False, "findings": []},
    ]
    return {"kevward_version": version, "generated_at": "2026-12-02T00:00:00+00:00",
            "services": services, "audit": audit}


def test_labels():
    cur = [
        # same source package, minor -> security: escalated
        F("apt", "security_update", "high", "libsqlite3-0 3.45.1-1ubuntu2.9 -> 2.12",
          source_package="sqlite3", packages=["libsqlite3-0"]),
        # unchanged
        F("nginx", "config", "medium", "server_tokens on (version leak)"),
        # plugin not in the previous report, version changed: new check
        F("mosquitto", "config", "medium", "Mosquitto listener all interfaces:8883 "
          "allows anonymous clients"),
        # plugin ran before (not present then): the host changed
        F("postfix", "config", "low", "SMTP listening on the network"),
        # engine-added service (not a plugin): never new_check
        F("firewall", "config", "high", "kevward blocklist expected but not loaded"),
    ]
    s = C.diff_findings(prev_report(), cur, plugins=PLUGINS, version="0.25.0")
    assert [f.change for f in cur] == ["escalated", None, "new_check", "new", "new"]
    assert (cur[0].previous_kind, cur[0].previous_severity) == ("minor_upgrade", "low")
    assert s == {"previous_generated_at": "2026-12-02T00:00:00+00:00",
                 "previous_kevward_version": "0.24.0",
                 "new_check": 1, "new": 2, "escalated": 1, "resolved": 0, "rekeyed": 0,
                 "resolved_items": []}


def test_same_version_missing_plugin_is_new_not_new_check():
    cur = [F("mosquitto", "config", "medium", "listener")]
    C.diff_findings(prev_report(version="0.25.0"), cur, plugins=PLUGINS, version="0.25.0")
    assert cur[0].change == "new"


def test_digits_ignored_and_deescalation_unlabelled():
    prev = prev_report(services=[{"service": "nginx", "present": True, "findings": [
        fd("nginx", "config", "high", "3 vhosts without TLS")]}])
    cur = [F("nginx", "config", "low", "5 vhosts without TLS")]
    s = C.diff_findings(prev, cur, plugins=PLUGINS, version="0.25.0")
    assert cur[0].change is None and cur[0].previous_severity is None
    assert s["escalated"] == 0 and s["resolved"] == 0


def test_severity_escalation_same_kind():
    prev = prev_report(services=[{"service": "nginx", "present": True, "findings": [
        fd("nginx", "config", "low", "x")]}])
    cur = [F("nginx", "config", "high", "x")]
    C.diff_findings(prev, cur, plugins=PLUGINS, version="0.25.0")
    assert cur[0].change == "escalated" and cur[0].previous_severity == "low"


def test_resolved_and_no_previous():
    s = C.diff_findings(prev_report(), [], plugins=PLUGINS, version="0.25.0")
    assert s["resolved"] == 2
    cur = [F("nginx", "config", "medium", "x")]
    assert C.diff_findings(None, cur, plugins=PLUGINS, version="0.25.0") is None
    assert cur[0].change is None


def test_audit():
    cur = [F("audit", "config", "high", "hidden PID 4242")]
    # audit did not run last time: no label
    C.diff_findings(prev_report(audit=None), cur, plugins=PLUGINS, version="0.25.0")
    assert cur[0].change is None
    # audit ran with nothing: new
    C.diff_findings(prev_report(audit=[]), cur, plugins=PLUGINS, version="0.25.0")
    assert cur[0].change == "new"
    # audit ran last time but not now: its findings are not "resolved"
    prev = prev_report(audit=[fd("audit", "config", "high", "x")])
    assert C.diff_findings(prev, [], plugins=PLUGINS, version="0.25.0",
                           audit_now=False)["resolved"] == 2
    assert C.diff_findings(prev, [], plugins=PLUGINS, version="0.25.0")["resolved"] == 3


def test_load_previous(tmp_path):
    p = tmp_path / "report.json"
    assert C.load_previous(p) is None
    p.write_text("{broken")
    assert C.load_previous(p) is None
    p.write_text('["not a report"]')
    assert C.load_previous(p) is None
    p.write_text(json.dumps(prev_report()))
    assert C.load_previous(p)["kevward_version"] == "0.24.0"


def _result(findings_by_service):
    r = RunResult(host="h", generated_at="t", os="Linux")
    r.services = [ServiceReport(service=s, present=True, findings=fs)
                  for s, fs in findings_by_service.items()]
    return r


def test_html_and_summary(tmp_path):
    (tmp_path / "report.json").write_text(json.dumps(prev_report()))
    r = _result({
        "apt": [F("apt", "security_update", "high", "libsqlite3-0 3.45.1-1ubuntu2.9 -> 2.12",
                  source_package="sqlite3", packages=["libsqlite3-0"])],
        "mosquitto": [F("mosquitto", "config", "medium", "listener on 8883")],
    })
    C.apply_changes(r, tmp_path / "report.json")
    assert D.summarize(r)["changes"]["escalated"] == 1
    en, ja = render(r), render(r, lang="ja")
    assert "escalated: minor_upgrade → security_update" in en
    assert "data-change='new_check'" in en and "new check (" in en
    assert "格上げ：マイナー更新 → セキュリティ更新" in ja and "新しいチェック（" in ja
    assert "since the previous report (0.24.0): 1 new check(s)" in en
    assert "前回のレポート（0.24.0）から: 新しいチェック 1 件" in ja
    d = r.to_dict()
    f = d["services"][0]["findings"][0]
    assert (f["change"], f["previous_kind"]) == ("escalated", "minor_upgrade")


def test_no_previous_no_badges(tmp_path):
    r = _result({"nginx": [F("nginx", "config", "medium", "x")]})
    assert C.apply_changes(r, tmp_path / "none.json") is None
    assert "data-change" not in render(r) and "since the previous report" not in render(r)
    assert D.summarize(r)["changes"] is None


def test_cli_second_run_labels(tmp_path, monkeypatch):
    cfg = tmp_path / "c.toml"
    cfg.write_text("[update]\ncheck = false\n")
    runs = iter([
        _result({"nginx": [F("nginx", "config", "low", "x")]}),
        _result({"nginx": [F("nginx", "config", "high", "x"),
                           F("nginx", "config", "low", "y")]}),
    ])
    monkeypatch.setattr(cli, "run_engine", lambda *a, **k: next(runs))
    monkeypatch.setattr(cli, "_collect_attackers", lambda *a, **k: {})
    out = tmp_path / "report.html"
    assert cli.main(["report", "-c", str(cfg), "-o", str(out)]) == 0
    first = json.loads((tmp_path / "report.json").read_text())
    assert first["summary"]["changes"] is None
    assert cli.main(["report", "-c", str(cfg), "-o", str(out)]) == 0
    second = json.loads((tmp_path / "report.json").read_text())
    labels = [f["change"] for f in second["services"][0]["findings"]]
    assert labels == ["escalated", "new"]
    assert second["summary"]["changes"]["escalated"] == 1


def test_broken_previous_never_breaks_report(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "diff_findings", lambda *a, **k: 1 / 0)
    r = _result({"nginx": [F("nginx", "config", "low", "x")]})
    (tmp_path / "report.json").write_text(json.dumps(prev_report()))
    assert C.apply_changes(r, tmp_path / "report.json") is None
