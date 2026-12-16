# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#393: what a NEW source is; a day-over-day sshd base; priority and attack
vector of security updates; why an expected outbound rule is idle; an apply
that survives archives missing on the mirror."""

import json
from datetime import datetime, timezone

from kevward import audit as ad
from kevward import engine
from kevward import gate_sources as gs
from kevward.engine import RunResult
from kevward.integrations import notices
from kevward.integrations.notices import enrich
from kevward.model import Finding, FindingKind, ServiceReport, Severity
from kevward.plugins import _apt
from kevward.reporting.data import previous_attack
from kevward.reporting.html import render
from kevward.util import Cmd

DOCOMO = "148.68.140.63"
NOW = datetime(2026, 12, 16, 22, 30, tzinfo=timezone.utc)


def _rec(t, kind, **kw):
    return {"time": t, "client": DOCOMO, "key": "console-operate", "kind": kind, **kw}


RECS = [_rec("2026-12-15T02:01:00+00:00", "apply.start", job_id="J1"),
        _rec("2026-12-15T02:05:00+00:00", "apply.finish", job_id="J1")]


# --- 1. NEW source ------------------------------------------------------------

def test_new_source_line_names_the_network_times_count_and_job():
    fs = gs.new_source_findings(RECS, NOW, lambda a: False,
                                describe=lambda a: " (x.docomo.ne.jp)")
    assert fs[0].title == (f"NEW source: apply.start, apply.finish via ssh-gate from {DOCOMO}"
                           " (x.docomo.ne.jp) (key console-operate) — 2 operation(s) "
                           "12-15 02:01–02:05 UTC, job J1")
    html = render(RunResult(host="h", generated_at=NOW.isoformat(), os="Linux",
                            services=[ServiceReport(service="kevward", present=True,
                                                    findings=fs)]), "ja")
    assert f"初めての接続元：{DOCOMO} (x.docomo.ne.jp) から ssh-gate 経由で" in html


def test_describe_source_ptr_and_optional_asn():
    assert gs.describe_source("1.2.3.4", ptr=lambda a: "p.example", whois=lambda a: "AS1 X") \
        == " (p.example)"
    assert gs.describe_source("1.2.3.4", asn=True, ptr=lambda a: None,
                              whois=lambda a: "AS9605 DOCOMO") == " (AS9605 DOCOMO)"

    def boom(a):
        raise OSError
    assert gs.describe_source("1.2.3.4", ptr=boom) == ""
    assert gs.reverse_name("not-an-ip") is None


def test_packages_applied_line_lists_names_and_versions():
    rec = {"time": "t", "client": "c", "kind": "apply.finish", "job_id": "J",
           "state": "succeeded",
           "result": {"installed": ["a", "b", "c", "d", "e"], "versions": {"a": "1.0"}}}
    f = engine._gate_change(rec, set())
    assert f.title.endswith(": a 1.0, b, c, d (+1 more)")


# --- 2. sshd comparison base ------------------------------------------------------

def _report(p, at, n24, previous=None):
    p.write_text(json.dumps({"generated_at": at, "summary": {"attack": {
        "ssh_failed_24h": n24, "previous": previous}}}))


def test_rebuilt_report_carries_the_previous_days_base(tmp_path):
    p = tmp_path / "report.json"
    day1 = {"generated_at": "2026-12-14T22:05:00+00:00", "ssh_failed_24h": 134}
    _report(p, "2026-12-15T02:05:00+00:00", 150, previous=day1)
    base = previous_attack(p, "2026-12-15T22:05:00+00:00")
    assert base["ssh_failed_24h"] == 134 and base["hours"] == 24.0
    assert base["generated_at"] == "2026-12-14T22:05:00+00:00"
    # an ordinary day: the previous report itself
    _report(p, "2026-12-15T22:05:00+00:00", 198, previous=day1)
    base = previous_attack(p, "2026-12-16T22:06:00+00:00")
    assert base["ssh_failed_24h"] == 198
    # nothing old enough: the previous report, with its age shown
    _report(p, "2026-12-16T20:00:00+00:00", 10)
    base = previous_attack(p, "2026-12-16T22:00:00+00:00")
    assert base["hours"] == 2.0
    lw = {"ssh_total_attempts": 5, "ssh_window_start": "2026-12-01",
          "ssh_attempts_24h": 12}
    from kevward.reporting.html import _ssh_window
    assert "report 2 h earlier" in _ssh_window(lw, prev=base)[1]


# --- 3. priority and attack vector --------------------------------------------------

def _cve(pri, av):
    return {"priority": pri, "impact": {"baseMetricV3": {"cvssV3": {"attackVector": av}}}}


def test_cve_traits():
    assert notices.cve_traits([_cve("negligible", "LOCAL"), _cve("medium", "NETWORK"),
                               None, {"priority": "bogus"}]) == ("medium", ["network", "local"])
    assert notices.cve_traits([]) == (None, [])


def test_enrich_adds_priority_and_vector(monkeypatch):
    monkeypatch.setattr(notices, "lookup", lambda s, c, v: {"id": "USN-9807-1",
                                                            "cves": ["CVE-2025-29481"]})
    monkeypatch.setattr(notices.usn, "fetch_cve", lambda cve, timeout=8: _cve("low", "LOCAL"))
    f = Finding(service="apt", kind=FindingKind.SECURITY_UPDATE, severity=Severity.HIGH,
                title="libbpf", ref="libbpf1", source_package="libbpf", fixed_version="1",
                url="https://ubuntu.com/x")
    svc = ServiceReport(service="apt", present=True, findings=[f])
    enrich([svc], "noble")
    g = svc.findings[0]
    assert g.priority == "low" and g.attack_vectors == ["local"]
    html = render(RunResult(host="h", generated_at=NOW.isoformat(), os="Linux",
                            services=[svc]), "ja")
    assert "ローカル" in html and "Ubuntu の優先度" in html


# --- 4. idle expected outbound -------------------------------------------------------

SS = """State Recv-Q Send-Q Local Peer Process
LISTEN 0 4096 0.0.0.0:9050 0.0.0.0:* users:(("tor",pid=7,fd=6))
SYN-SENT 0 1 10.0.0.2:40000 1.2.3.4:9001 users:(("tor",pid=7,fd=9))
ESTAB 0 0 10.0.0.2:22 5.6.7.8:5000 users:(("sshd",pid=9,fd=3))
"""


def test_socket_states_and_uptime():
    assert ad.socket_states(SS, "tor") == {"LISTEN": 1, "SYN-SENT": 1}
    assert ad.oldest_uptime("tor 100\ntor 259200\nsshd 9", "tor") == 259200
    assert ad.oldest_uptime("", "tor") is None
    rules = ad.parse_outbound_allow(["tor:9001"])[0]
    d = ad.idle_rule_detail(rules, {"tor:9001": True}, SS, "tor 259200")
    assert d == {"tor:9001": {"states": {"LISTEN": 1, "SYN-SENT": 1}, "uptime_s": 259200}}
    line = ad.allowed_summary({"tor:9001": 0}, {"tor:9001": True}, detail=d)
    assert "[up 3 d; TCP sockets: LISTEN 1, SYN-SENT 1]" in line


def test_last_seen_and_finding():
    seen = ad.last_seen(None, {"tor:9001": 2}, "2026-12-12T22:00:00+00:00")
    seen = ad.last_seen(seen, {"tor:9001": 0}, "2026-12-13T22:00:00+00:00")
    assert seen == {"tor:9001": "2026-12-12T22:00:00+00:00"}
    out = ad.expected_idle_findings(["tor:9001"], {"tor:9001": "2026-12-13T22:00:00+00:00"},
                                    "2026-12-16T22:00:00+00:00", seen=seen)
    assert out[0].title.endswith("(last seen 2026-12-12 22:00 UTC)")


# --- 5. archives missing on the mirror --------------------------------------------------

_U = "http://security.ubuntu.com/ubuntu/pool/main/p/python3.12/"
LOG = "\n".join([
    f"E: Failed to fetch {_U}python3.12-dev_3.12.3-1ubuntu0.19_amd64.deb  404  Not Found",
    f"E: Failed to fetch {_U}libpython3.12t64_3.12.3-1ubuntu0.19_amd64.deb  404  Not Found",
    "E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?"])


def test_missing_archives_and_split():
    m = _apt.missing_archives(LOG)
    assert m == {"python3.12": {"python3.12-dev", "libpython3.12t64"}}
    pkgs = ["libpython3.12t64", "python3.12-dev", "python3.12-venv", "rsync", "vim"]
    rest, held = _apt.split_missing(pkgs, m, {"python3.12-venv": "python3.12", "vim": "vim"})
    assert rest == ["rsync", "vim"] and held == ["libpython3.12t64", "python3.12-dev",
                                                 "python3.12-venv"]


def test_apply_retries_the_rest(monkeypatch):
    calls = []

    def fake_stream(args, **k):
        calls.append(args[-3:])
        return Cmd(100, LOG, "") if len(calls) == 1 else Cmd(0, "ok", "")
    monkeypatch.setattr(_apt, "run_stream", fake_stream)
    monkeypatch.setattr(_apt, "run", lambda *a, **k: Cmd(0, "", ""))
    monkeypatch.setattr(_apt, "is_root", lambda: True)
    monkeypatch.setattr(_apt, "have", lambda x: True)
    monkeypatch.setattr(_apt, "refresh_lists", lambda: {"state": "ok"})
    monkeypatch.setattr(_apt, "installed_by_source",
                        lambda: {"python3.12": [("python3.12-dev", "x"),
                                                ("libpython3.12t64", "x")],
                                 "rsync": [("rsync", "x")]})
    p = _apt.AptServicePlugin.__new__(_apt.AptServicePlugin)
    p.name = "apt"
    fs = [Finding(service="apt", kind=FindingKind.SECURITY_UPDATE, severity=Severity.HIGH,
                  title=x, ref=x) for x in ("python3.12-dev", "libpython3.12t64", "rsync")]
    acts = p.apply(fs, dry_run=False)
    assert calls[1] == ["-o", "Dpkg::Options::=--force-confold", "rsync"]
    assert [(a.ok, a.description) for a in acts] == [
        (True, "install: rsync"),
        (False, "install: libpython3.12t64, python3.12-dev")]
    assert "not on the mirror yet (HTTP 404 for python3.12)" in acts[1].output
