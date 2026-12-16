# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#390: USN number and CVEs on security updates; one row per update when the
apt row's source package is the service's; expected-daily outbound."""

from kevward import audit as ad
from kevward.engine import RunResult
from kevward.integrations import notices
from kevward.integrations.notices import enrich  # the real one; conftest stubs the attribute
from kevward.model import Finding, FindingKind, ServiceReport, Severity
from kevward.reporting.html import render, severity_counts
from kevward.reporting.i18n import translator

DATA = {"notices": [
    {"id": "USN-9796-1", "cves": [{"id": "CVE-2025-0001"}, {"id": "CVE-2025-0002"},
                                  {"id": "CVE-2025-0003"}, {"id": "CVE-2025-0004"}],
     "release_packages": {"noble": [
         {"name": "nginx", "version": "1.24.0-2ubuntu7.23", "is_source": True}]}},
    {"id": "USN-9000-1", "cves": ["CVE-2024-1111"],
     "release_packages": {"noble": [
         {"name": "nginx", "version": "1.24.0-2ubuntu7.20", "is_source": True}]}},
]}


def _sec(service, ref, src, ver, sev=Severity.HIGH, **kw):
    return Finding(service=service, kind=FindingKind.SECURITY_UPDATE, severity=sev,
                   title=f"{ref} security update", ref=ref, source_package=src,
                   fixed_version=ver, **kw)


def test_match_picks_the_notice_with_the_candidate_version():
    assert notices.match(DATA, "nginx", "noble", "1.24.0-2ubuntu7.20") == {
        "id": "USN-9000-1", "cves": ["CVE-2024-1111"]}
    hit = notices.match(DATA, "nginx", "noble", "1.24.0-2ubuntu7.23")
    assert hit["id"] == "USN-9796-1" and len(hit["cves"]) == 4
    assert notices.match(DATA, "nginx", "noble", "9.9") is None
    assert notices.match(DATA, "nginx", "jammy", "1.24.0-2ubuntu7.23") is None
    assert notices.match(None, "nginx", "noble", "1") is None
    assert notices.match({"notices": [{"id": "<x>", "release_packages": {
        "noble": [{"name": "nginx", "version": "1"}]}}]}, "nginx", "noble", "1") is None


def test_lookup_fetches_once_and_fails_soft(tmp_path, monkeypatch):
    monkeypatch.setattr(notices.usn, "_write_dir", lambda: tmp_path)
    calls = []

    def fake(src, code, timeout=8):
        calls.append(src)
        return DATA
    monkeypatch.setattr(notices, "fetch", fake)
    assert notices.lookup("nginx", "noble", "1.24.0-2ubuntu7.23")["id"] == "USN-9796-1"
    assert notices.lookup("nginx", "noble", "1.24.0-2ubuntu7.20")["id"] == "USN-9000-1"
    assert calls == ["nginx"]          # second answer came from the cache

    def boom(*a, **k):
        raise OSError("offline")
    monkeypatch.setattr(notices, "fetch", boom)
    assert notices.lookup("nginx", "noble", "1.24.0-2ubuntu7.20")["id"] == "USN-9000-1"
    assert notices.lookup("openssl", "noble", "3.0") is None
    assert notices.lookup("../x", "noble", "1") is None


def test_enrich_sets_usn_cves_and_link_and_renders_them(monkeypatch):
    monkeypatch.setattr(notices.usn, "fetch_cve", lambda cve, timeout=8: None)
    monkeypatch.setattr(notices, "lookup",
                        lambda s, c, v: notices.match(DATA, s, c, v))
    f = _sec("apt", "nginx-common", "nginx", "1.24.0-2ubuntu7.23",
             url="https://ubuntu.com/security/notices?release=noble&details=nginx")
    other = _sec("apt", "libfoo", "foo", "1.0", url="https://ubuntu.com/x")
    svc = ServiceReport(service="apt", present=True, findings=[f, other])
    enrich([svc], "noble")
    g = svc.findings[0]
    assert g.advisory == "USN-9796-1" and g.cves[0] == "CVE-2025-0001"
    assert g.url == "https://ubuntu.com/security/notices/USN-9796-1"
    assert svc.findings[1].advisory is None and svc.findings[1].url == "https://ubuntu.com/x"
    html = render(RunResult(host="h", generated_at="2026-12-15T00:00:00+00:00",
                            os="Linux", services=[svc]))
    assert "USN-9796-1 · CVE-2025-0001, CVE-2025-0002, CVE-2025-0003 (+1)" in html
    assert g.to_dict()["cves"][3] == "CVE-2025-0004"


def test_enrich_never_raises_and_skips_without_codename(monkeypatch):
    def boom(*a):
        raise RuntimeError
    monkeypatch.setattr(notices, "lookup", boom)
    svc = ServiceReport(service="apt", present=True,
                        findings=[_sec("apt", "x", "x", "1")])
    enrich([svc], "noble")
    enrich([svc], "")
    assert svc.findings[0].advisory is None


def test_apt_row_of_a_service_source_package_is_counted_once():
    ver = "1.24.0-2ubuntu7.23"
    apt = ServiceReport(service="apt", present=True,
                        findings=[_sec("apt", "nginx-common", "nginx", ver)])
    ngx = ServiceReport(service="nginx", present=True,
                        findings=[_sec("nginx", "nginx", "nginx", ver)])
    r = RunResult(host="h", generated_at="2026-12-15T00:00:00+00:00", os="Linux",
                  services=[apt, ngx])
    counts, hidden = severity_counts(r)
    assert counts["high"] == 1 and hidden == 1
    # a different version of the same source is a different update
    apt.findings[0] = _sec("apt", "nginx-common", "nginx", "1.24.0-2ubuntu7.99")
    counts, hidden = severity_counts(r)
    assert counts["high"] == 2 and hidden == 0


def test_idle_since_carries_forward_and_resets():
    s = ad.idle_since(None, {"tor:9001": 0, "x:1": 3}, "2026-12-13T00:00:00+00:00")
    assert s == {"tor:9001": "2026-12-13T00:00:00+00:00"}
    s = ad.idle_since(s, {"tor:9001": 0}, "2026-12-14T00:00:00+00:00")
    assert s == {"tor:9001": "2026-12-13T00:00:00+00:00"}
    assert ad.idle_since(s, {"tor:9001": 2}, "2026-12-15T00:00:00+00:00") == {}


def test_expected_idle_finding_after_about_a_day():
    since = {"tor:9001": "2026-12-12T21:00:00+00:00"}
    assert ad.expected_idle_findings(["tor:9001"], since, "2026-12-13T09:00:00+00:00") == []
    out = ad.expected_idle_findings(["tor:9001"], since, "2026-12-15T21:00:00+00:00")
    assert len(out) == 1 and out[0].severity == Severity.LOW
    assert "tor:9001 not seen for 3 days" in out[0].title
    assert ad.expected_idle_findings([], since, "2026-12-15T21:00:00+00:00") == []
    assert ad.expected_idle_findings(["x:1"], since, "2026-12-15T21:00:00+00:00") == []


def test_allowed_summary_parenthetical_is_translated():
    ja = translator("ja")
    line = ad.allowed_summary({"tor:9001": 0}, {"tor:9001": True}, ja)
    assert "tor は動作中、スキャン時点の接続なし" in line
    assert "プロセスが見つからない" in ad.allowed_summary({"tor:9001": 0},
                                                       {"tor:9001": False}, ja)
    assert "一致する接続なし" in ad.allowed_summary({"tor:9001": 0}, None, ja)
    assert "is running, no connection" in ad.allowed_summary({"tor:9001": 0},
                                                            {"tor:9001": True})
