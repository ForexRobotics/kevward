# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#431: update-check cache; no USN yet; (surge tiers in test_report_freshness)."""

import json
import os
import time

from kevward.engine import RunResult
from kevward.integrations import notices, update_check
from kevward.integrations.notices import enrich
from kevward.model import Finding, FindingKind, ServiceReport, Severity
from kevward.reporting.html import render


def test_cache_is_shorter_than_a_day():
    assert update_check.CACHE_TTL <= 6 * 3600


def test_stale_answer_is_reported(tmp_path, monkeypatch):
    cf = tmp_path / "pypi-latest.json"
    cf.write_text(json.dumps({"version": "0.38.0"}))
    old = time.time() - 30 * 3600
    os.utime(cf, (old, old))
    monkeypatch.setattr(update_check, "_cache_file", lambda: cf)

    def boom(*a, **k):
        raise OSError("offline")
    monkeypatch.setattr(update_check.urllib.request, "urlopen", boom)
    fs = update_check.update_findings(installed="0.38.0")
    assert len(fs) == 1 and fs[0].title.startswith("update check: PyPI not reachable")
    fs = update_check.update_findings(installed="0.37.0")
    assert [f.title.split(",")[0] for f in fs] == [
        "update check: PyPI not reachable; using the answer cached at "
        + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(old)), "kevward 0.37.0 installed"]
    cf.unlink()
    assert update_check.update_findings(installed="0.38.0")[0].title.startswith(
        "update check: not checked")
    # a given answer (tests, callers) never adds the note
    assert update_check.update_findings(installed="0.38.0", latest="0.38.0") == []


def test_lookup_says_no_usn_yet(tmp_path, monkeypatch):
    monkeypatch.setattr(notices.usn, "_write_dir", lambda: tmp_path)
    monkeypatch.setattr(notices, "fetch", lambda s, c, timeout=8: {
        "notices": [], "total_results": 0})
    assert notices.lookup("liberror-perl", "noble", "0.17029-2ubuntu0.1") == {
        "id": None, "cves": []}


def test_report_says_why_high_without_usn(monkeypatch):
    monkeypatch.setattr(notices, "lookup", lambda s, c, v: {"id": None, "cves": []})
    f = Finding(service="apt", kind=FindingKind.SECURITY_UPDATE, severity=Severity.HIGH,
                title="liberror-perl", ref="liberror-perl", source_package="liberror-perl",
                fixed_version="1", origin="Ubuntu:24.04/noble-security",
                url="https://ubuntu.com/security/notices?details=liberror-perl")
    svc = ServiceReport(service="apt", present=True, findings=[f])
    enrich([svc], "noble")
    assert svc.findings[0].advisory == "none"
    r = RunResult(host="h", generated_at="2026-12-23T00:00:00+00:00", os="Linux",
                  services=[svc])
    assert "no USN published yet; security update from noble-security" in render(r)
    assert "USN はまだ出ていない（noble-security から来たセキュリティ更新）" in render(r, "ja")
