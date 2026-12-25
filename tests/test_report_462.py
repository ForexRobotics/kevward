# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#462: Surý update CVEs and related USN; drops per 24 h."""

from datetime import datetime, timezone

from kevward.integrations import notices
from kevward.integrations.notices import enrich as real_enrich  # before conftest stubs it
from kevward.model import Finding, FindingKind, ServiceReport, Severity
from kevward.reporting.html import _finding_extra, _fw_hours

SURY = "deb.sury.org:22.04/jammy"
DATA = {"notices": [
    {"id": "USN-9924-1", "cves": [{"id": "CVE-2026-129289"}],
     "release_packages": {"jammy": [{"name": "php8.1", "version": "8.1.2-1ubuntu2.22"}]}},
    {"id": "USN-9000-1", "cves": ["CVE-2025-1"], "release_packages": {"noble": []}},
]}


def _f(**kw):
    base = dict(service="php", kind=FindingKind.SECURITY_UPDATE, severity=Severity.HIGH,
                title="php8.1", detail="", source_package="php8.1",
                fixed_version="8.1.34-20+ubuntu22.04.1+deb.sury.org+1", origin=SURY,
                cves=["CVE-2026-129289"])
    base.update(kw)
    return Finding(**base)


def test_related():
    assert notices.related(DATA, "jammy", ["CVE-2026-129289"]) == "USN-9924-1"
    assert notices.related(DATA, "jammy", ["CVE-2025-1"]) is None     # other release
    assert notices.related(None, "jammy", ["x"]) is None


def test_enrich_skips_usn_for_sury_and_names_related(monkeypatch):
    monkeypatch.setattr(notices, "related_lookup", lambda s, c, cves: "USN-9924-1")
    monkeypatch.setattr(notices, "lookup", lambda *a: (_ for _ in ()).throw(
        AssertionError("no USN lookup for a Surý build")))
    svc = ServiceReport(service="php", present=True, findings=[_f()])
    real_enrich([svc], codename="jammy")
    f = svc.findings[0]
    assert f.advisory is None and f.related_advisory == "USN-9924-1"
    html = _finding_extra(f)
    assert "CVEs from the package changelog: CVE-2026-129289" in html
    assert "notices/USN-9924-1" in html and "no USN published yet" not in html


def test_fw_hours():
    since = int(datetime(2026, 12, 24, 18, tzinfo=timezone.utc).timestamp())
    assert round(_fw_hours(since, "2026-12-25T22:00:00+00:00")) == 28
    assert _fw_hours(None, "2026-12-26T01:00:00+00:00") is None
