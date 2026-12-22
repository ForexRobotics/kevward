# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#419: published mitigation text — shown, escaped, never executed."""

from kevward import cve_check as cc
from kevward.engine import RunResult
from kevward.integrations.trends import KevEntry, published_mitigations
from kevward.reporting.html import render


def test_sources_cleaned_and_capped():
    out = published_mitigations(
        {"mitigation": "Blacklist the tls module:\n echo 'install tls /bin/false' \x1b[31m"},
        "Apply mitigations per vendor instructions or discontinue use.")
    assert [p["source"] for p in out] == ["ubuntu", "cisa_kev"]
    assert "\x1b" not in out[0]["text"] and "install tls /bin/false" in out[0]["text"]
    assert len(published_mitigations({"mitigation": "x" * 5000})[0]["text"]) == 600
    assert published_mitigations(None, "") == []
    assert published_mitigations({"mitigation": 3}) == []


def test_kev_entry_keeps_required_action():
    e = KevEntry.from_raw({"cveID": "CVE-2026-1", "requiredAction": "Do X"})
    assert e.required_action == "Do X"


def test_report_shows_escaped_text():
    r = RunResult(host="h", generated_at="2026-12-22T00:00:00+00:00", os="Linux")
    r.attackers = {"trends": {"version_aware": True, "match_count": 1, "matches": [
        {"cve": "CVE-2026-145930", "vendor": "linux", "product": "kernel", "name": "n",
         "date_added": "2026-12-16", "applicability": "applicable",
         "published_mitigations": [{"source": "ubuntu",
                                    "text": "<script>x</script> install tls /bin/false"}]}]}}
    html = render(r)
    assert "published mitigation (Ubuntu, as published)" in html
    assert "<script>x</script>" not in html and "&lt;script&gt;" in html
    assert "公開されている緩和策（Ubuntu、原文）" in render(r, "ja")


def test_cve_check_carries_published_text():
    h = cc.Host(codename="noble", installed={}, fetch=lambda c: {
        "mitigation": "Block tls.", "packages": []},
        kev_actions={"CVE-2026-145930": "Apply mitigations."})
    r = cc.check(["CVE-2026-145930"], h)[0]
    assert r["published_mitigations"] == [{"source": "ubuntu", "text": "Block tls."},
                                          {"source": "cisa_kev", "text": "Apply mitigations."}]
