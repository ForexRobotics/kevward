# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#334: unpatched kernel CVEs that undermine the firewall."""

from __future__ import annotations

import pytest

from kevward import firewall_watch as fw
from kevward.model import FindingKind, Severity
from kevward.util import Cmd


def cve_json(status, src="linux", codename="noble"):
    return {"id": "CVE-2026-139281", "packages": [
        {"name": "linux-aws", "statuses": [{"release_codename": codename, "status": "released",
                                            "description": "6.8.0-1100.1"}]},
        {"name": src, "statuses": [{"release_codename": codename, "status": status}]}]}


ENTRY = fw.WATCH[0]


@pytest.mark.parametrize("status,ipv6,sev", [
    ("needed", True, Severity.LOW),
    ("needs-triage", True, Severity.LOW),
    ("deferred", False, Severity.INFO),        # IPv6 bug, no global IPv6 address
    ("pending", True, Severity.LOW),
])
def test_unpatched(status, ipv6, sev):
    fs = fw.watch_findings([ENTRY], lambda c: cve_json(status), codename="noble",
                           kernel="6.8.0-151-generic", src="linux", global_ipv6=ipv6)
    assert len(fs) == 1
    f = fs[0]
    assert (f.service, f.kind, f.severity, f.cve) == (
        "firewall", FindingKind.VULNERABILITY, sev, "CVE-2026-139281")
    assert f.title == ("kernel CVE-2026-139281 unpatched (no fix for noble yet); "
                       f"IPv6 reachable: {'yes' if ipv6 else 'no'}")
    assert f"Ubuntu status: {status}" in f.detail and "6.8.0-151-generic" in f.detail
    assert f.ref is None                       # never something apply could act on


@pytest.mark.parametrize("data", [
    cve_json("released"), cve_json("not-affected"), cve_json("DNE"),
    cve_json("needed", codename="jammy"),      # other release only
    cve_json("needed", src="linux-hwe-6.8"),   # another kernel flavour
    None, {"error": "x"}, {"debian": "not available"},
])
def test_nothing(data):
    assert fw.watch_findings([ENTRY], lambda c: data, codename="noble", kernel="k",
                             src="linux", global_ipv6=True) == []


def test_lookup_error_is_silent():
    def boom(c):
        raise OSError("network")
    assert fw.watch_findings([ENTRY], boom, codename="noble", kernel="k", src="linux",
                             global_ipv6=True) == []


def test_non_ipv6_entry_has_no_reach_note():
    e = fw.WatchEntry("CVE-2099-1", "x", False, "https://example.org", "2026-12-04")
    f = fw.watch_findings([e], lambda c: cve_json("needed"), codename="noble",
                          kernel="k", src="linux", global_ipv6=True)[0]
    assert f.severity == Severity.INFO and "IPv6" not in f.title


def test_watch_list_entries_are_sourced():
    assert fw.WATCH
    for e in fw.WATCH:
        assert e.cve.startswith("CVE-") and e.source.startswith("https://")
        assert len(e.added) == 10 and e.why


def test_running_kernel_source_and_ipv6(monkeypatch):
    from kevward import util

    def run(argv, timeout=None, **k):
        if argv[:2] == ["uname", "-r"]:
            return Cmd(0, "6.8.0-151-generic\n", "")
        if argv[0] == "dpkg-query":
            if argv[-1] == "linux-modules-6.8.0-151-generic":
                return Cmd(1, "", "no packages found")
            assert argv[-1] == "linux-image-6.8.0-151-generic"
            return Cmd(0, "linux-signed\tlinux-image-6.8.0-151-generic", "")
        if argv[:2] == ["ip", "-6"]:
            return Cmd(0, "2: eth0    inet6 2001:db8::5/64 scope global \\  valid_lft\n", "")
        raise AssertionError(argv)
    monkeypatch.setattr(util, "run", run)
    assert fw.running_kernel_source() == ("6.8.0-151-generic", "linux")
    assert fw.has_global_ipv6()


@pytest.mark.host_state
def test_host_findings_off_ubuntu(monkeypatch):
    from kevward import util
    monkeypatch.setattr(util, "is_debian", lambda: True)
    assert fw.host_findings() == []


def test_kernel_cve_source():
    assert fw.kernel_cve_source("linux-signed") == "linux"
    assert fw.kernel_cve_source("linux-signed-hwe-6.8") == "linux-hwe-6.8"
    assert fw.kernel_cve_source("linux") == "linux"
    assert fw.kernel_cve_source("linux-aws") == "linux-aws"
