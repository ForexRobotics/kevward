# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#315: Debian 12/13 detection and avoiding Ubuntu-only output on Debian."""

from __future__ import annotations

from kevward import harden, plugin, util
from kevward.integrations import trends, usn
from kevward.plugins import _apt

UBUNTU_2204 = """\
PRETTY_NAME="Ubuntu 22.04.5 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION="22.04.5 LTS (Jammy Jellyfish)"
VERSION_CODENAME=jammy
ID=ubuntu
"""

UBUNTU_2404 = """\
PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION_CODENAME=noble
ID=ubuntu
"""

DEBIAN_12 = """\
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
"""

DEBIAN_13 = """\
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION_CODENAME=trixie
ID=debian
"""


def _set_os(monkeypatch, os_text: str) -> None:
    monkeypatch.setattr(
        util,
        "_OS_RELEASE_CACHE",
        {"/etc/os-release": util.parse_os_release(os_text)},
    )


def test_parse_os_release_ubuntu_debian_and_missing(tmp_path):
    assert util.parse_os_release(UBUNTU_2204)["ID"] == "ubuntu"
    assert util.parse_os_release(UBUNTU_2204)["VERSION_CODENAME"] == "jammy"
    assert util.parse_os_release(UBUNTU_2404)["VERSION_ID"] == "24.04"
    assert util.parse_os_release(UBUNTU_2404)["VERSION_CODENAME"] == "noble"

    d12 = util.parse_os_release(DEBIAN_12)
    assert (d12["ID"], d12["VERSION_ID"], d12["VERSION_CODENAME"]) == (
        "debian",
        "12",
        "bookworm",
    )

    d13 = util.parse_os_release(DEBIAN_13)
    assert (d13["ID"], d13["VERSION_ID"], d13["VERSION_CODENAME"]) == (
        "debian",
        "13",
        "trixie",
    )

    assert util.os_release(tmp_path / "missing-os-release") == {}


def test_debian_apt_get_upgrade_sample_classification():
    sample = (
        "Inst libssl3 [3.0.11-1~deb12u2] "
        "(3.0.14-1~deb12u2 Debian-Security:12/stable-security [amd64])\n"
        "Inst curl [7.88.1-10+deb12u5] "
        "(7.88.1-10+deb12u7 Debian:12.7/stable [amd64])\n"
    )
    changes = _apt.parse_inst(sample)
    assert len(changes) == 2
    assert changes[0]["pkg"] == "libssl3" and changes[0]["security"] is True
    assert changes[1]["pkg"] == "curl" and changes[1]["security"] is False


def test_notices_url_debian_vs_ubuntu():
    assert (
        _apt.notices_url("openssl", "bookworm", os_id="debian")
        == "https://security-tracker.debian.org/tracker/source-package/openssl"
    )
    assert (
        _apt.notices_url("openssl", "noble", os_id="ubuntu")
        == "https://ubuntu.com/security/notices?release=noble&details=openssl"
    )


def test_detected_kev_terms_uses_debian_on_debian(monkeypatch):
    _set_os(monkeypatch, DEBIAN_12)
    terms = plugin.detected_kev_terms(only=[])
    assert "debian" in terms and "ubuntu" not in terms

    _set_os(monkeypatch, UBUNTU_2404)
    terms_ub = plugin.detected_kev_terms(only=[])
    assert "ubuntu" in terms_ub and "debian" not in terms_ub


def test_harden_skips_ubuntu_pro_on_debian(monkeypatch):
    _set_os(monkeypatch, DEBIAN_12)
    monkeypatch.setattr(harden, "running_kernel", lambda: "6.1.0-25-amd64")
    monkeypatch.setattr(harden, "newest_installed_kernel", lambda: "6.1.0-25-amd64")
    monkeypatch.setattr(harden, "reboot_pending", lambda: False)
    monkeypatch.setattr(harden, "_sysctl", lambda k: None)
    monkeypatch.setattr(harden, "public_listeners", lambda: [])
    assert harden.livepatch_status() == "not-applicable"
    findings = harden.check()
    assert not any("Livepatch" in f.title or "Ubuntu Pro" in f.detail for f in findings)


def test_per_cve_lookup_reports_not_available_on_debian(monkeypatch):
    _set_os(monkeypatch, DEBIAN_13)
    assert usn.host_codename() == "trixie"
    note = usn.per_cve_note()
    assert note is not None and "not available on Debian" in note

    res = usn.fetch_cve("CVE-2024-3094")
    assert res is not None
    assert "not available on Debian" in res.get("reason", "")

    hit = trends.KevEntry(
        cve="CVE-2024-3094",
        vendor="XZ",
        product="XZ Utils",
        name="Backdoor",
        date_added="2024-03-29",
        due_date="2024-04-19",
        ransomware=False,
    )
    reasons: dict[str, str] = {}
    labels = trends._applicability([hit], max_checks=5, budget_s=5.0, reasons=reasons)
    assert labels == {"CVE-2024-3094": "unchecked"}
    assert "not available on Debian" in reasons["CVE-2024-3094"]
