# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#452: CVEs from a Surý package's Debian changelog."""

import gzip
import os
from types import SimpleNamespace

from kevward.integrations import deb_changelog as dc
from kevward.integrations import php_releases as pr
from kevward.integrations.deb_changelog import fetch_entries as real_fetch
from kevward.plugins import _apt

SURY = "deb.sury.org:22.04/jammy [amd64]"
CHANGELOG = """php8.1 (8.1.34-20+ubuntu22.04.1+deb.sury.org+1) jammy; urgency=medium

  * Fix CVE-2026-129289: request smuggling in FPM keep-alive (GHSA-xxxx)
  * Fix CVE-2026-129290

 -- Ondřej Surý <ondrej@debian.org>  Tue, 23 Dec 2026 10:00:00 +0000

php8.1 (8.1.34-15+ubuntu22.04.1+deb.sury.org+1) jammy; urgency=medium

  * Fix CVE-2026-120000

 -- Ondřej Surý <ondrej@debian.org>  Mon, 01 Dec 2026 10:00:00 +0000

php8.1 (8.1.34-14+ubuntu22.04.1+deb.sury.org+1) jammy; urgency=medium

  * Fix CVE-2025-999999 (already installed)

 -- Ondřej Surý <ondrej@debian.org>  Mon, 10 Nov 2026 10:00:00 +0000
"""
CUR = "8.1.34-14+ubuntu22.04.1+deb.sury.org+1"
NEW = "8.1.34-20+ubuntu22.04.1+deb.sury.org+1"


def test_parse_and_between():
    e = dc.parse_changelog(CHANGELOG)
    assert [v for v, _ in e][0] == NEW and e[0][1] == ["CVE-2026-129289", "CVE-2026-129290"]
    assert dc.cves_between(e, CUR, NEW) == ["CVE-2026-120000", "CVE-2026-129289",
                                            "CVE-2026-129290"]
    assert dc.cves_between(e, NEW, NEW) == []


def test_fetch_entries_downloads_into_temp_and_cleans_up(tmp_path):
    seen = {}

    def runner(argv, timeout=None, cwd=None):
        if argv[:2] == ["apt-get", "download"]:
            seen["cwd"] = cwd
            assert argv[-1] == f"php8.1-common={NEW}"
            open(os.path.join(cwd, "php8.1-common.deb"), "wb").write(b"x")
            return SimpleNamespace(rc=0, out="", err="")
        if argv[:2] == ["dpkg-deb", "-x"]:
            d = os.path.join(argv[3], "usr/share/doc/php8.1-common")
            os.makedirs(d)
            with gzip.open(os.path.join(d, "changelog.Debian.gz"), "wt") as fh:
                fh.write(CHANGELOG)
            return SimpleNamespace(rc=0, out="", err="")
        raise AssertionError(argv)

    e = real_fetch("php8.1-common", NEW, runner=runner)
    assert e and e[0][0] == NEW
    assert not os.path.exists(seen["cwd"])            # temp dir removed


def test_changelog_cves_caches(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(dc, "fetch_entries",
                        lambda pkg, new, runner=None: calls.append(pkg) or
                        dc.parse_changelog(CHANGELOG))
    cache = tmp_path / "c.json"
    assert dc.changelog_cves("php8.1-common", CUR, NEW, cache=cache)[0] == "CVE-2026-120000"
    assert dc.changelog_cves("php8.1-common", CUR, NEW, cache=cache)
    assert calls == ["php8.1-common"]
    monkeypatch.setattr(dc, "fetch_entries", lambda *a, **k: None)
    assert dc.changelog_cves("php8.2-common", CUR, NEW, cache=cache) is None


def test_sury_revision_update_becomes_security():
    sim = "\n".join(f"Inst {p} [{CUR}] ({NEW} {SURY})"
                    for p in ("php8.1-cli", "php8.1-common", "php8.1-fpm"))
    changes = _apt.parse_inst(sim)
    asked = []

    def changelog(pkg, cur, new):
        asked.append(pkg)
        return ["CVE-2026-129289"]

    _apt.classify_changes(changes, [], True, php_fetch=lambda b: None, php_changelog=changelog)
    assert asked == ["php8.1-common"]                 # once per branch and version
    assert all(c["security"] and c["cves"] == ["CVE-2026-129289"] for c in changes)
    f = _apt.change_finding("php", changes[2])
    assert f.kind.value == "security_update" and f.severity.name == "HIGH"
    assert f.cves == ["CVE-2026-129289"] and "changelog lists CVE-2026-129289" in f.detail


def test_ubuntu_revision_updates_are_not_downloaded():
    changes = _apt.parse_inst(
        "Inst php8.1-fpm [8.1.2-1ubuntu2.20] (8.1.2-1ubuntu2.21 Ubuntu:22.04/jammy-updates "
        "[amd64])")
    pr.classify_revisions(changes, lambda *a: (_ for _ in ()).throw(AssertionError("no")))
    assert not changes[0]["security"]


def test_unreadable_changelog_is_unchecked():
    changes = _apt.parse_inst(f"Inst php8.1-fpm [{CUR}] ({NEW} {SURY})")
    pr.classify_revisions(changes, lambda *a: None)
    assert not changes[0]["security"] and "could not be read" in \
        changes[0]["security_unchecked"]
