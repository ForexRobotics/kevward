# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#396: packages from a retired repository (the frozen ondrej/php PPA)."""

from kevward import deprecated_repos as dr
from kevward.model import Severity

PPA = "ppa.launchpadcontent.net_ondrej_php_ubuntu_dists_noble_"
REL = """-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Origin: LP-PPA-ondrej-php
Label: PPA for PHP (deprecated)
Suite: noble
Codename: noble
Components: main

-----BEGIN PGP SIGNATURE-----
"""
PKGS = """Package: php8.3-fpm
Version: 8.3.37-1+ubuntu24.04.1+deb.sury.org+1

Package: php8.3-cli
Version: 8.3.37-1+ubuntu24.04.1+deb.sury.org+1

Package: php8.2-cli
Version: 8.2.30-1+ubuntu24.04.1+deb.sury.org+1
"""


def _lists(tmp_path, label="PPA for PHP (deprecated)"):
    (tmp_path / f"{PPA}InRelease").write_text(REL.replace("PPA for PHP (deprecated)", label))
    (tmp_path / f"{PPA}main_binary-amd64_Packages").write_text(PKGS)
    (tmp_path / "archive.ubuntu.com_ubuntu_dists_noble_InRelease").write_text(
        "Origin: Ubuntu\nLabel: Ubuntu\nSuite: noble\n\n")
    return str(tmp_path)


def test_release_parsing_and_retired_labels():
    rel = dr.parse_release(REL)
    assert rel["Label"] == "PPA for PHP (deprecated)" and rel["Origin"] == "LP-PPA-ondrej-php"
    assert dr.is_retired(rel)
    assert dr.is_retired({"Label": "Use https://packages.sury.org/php/ instead"})
    assert not dr.is_retired({"Label": "PPA for PHP", "Origin": "LP-PPA-ondrej-php"})
    assert not dr.is_retired({"Label": "Ubuntu"})


def test_installed_from_retired_repo_with_fpm_in_use(tmp_path):
    repos = dr.retired_repos(_lists(tmp_path))
    assert len(repos) == 1 and repos[0]["name"].startswith("ppa.launchpadcontent.net/ondrej")
    installed = {("php8.3-fpm", "8.3.37-1+ubuntu24.04.1+deb.sury.org+1"),
                 ("php8.3-cli", "8.3.37-1+ubuntu24.04.1+deb.sury.org+1"),
                 ("php8.2-cli", "8.2.29-1+ubuntu24.04.1+deb.sury.org+1"),   # other version
                 ("vim", "2:9.1")}
    fs = dr.findings(repos, installed, {"php8.3-fpm"})
    assert len(fs) == 1 and fs[0].severity == Severity.MEDIUM
    assert fs[0].title == ("2 package(s) come from a deprecated repository (PPA for PHP "
                           "(deprecated)); no more security updates — the PHP-FPM in use "
                           "(php8.3-fpm) is one of them")
    assert fs[0].packages == ["php8.3-cli", "php8.3-fpm"]


def test_moved_to_url_is_named(tmp_path):
    repos = dr.retired_repos(_lists(tmp_path, "Use https://packages.sury.org/php/ instead"))
    fs = dr.findings(repos, {("php8.3-cli", "8.3.37-1+ubuntu24.04.1+deb.sury.org+1")})
    assert "Move to https://packages.sury.org/php/" in fs[0].detail
    assert "PHP-FPM" not in fs[0].title


def test_nothing_without_retired_repo_or_installed(tmp_path):
    assert dr.findings(dr.retired_repos(_lists(tmp_path)), {("vim", "1")}) == []
    assert dr.retired_repos(str(tmp_path / "none")) == []


def test_running_fpm(tmp_path):
    for pid, comm in (("10", "php-fpm8.3"), ("11", "nginx"), ("12", "php-fpm: pool")):
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "comm").write_text(comm + "\n")
    assert dr.running_fpm(str(tmp_path)) == {"php8.3-fpm"}
