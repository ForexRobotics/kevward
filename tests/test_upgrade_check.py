# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#449: read-only diagnosis before an OS release upgrade."""

import json
import lzma
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from kevward import gate_upgrade as gu
from kevward import upgrade_check as uc

NOW = datetime(2026, 12, 25, tzinfo=timezone.utc)
ARCHIVE = "http://jp.archive.ubuntu.com/ubuntu"
SURY = "https://ppa.launchpadcontent.net/ondrej/php/ubuntu"

INSTALLED = {
    "php8.1-cli": "8.1.2-1ubuntu2.20", "php8.1-fpm": "8.1.2-1ubuntu2.20",
    "php8.2-cli": "8.2.29-1+ubuntu22.04.1+deb.sury.org+1",
    "python3": "3.10.6-1~22.04.1", "postgresql-14": "14.19-0ubuntu0.22.04.1",
    "postgresql": "14+238", "nginx": "1.18.0-6ubuntu14.6", "openssl": "3.0.2-0ubuntu1.19",
    "libfoo1": "1.0-1", "linux-image-5.15.0-208-generic": "5.15.0-208.218",
}
NOBLE = {"php": "2:8.3+93ubuntu2", "python3": "3.12.3-0ubuntu2", "postgresql": "16+257build1",
         "nginx": "1.24.0-2ubuntu7", "openssl": "3.0.13-0ubuntu3.5", "php8.3-cli": "8.3.6-0"}
RESOLUTE = {"php": "2:8.5+97", "python3": "3.14.2-1", "postgresql": "18+282",
            "nginx": "1.28.0-1ubuntu1", "openssl": "3.5.3-1ubuntu1", "php8.5-cli": "8.5.2-1"}


def packages_xz(pkgs: dict) -> bytes:
    text = "".join(f"Package: {n}\nVersion: {v}\nArchitecture: amd64\n\n"
                   for n, v in pkgs.items())
    return lzma.compress(text.encode())


def host(tmp_path, *, version="22.04", codename="jammy", installed=INSTALLED, held="",
         verify="", sury_suites=("jammy", "noble")):
    r = tmp_path / "root"
    (r / "etc/apt/sources.list.d").mkdir(parents=True)
    (r / "etc/os-release").write_text(
        f'ID=ubuntu\nVERSION_ID="{version}"\nVERSION_CODENAME={codename}\n'
        f'PRETTY_NAME="Ubuntu {version} LTS"\n')
    (r / "etc/apt/sources.list").write_text(
        f"deb {ARCHIVE} {codename} main universe\n"
        f"deb {ARCHIVE} {codename}-updates main universe\n")
    (r / "etc/apt/sources.list.d/ondrej-php.list").write_text(
        f"deb [signed-by=/x.gpg] {SURY} {codename} main\n")
    lists = r / "var/lib/apt/lists"
    lists.mkdir(parents=True)
    stem = SURY.split("://")[1].replace("/", "_")
    (lists / f"{stem}_dists_{codename}_InRelease").write_text("Origin: LP-PPA-ondrej-php\n")
    (lists / f"{stem}_dists_{codename}_main_binary-amd64_Packages").write_text(
        "Package: php8.2-cli\nVersion: 8.2.29-1\n\n")
    astem = ARCHIVE.split("://")[1].replace("/", "_")
    (lists / f"{astem}_dists_{codename}_InRelease").write_text("Origin: Ubuntu\n")
    app = r / "var/www/hokaku-app"
    app.mkdir(parents=True)
    (app / "composer.json").write_text(json.dumps(
        {"require": {"php": "^8.2", "laravel/framework": "^11.0"}}))
    old = r / "var/www/legacy"
    old.mkdir()
    (old / "composer.json").write_text(json.dumps({"require": {"php": "~8.1.0"}}))
    (r / "usr/local/bin").mkdir(parents=True)
    (r / "usr/local/bin/mytool").write_text("x")
    (r / "opt/kevward").mkdir(parents=True)

    def runner(argv, timeout=None):
        if argv[0] == "dpkg-query":
            return SimpleNamespace(rc=0, out="".join(f"{n}\t{v}\tii \n"
                                                     for n, v in installed.items()), err="")
        if argv[:2] == ["apt-mark", "showhold"]:
            return SimpleNamespace(rc=0, out=held, err="")
        if argv[:2] == ["dpkg", "--verify"]:
            return SimpleNamespace(rc=1, out=verify, err="")
        if argv[0] == "systemctl":
            return SimpleNamespace(rc=0, out="nginx.service loaded active running x\n"
                                   "postgresql@14-main.service loaded active running y\n",
                                   err="")
        return SimpleNamespace(rc=0, out="", err="")

    served = {}
    for c, pk in (("noble", NOBLE), ("resolute", RESOLUTE)):
        served[f"{ARCHIVE}/dists/{c}/main/binary-amd64/Packages.xz"] = packages_xz(pk)
    for c in sury_suites:
        served[f"{SURY}/dists/{c}/Release"] = b"Origin: LP-PPA-ondrej-php\n"
    fetched = []

    def fetch(url):
        fetched.append(url)
        return served.get(url)

    env = uc.Env(root=str(r), runner=runner, fetch=fetch, state_dir=tmp_path / "state",
                 now=NOW, arch="amd64")
    return env, fetched


def by_id(res):
    return {i["id"]: i for i in res["items"]}


def test_jammy_to_resolute(tmp_path):
    env, fetched = host(tmp_path)
    res = uc.diagnose(None, env=env)
    it = by_id(res)
    assert [p["codename"] for p in res["path"]] == ["noble", "resolute"]
    assert it["path"]["code"] == "lts_path" and it["path"]["args"]["steps"] == 2
    assert it["path"]["status"] == "warn"
    pg = it["software.PostgreSQL"]
    assert pg["status"] == "action" and pg["code"] == "data_migration"
    assert pg["args"]["path"] == "14 → 16 → 18"
    php = it["software.PHP"]
    assert php["code"] == "version_change" and php["args"]["path"] == "8.2 → 8.3 → 8.5"
    assert it["software.OpenSSL"]["args"]["target"] == "3.5"
    assert it["software.Python"]["args"]["path"] == "3.10 → 3.12 → 3.14"
    sury = it[f"repo.{SURY}"]
    assert sury["code"] == "repo_missing_target" and sury["status"] == "action"
    assert sury["args"]["missing"] == ["resolute"] and sury["details"] == ["php8.2-cli"]
    gone = it["packages.removed"]
    assert "libfoo1" in gone["details"]
    assert "php8.2-cli" not in gone["details"]                # from the PPA
    assert not any(d.startswith("linux-image") for d in gone["details"])
    assert it["app./var/www/hokaku-app"]["code"] == "php_requirement_met"
    assert "laravel/framework ^11.0" in it["app./var/www/hokaku-app"]["text"]
    assert it["app./var/www/legacy"]["code"] == "php_requirement_unmet"
    assert it["local.built"]["details"] == ["/usr/local/bin/mytool"]     # not /opt/kevward
    assert it["services"]["args"]["count"] == 2
    assert res["overall"]["effort"] == "large"
    assert res["items"][0]["status"] == "action"                          # worst first
    # the index is cached: a second run does not fetch it again
    n = sum("Packages.xz" in u for u in fetched)
    uc.diagnose(None, env=env)
    assert sum("Packages.xz" in u for u in fetched) == n


def test_noble_local_checks(tmp_path):
    env, _ = host(tmp_path, version="24.04", codename="noble", held="mysql-server\n",
                  verify="??5?????? c /etc/sudoers\n??5??????   /usr/bin/x\n",
                  sury_suites=("noble", "resolute"))
    it = by_id(uc.diagnose(None, env=env))
    assert it["path"]["status"] == "ok" and it["path"]["args"]["steps"] == 1
    assert it["local.held"]["status"] == "action" and it["local.held"]["details"] == \
        ["mysql-server"]
    assert it["conffiles"]["details"] == ["/etc/sudoers"]
    assert it[f"repo.{SURY}"]["code"] == "repo_disabled_on_upgrade"


def test_offline_and_unknown(tmp_path):
    env, fetched = host(tmp_path)
    it = by_id(uc.diagnose(None, env=env, offline=True))
    assert it["software.PHP"]["status"] == "unknown" and not fetched
    env, _ = host(tmp_path / "b", version="26.04", codename="resolute")
    res = uc.diagnose(None, env=env)
    assert res["items"][0]["code"] == "already_there" and len(res["items"]) == 1


def test_upgrades_turned_off(tmp_path):
    env, _ = host(tmp_path)
    p = Path(env.root) / "etc/update-manager"
    p.mkdir(parents=True)
    (p / "release-upgrades").write_text("[DEFAULT]\nPrompt=never\n")
    assert by_id(uc.diagnose(None, env=env))["path"]["code"] == "upgrades_disabled"


@pytest.mark.parametrize("req, php, ok", [
    ("^8.2", "8.5", True), ("^8.2", "9.0", False), ("~8.1.0", "8.5", False),
    (">=8.1", "8.5", True), ("^7.4|^8.0", "8.3", True), ("8.1.*", "8.3", False),
    ("^8.1 <8.4", "8.5", False), ("dev-master", "8.3", None),
])
def test_php_allows(req, php, ok):
    assert uc.php_allows(req, php) is ok


def test_docker_repo_is_not_ubuntu():
    assert not uc._is_ubuntu_archive("https://download.docker.com/linux/ubuntu")
    assert uc._is_ubuntu_archive("http://jp.archive.ubuntu.com/ubuntu")


def test_gate_ops(tmp_path):
    with pytest.raises(Exception) as e:
        gu.op_check({}, state_dir=tmp_path)
    assert e.value.code == "not_found"
    uc.save({"generated": "2026-12-25T00:00:00+00:00", "items": []}, tmp_path)
    assert gu.op_check({}, state_dir=tmp_path)["generated"].startswith("2026-12-25")
    calls = []
    cfg = SimpleNamespace(ssh_gate=SimpleNamespace(report_refresh_min_interval_s=300))
    ch = tmp_path / "changes.jsonl"

    def runner(argv, timeout=None):
        calls.append(argv)
        return SimpleNamespace(rc=0, out="", err="")

    r = gu.op_refresh(cfg, {"target": "26.04"}, changes_file=ch, client="203.0.113.5",
                      now=NOW, runner=runner)
    assert r["started"] and calls[0][0] == "systemd-run"
    assert calls[0][-3:] == ["upgrade-check", "--save", "--to"] or \
        calls[0][-4:] == ["upgrade-check", "--save", "--to", "26.04"]
    with pytest.raises(Exception) as e:
        gu.op_refresh(cfg, {}, changes_file=ch, client="x", now=NOW, runner=runner)
    assert e.value.code == "conflict"
    with pytest.raises(Exception) as e:
        gu.op_refresh(cfg, {"target": "25.10"}, changes_file=ch, client="x", now=NOW,
                      runner=runner)
    assert e.value.code == "bad_request"
