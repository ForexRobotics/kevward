# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#413: ssh-gate cve.check — per-CVE verdicts on this host."""

import json
from pathlib import Path

from kevward import cve_check as cc
from kevward import ssh_gate as g
from kevward.integrations.usn import deb_compare

SURY = "8.3.37-2+ubuntu24.04.1+deb.sury.org+1"
SURY_FIXED = "8.3.38-1+ubuntu24.04.1+deb.sury.org+1"


def lt(a, b):
    return deb_compare(a, b) < 0


def _cond(result):
    return lambda: {"check": "x", "result": result, "detail": "d"}


def www(**kw):
    """www on 2026-12-21: Surý PHP 8.3.37 from the frozen PPA, nginx + FPM."""
    h = cc.Host(codename="noble", version_lt=lt,
                installed={"php8.3": [("php8.3-fpm", SURY), ("php8.3-cli", SURY)],
                           "openssl": [("libssl3t64", "3.0.13-0ubuntu3.5")]},
                candidate=lambda p: SURY if p.startswith("php") else None,
                retired={("php8.3-fpm", SURY): "PPA for PHP (deprecated)",
                         ("php8.3-cli", SURY): "PPA for PHP (deprecated)"},
                checks={"apache_mod_php": _cond("no"), "php_mysql": _cond("unknown"),
                        "php_opcache_jit": _cond("no")},
                fetch=lambda c: {"not_tracked_by_ubuntu": True, "packages": []},
                cache_time=lambda c: "2026-12-21T07:06:00Z")
    for k, v in kw.items():
        setattr(h, k, v)
    return h


def by_id(results):
    return {r["id"]: r for r in results}


def test_php_mod_php_cves_not_applicable_on_fpm_host():
    r = by_id(cc.check(["CVE-2026-151113", "CVE-2026-151070"], www()))
    a = r["CVE-2026-151113"]
    assert a["verdict"] == "not_applicable"
    assert a["summary"].startswith("PHP Apache module (mod_php) use-after-free")
    p = a["packages"][0]
    assert p == {"package": "php8.3-fpm", "source": "php8.3", "installed": SURY,
                 "fixed": "8.3.38", "fixed_by": "upstream", "origin": "ppa:ondrej/php",
                 "update_available": False,
                 "update_blocked": "repository frozen (PPA for PHP (deprecated))",
                 "remediation": "apt.repo.ondrej-php-to-sury"}
    assert a["remediations"] == ["apt.remove.unused-mod-php"]
    assert a["conditions"][0]["result"] == "no"
    assert a["data_age"] == "2026-12-21T07:06:00Z" and a["kev"] is False
    # the charset cannot be read: unknown condition → still vulnerable
    assert r["CVE-2026-151070"]["verdict"] == "vulnerable"


def test_fixed_with_fixed_at_from_apply_history():
    h = www(installed={"php8.3": [("php8.3-fpm", SURY_FIXED)]}, retired={},
            candidate=lambda p: SURY_FIXED,
            history=[{"finished": "2026-12-22T03:12:00Z", "items": [
                {"package": "php8.3-fpm", "from": SURY, "to": SURY_FIXED, "ok": True}]}])
    r = cc.check(["CVE-2026-151113"], h)[0]
    assert r["verdict"] == "fixed" and r["fixed_at"] == "2026-12-22T03:12:00Z"
    assert r["conditions"] == []


def test_ubuntu_built_package_uses_ubuntu_data():
    data = {"description": "OpenSSL thing\x1b[31m", "packages": [
        {"name": "openssl", "statuses": [
            {"release_codename": "noble", "status": "released",
             "description": "3.0.13-0ubuntu3.6"}]}]}
    h = www(fetch=lambda c: data, kev={"CVE-2026-0001"})
    r = cc.check(["CVE-2026-0001"], h)[0]
    assert r["verdict"] == "vulnerable" and r["kev"] is True
    assert r["packages"][0]["fixed_by"] == "ubuntu"
    assert r["packages"][0]["update_blocked"] == \
        "no build with the fix in the configured repositories"
    assert "\x1b" not in r["summary"]
    h.installed["openssl"] = [("libssl3t64", "3.0.13-0ubuntu3.6")]
    assert cc.check(["CVE-2026-0001"], h)[0]["verdict"] == "fixed"


def test_ubuntu_needed_and_not_affected():
    def data(status):
        return {"packages": [{"name": "openssl", "statuses": [
            {"release_codename": "noble", "status": status, "description": ""}]}]}
    assert cc.check(["CVE-2026-0002"], www(fetch=lambda c: data("needed")))[0][
        "verdict"] == "vulnerable"
    assert cc.check(["CVE-2026-0002"], www(fetch=lambda c: data("not-affected")))[0][
        "verdict"] == "not_applicable"
    assert cc.check(["CVE-2026-0002"], www(fetch=lambda c: data("DNE")))[0][
        "verdict"] == "not_installed"


def test_unknown_invalid_not_installed():
    h = www(fetch=lambda c: None)
    r = cc.check(["CVE-2026-9999", "cve-2026-1", "<script>"], h)
    assert r[0]["verdict"] == "unknown" and "no data" in r[0]["note"]
    assert r[1]["verdict"] == "invalid" and r[2]["verdict"] == "invalid"
    tracked = www(fetch=lambda c: {"not_tracked_by_ubuntu": True, "packages": []})
    assert cc.check(["CVE-2026-9999"], tracked)[0]["verdict"] == "unknown"
    nophp = www(installed={})
    assert cc.check(["CVE-2026-151113"], nophp)[0]["verdict"] == "not_installed"


def test_eol_branch_has_no_fix():
    h = www(installed={"php8.1": [("php8.1-fpm", "8.1.33-1+deb.sury.org+1")]}, retired={},
            checks={"apache_mod_php": _cond("yes")})
    r = cc.check(["CVE-2026-151113"], h)[0]
    assert r["verdict"] == "vulnerable"
    assert r["packages"][0]["update_blocked"] == "PHP 8.1 gets no fix (end of life)"


def test_budget_uses_cache_only():
    calls = []
    h = www(fetch=lambda c: calls.append(c), cached=lambda c: None)
    t = iter([0, 0, 100, 100])
    cc.check(["CVE-2026-0003", "CVE-2026-0004"], h, budget=10, clock=lambda: next(t))
    assert calls == ["CVE-2026-0003"]


def test_conditions_read_the_host(tmp_path):
    ap = tmp_path / "apache2"
    (ap / "mods-enabled").mkdir(parents=True)
    assert cc.check_apache_mod_php(str(ap), active=True)["result"] == "no"
    (ap / "mods-enabled" / "php8.3.load").write_text("LoadModule php_module x")
    assert cc.check_apache_mod_php(str(ap), active=True)["result"] == "yes"
    assert cc.check_apache_mod_php(str(ap), active=False)["result"] == "no"
    assert cc.check_apache_mod_php(str(tmp_path / "none"), active=False)["detail"] == \
        "apache2 not installed"
    php = tmp_path / "php"
    (php / "8.3" / "fpm" / "conf.d").mkdir(parents=True)
    assert cc.check_php_mysql(str(php))["result"] == "no"
    (php / "8.3" / "fpm" / "conf.d" / "20-mysqli.ini").write_text("extension=mysqli")
    assert cc.check_php_mysql(str(php))["result"] == "unknown"
    (php / "8.3" / "fpm" / "php.ini").write_text("opcache.jit_buffer_size=64M\n")
    assert cc.check_php_opcache_jit(str(php))["result"] == "yes"
    ss = ('LISTEN 0 511 0.0.0.0:5173 0.0.0.0:* users:(("node",pid=1,fd=20))\n'
          'LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:(("node",pid=2,fd=20))\n')
    assert cc.check_dev_server_exposed(ss)["detail"] == "node on 0.0.0.0:5173"
    assert cc.check_dev_server_exposed(ss.splitlines()[1])["result"] == "no"
    mods = tmp_path / "modules"
    mods.write_text("tls 151552 0 - Live 0x0\n")
    md = tmp_path / "modprobe.d"
    md.mkdir()
    assert cc.check_kernel_module("tls", str(mods), str(md))["result"] == "yes"
    mods.write_text("")
    (md / "no-tls.conf").write_text("install tls /bin/false\n")
    k = cc.check_kernel_module("tls", str(mods), str(md))
    assert k["result"] == "no" and "no-tls.conf" in k["detail"]
    (md / "no-tls.conf").unlink()
    assert cc.check_kernel_module("tls", str(mods), str(md))["result"] == "unknown"


def _env(tmp_path):
    cfgdir = tmp_path / "etc"
    cfgdir.mkdir()
    path = cfgdir / "config.toml"
    path.write_text(f'report_dir = "{tmp_path}"\n[ssh_gate]\nenabled = true\n')
    return path


def test_gate_op_read_role(tmp_path):
    path = _env(tmp_path)
    body = json.dumps({"op": "cve.check", "args": {"ids": ["CVE-2026-151113"]}}).encode()
    resp = g.handle(body, "read", path=path, changes_file=tmp_path / "c.jsonl",
                    op_opts={"cve_host": www()})
    assert resp["ok"] is True
    assert resp["data"]["results"][0]["verdict"] == "not_applicable"
    assert "cve.check" in g.READ_OPS
    too_many = json.dumps({"op": "cve.check",
                           "args": {"ids": [f"CVE-2026-{1000 + i}" for i in range(21)]}})
    r = g.handle(too_many.encode(), "read", path=path, changes_file=tmp_path / "c.jsonl",
                 op_opts={"cve_host": www()})
    assert r["ok"] is False and r["code"] == "bad_request"
    r = g.handle(b'{"op":"cve.check","args":{}}', "read", path=path,
                 changes_file=tmp_path / "c.jsonl", op_opts={"cve_host": www()})
    assert r["code"] == "bad_request"
    assert not Path(tmp_path / "c.jsonl").exists()      # a read op records nothing


def test_dirty_wrap_links_tls_mitigation():
    data = {"packages": [{"name": "linux", "statuses": [
        {"release_codename": "noble", "status": "needed", "description": ""}]}]}
    h = www(installed={"linux": [("linux-image-6.8.0-51-generic", "6.8.0-51.52")]},
            fetch=lambda c: data,
            checks={"kernel_module_tls": lambda: {"check": "kernel module tls can load",
                                                  "result": "no", "detail": "blocked"}})
    r = cc.check(["CVE-2026-145930"], h)[0]
    assert r["verdict"] == "not_applicable"
    assert r["remediations"] == ["kernel.mitigate.tls-module"]
    h.checks["kernel_module_tls"] = lambda: {"check": "x", "result": "unknown", "detail": ""}
    assert cc.check(["CVE-2026-145930"], h)[0]["verdict"] == "vulnerable"


def test_cve_2026_23240_links_tls_mitigation():
    """#441: another tls-module flaw; same condition and fix as Dirty Wrap."""
    data = {"packages": [{"name": "linux", "statuses": [
        {"release_codename": "noble", "status": "needed", "description": ""}]}]}
    blocked = {"check": "kernel module tls can load", "result": "no", "detail": "blocked"}
    h = www(installed={"linux": [("linux-image-6.8.0-51-generic", "6.8.0-51.52")]},
            fetch=lambda c: data, checks={"kernel_module_tls": lambda: blocked})
    r = cc.check(["CVE-2026-23240"], h)[0]
    assert r["verdict"] == "not_applicable"
    assert r["remediations"] == ["kernel.mitigate.tls-module"]
    h.checks["kernel_module_tls"] = lambda: {"check": "x", "result": "yes", "detail": ""}
    assert cc.check(["CVE-2026-23240"], h)[0]["verdict"] == "vulnerable"
