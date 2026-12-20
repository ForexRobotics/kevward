# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#153 / #398: newer upstream security releases for Node.js and Surý PHP."""

from kevward.integrations import upstream
from kevward.integrations.upstream import _get_json as real_get_json  # conftest stubs it
from kevward.model import FindingKind, Severity
from kevward.plugins import nodejs, php

NODE = [{"version": "v26.13.1", "security": True, "date": "2026-11-11"},
        {"version": "v22.23.6", "security": False, "date": "2026-11-25"},
        {"version": "v22.23.5", "security": True, "date": "2026-11-11"},
        {"version": "v22.23.4", "security": False, "date": "2026-10-20"},
        {"version": "v20.20.1", "security": True, "date": "2026-11-11"}]
PHP = {"8.3.38": {"tags": ["security"], "date": "17 Dec 2026"},
       "8.3.37": {"tags": [], "date": "19 Nov 2026"},
       "8.2.37": {"tags": ["security"], "date": "17 Dec 2026"}}
SURY = "8.3.37-1+ubuntu24.04.1+deb.sury.org+1"


def test_vtuple():
    assert upstream.vtuple("v22.23.4") == (22, 23, 4)
    assert upstream.vtuple(SURY) == (8, 3, 37)
    assert upstream.vtuple("2:8.3.6-0ubuntu0.24.04.5") == (8, 3, 6)
    assert upstream.vtuple("garbage") is None


def test_node_behind_security_release():
    rel = upstream.parse_node_index(NODE)
    b = upstream.behind("v22.23.4", rel)
    assert b == {"latest": "22.23.6", "security": "22.23.5", "security_releases": 1,
                 "security_known": True}
    assert upstream.behind("v22.23.5", rel)["security"] is None
    assert upstream.behind("v22.23.6", rel) is None


# #407: hokaku on 2026-12-20 — 22.23.5 (Nov) and 22.24.0 (Dec 9) are both
# security releases; only the newest fixes everything.
DEC = [{"version": "v22.24.0", "security": True, "date": "2026-12-09"},
       {"version": "v22.23.5", "security": True, "date": "2026-11-11"},
       {"version": "v22.23.4", "security": False, "date": "2026-10-20"}]


def test_newest_security_release_is_recommended():
    rel = upstream.parse_node_index(DEC)
    b = upstream.behind("v22.23.4", rel)
    assert b["security"] == "22.24.0" and b["security_releases"] == 2
    fs = nodejs.node_upstream_findings("nodejs", "v22.23.4", rel)
    assert fs[0].title == "Node.js v22.23.4: security release v22.24.0 available"
    assert fs[0].fixed_version == "22.24.0"
    assert fs[0].url == "https://nodejs.org/en/blog/release/v22.24.0"
    assert "2 security releases" in fs[0].detail
    # a later non-security release is still named as the latest on the line
    rel2 = upstream.parse_node_index([{"version": "v22.24.1", "security": False}, *DEC])
    assert nodejs.node_upstream_findings("nodejs", "v22.23.4", rel2)[0].title.endswith(
        "security release v22.24.0 available (latest on the line: v22.24.1)")


def test_php_newest_security_release():
    rel = upstream.parse_php_releases({"8.3.39": {"tags": ["security"]},
                                       "8.3.38": {"tags": ["security"]},
                                       "8.3.37": {"tags": []}})
    fs = php.php_upstream_findings("php", "8.3", SURY, rel, "php8.3-fpm")
    assert fs[0].title == "PHP 8.3.37 behind upstream security release 8.3.39"
    assert fs[0].fixed_version == "8.3.39"


def test_node_findings():
    rel = upstream.parse_node_index(NODE)
    fs = nodejs.node_upstream_findings("nodejs", "v22.23.4", rel, "NodeSource package nodejs")
    assert len(fs) == 1 and fs[0].severity == Severity.MEDIUM
    assert fs[0].title == ("Node.js v22.23.4: security release v22.23.5 available "
                           "(latest on the line: v22.23.6)")
    assert fs[0].url == "https://nodejs.org/en/blog/release/v22.23.5"
    assert "NodeSource" in fs[0].detail
    assert nodejs.node_upstream_findings("nodejs", "v22.23.5", rel) == []
    off = nodejs.node_upstream_findings("nodejs", "v22.23.4", None)
    assert off[0].severity == Severity.INFO and "not checked" in off[0].title


def test_php_releases_shapes():
    rel = upstream.parse_php_releases(PHP)
    assert {r["version"]: r["security"] for r in rel} == {
        "8.3.38": True, "8.3.37": False, "8.2.37": True}
    one = upstream.parse_php_releases({"version": "8.3.38", "date": "x"})
    assert one == [{"version": "8.3.38", "security": None, "date": "x"}]
    assert upstream.parse_php_releases([]) == []


def test_php_findings_sury_build():
    rel = upstream.parse_php_releases(PHP)
    fs = php.php_upstream_findings("php", "8.3", SURY, rel, "php8.3-fpm",
                                   "mod_php: not loaded; OPcache JIT: off")
    assert len(fs) == 1 and fs[0].severity == Severity.MEDIUM
    assert fs[0].kind == FindingKind.SECURITY_UPDATE
    assert fs[0].title == "PHP 8.3.37 behind upstream security release 8.3.38"
    assert "Conditions on this host: mod_php: not loaded; OPcache JIT: off." in fs[0].detail
    # 8.2 line is not compared with 8.3
    assert php.php_upstream_findings("php", "8.3", SURY.replace("37", "38", 1), rel) == []
    # no tags at all → LOW, status unknown
    fs = php.php_upstream_findings("php", "8.3", SURY,
                                   upstream.parse_php_releases({"version": "8.3.38"}))
    assert fs[0].severity == Severity.LOW and "security status not given" in fs[0].title
    assert php.php_upstream_findings("php", "8.3", SURY, None)[0].severity == Severity.INFO


def test_jit_and_conditions():
    assert php.parse_jit(["opcache.enable=1\nopcache.jit_buffer_size=64M\n"]) == "on"
    assert php.parse_jit(["opcache.jit_buffer_size=64M", "opcache.jit=disable"]) == "off"
    assert php.parse_jit(["opcache.jit_buffer_size=0"]) == "off"
    assert php.parse_jit(["; opcache.jit=tracing\nmemory_limit=1G"]) is None
    assert php.php_conditions("8.3", "LoadModule php8.3_module x", "on") == \
        "mod_php: loaded; OPcache JIT: on"
    assert php.php_conditions("8.3", None, None) == ""


def test_jit_state_reads_fpm_ini(tmp_path):
    d = tmp_path / "8.3" / "fpm" / "conf.d"
    d.mkdir(parents=True)
    (tmp_path / "8.3" / "fpm" / "php.ini").write_text("opcache.jit_buffer_size=0\n")
    (d / "10-opcache.ini").write_text("opcache.jit_buffer_size=128M\n")
    assert php.jit_state("8.3", str(tmp_path)) == "on"
    assert php.jit_state("8.4", str(tmp_path)) is None


def test_get_json_uses_cache_and_stale_fallback(tmp_path, monkeypatch):
    real = real_get_json
    monkeypatch.setattr(upstream.usn, "_write_dir", lambda: tmp_path)

    def boom(*a, **k):
        raise OSError("offline")
    monkeypatch.setattr(upstream.urllib.request, "urlopen", boom)
    assert real("https://x", "c.json") is None
    (tmp_path / "c.json").write_text('[{"version": "v1.0.0"}]')
    assert real("https://x", "c.json") == [{"version": "v1.0.0"}]
