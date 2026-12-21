# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Hand-written facts for CVEs that Ubuntu's data cannot answer (#413).

Two gaps:

* builds that do not come from Ubuntu (Surý's PHP, NodeSource …): Ubuntu's
  fixed version is for *its* package and says nothing about them; the fix is
  an upstream release per branch;
* conditions: many critical bugs need a non-default setup (mod_php, OPcache
  JIT, a connection charset). Name + version cannot see that.

Each entry: ``product`` (matched against installed source packages),
``fixed`` {branch: first fixed upstream version}, ``conditions`` (check
names in ``cve_check.CHECKS``; ALL must hold for the bug to apply),
``summary``. Kept small and sourced; extend as questions come in.
"""

from __future__ import annotations

# PHP security releases of 2026-12-17 (php.net): 8.2.37, 8.3.38, 8.4.29,
# 8.5.14, 8.6.1 — the five critical CVEs of that batch.
_PHP_2026_12_17 = {"8.2": "8.2.37", "8.3": "8.3.38", "8.4": "8.4.29",
                   "8.5": "8.5.14", "8.6": "8.6.1"}

RULES: dict[str, dict] = {
    "CVE-2026-151113": {
        "product": "php", "fixed": _PHP_2026_12_17,
        "conditions": ["apache_mod_php"],
        "summary": "PHP Apache module (mod_php) use-after-free during internal redirects",
    },
    "CVE-2026-150630": {
        "product": "php", "fixed": _PHP_2026_12_17,
        "conditions": ["apache_mod_php"],
        "summary": "PHP Apache module (mod_php) memory corruption after an included "
                   "script (virtual()/SSI) is aborted",
    },
    "CVE-2026-151070": {
        "product": "php", "fixed": _PHP_2026_12_17,
        "conditions": ["php_mysql"],
        "summary": "PHP MySQL escaping broken when the connection charset is gb18030",
    },
    "CVE-2026-150691": {
        "product": "php", "fixed": _PHP_2026_12_17,
        "conditions": ["php_opcache_jit"],
        "summary": "PHP OPcache JIT memory corruption",
    },
    "CVE-2026-128988": {
        "product": "php", "fixed": _PHP_2026_12_17, "conditions": [],
        "summary": "PHP escaping flaw fixed in the 2026-12-17 security releases",
    },
}
