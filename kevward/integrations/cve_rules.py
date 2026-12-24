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
    # Dirty Wrap: Linux kernel TLS (#416). Ubuntu's data gives the fix; the
    # condition is whether the tls module can load (kernel.mitigate.tls-module).
    "CVE-2026-145930": {
        "product": "linux", "fixed": {}, "conditions": ["kernel_module_tls"],
        "summary": "Linux kernel TLS (tls module) flaw known as Dirty Wrap",
    },
    # Also in the tls module (#441): tls_sw_cancel_work_tx() can run the TX
    # worker after close, on a freed TLS context. Same condition, same fix.
    "CVE-2026-23240": {
        "product": "linux", "fixed": {}, "conditions": ["kernel_module_tls"],
        "summary": "Linux kernel TLS (tls module) use-after-free in the TX worker",
    },
    "CVE-2026-128988": {
        "product": "php", "fixed": _PHP_2026_12_17, "conditions": [],
        "summary": "PHP escaping flaw fixed in the 2026-12-17 security releases",
    },
}


def _up(v: str | None) -> tuple[int, ...] | None:
    import re

    m = re.match(r"^(?:\d+:)?(\d+)\.(\d+)\.(\d+)", v or "")
    return tuple(int(x) for x in m.groups()) if m else None


def upstream_fixes(source: str, current: str | None, candidate: str | None) -> list[str]:
    """CVEs in RULES that ``candidate`` fixes and ``current`` does not, for a
    non-Ubuntu PHP build (#416): the update from 8.3.37 to 8.3.38 is a
    security update even though apt files it as a normal upgrade. Pure."""
    import re

    m = re.match(r"^php(\d+\.\d+)$", source or "")
    cur, cand = _up(current), _up(candidate)
    if not m or not cur or not cand:
        return []
    out = []
    for cve, rule in sorted(RULES.items()):
        fixed = _up((rule.get("fixed") or {}).get(m.group(1))) if rule.get("product") == "php" \
            else None
        if fixed and cur < fixed <= cand:
            out.append(cve)
    return out
