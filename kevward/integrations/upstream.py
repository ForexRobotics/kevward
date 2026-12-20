# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Is a newer security release out on the same upstream line? (#153, #398)

For runtimes that do not come from the distribution's security archive —
Node.js from nodejs.org / NodeSource, PHP from Ondřej Surý's builds — apt
has nothing to say when upstream ships a fix. This compares the installed
version with the project's own release list:

* Node.js: ``https://nodejs.org/dist/index.json`` (``"security": true``);
* PHP:     ``https://www.php.net/releases/index.php?json&version=X.Y&max=N``
  (``"tags": ["security"]``).

Cached for 12 h in kevward's cache directory, read-only, fail-soft: when the
list cannot be had, the caller reports the check as not done.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from pathlib import Path

from . import usn

NODE_INDEX = "https://nodejs.org/dist/index.json"
PHP_RELEASES = "https://www.php.net/releases/index.php?json&version={line}&max=100"
CACHE_TTL = 12 * 3600
_VER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")


def vtuple(v: str | None) -> tuple[int, int, int] | None:
    """(major, minor, patch) of ``v22.23.4`` / ``8.3.37-1+…`` / ``2:8.3.37``. Pure."""
    m = _VER.match(re.sub(r"^\d+:", "", str(v or "").strip()))
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def parse_node_index(data) -> list[dict]:
    """[{"version": "22.23.5", "security": True, "date": …}] from index.json. Pure."""
    out = []
    for r in data if isinstance(data, list) else []:
        if isinstance(r, dict) and vtuple(r.get("version")):
            out.append({"version": str(r["version"]).lstrip("v"),
                        "security": bool(r.get("security")), "date": r.get("date")})
    return out


def parse_php_releases(data) -> list[dict]:
    """The same from php.net's releases JSON: one release object (has
    ``version``) or {version: release}. ``security`` is None when the data
    carries no tags at all. Pure."""
    if not isinstance(data, dict):
        return []
    items = [data] if "version" in data else [
        {**v, "version": v.get("version") or k} for k, v in data.items() if isinstance(v, dict)]
    out = []
    for r in items:
        if not vtuple(r.get("version")):
            continue
        tags = r.get("tags")
        out.append({"version": str(r["version"]),
                    "security": ("security" in tags) if isinstance(tags, list) else None,
                    "date": r.get("date")})
    return out


def behind(installed: str, releases: list[dict], same_minor: bool = False) -> dict | None:
    """Newer releases on the installed line (same major; same major.minor when
    ``same_minor``): {"latest": "22.24.1", "security": "22.24.0" or None,
    "security_releases": 2, "security_known": bool}, or None when up to date.

    ``security`` is the NEWEST security release on the line (#407): an older
    one does not carry the fixes of the later ones, so it is never the version
    to recommend. Pure."""
    cur = vtuple(installed)
    if not cur:
        return None
    line = cur[:2] if same_minor else cur[:1]
    newer = [r for r in releases
             if (t := vtuple(r["version"])) and t[:len(line)] == line and t > cur]
    if not newer:
        return None
    newer.sort(key=lambda r: vtuple(r["version"]))
    sec = [r for r in newer if r.get("security")]
    return {"latest": newer[-1]["version"],
            "security": sec[-1]["version"] if sec else None,
            "security_releases": len(sec),
            "security_known": any(r.get("security") is not None for r in newer)}


def _cache_file(name: str) -> Path | None:
    d = usn._write_dir()
    return d / name if d else None


def _get_json(url: str, cache_name: str, timeout: float = 10):
    """JSON from ``url`` through a 12 h cache; a stale cache when offline;
    None when neither. Never raises."""
    cp = _cache_file(cache_name)
    try:
        if cp and cp.is_file() and time.time() - cp.stat().st_mtime < CACHE_TTL:
            return json.loads(cp.read_text())
    except (OSError, ValueError):
        pass
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "kevward"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        try:
            return json.loads(cp.read_text()) if cp and cp.is_file() else None
        except (OSError, ValueError):
            return None
    if cp is not None:
        try:
            cp.write_text(json.dumps(data))
        except OSError:
            pass
    return data


def node_releases() -> list[dict] | None:
    data = _get_json(NODE_INDEX, "upstream-node-index.json")
    return parse_node_index(data) if data is not None else None


def php_releases(line: str) -> list[dict] | None:
    if not re.fullmatch(r"\d+\.\d+", line or ""):
        return None
    data = _get_json(PHP_RELEASES.format(line=line), f"upstream-php-{line}.json")
    return parse_php_releases(data) if data is not None else None
