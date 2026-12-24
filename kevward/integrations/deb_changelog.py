# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""CVEs a pending update fixes, from the new package's own Debian changelog (#452).

For repositories that publish no security notices (packages.sury.org /
ondrej/php): a revision-only update such as ``8.1.34-14 → 8.1.34-20`` carries
the fixes Surý backports, and its ``changelog.Debian.gz`` names them. The
.deb is fetched with ``apt-get download`` into a private temporary directory
and unpacked there with ``dpkg-deb -x``; nothing is installed, and the
directory is removed. Results are cached per package version (a version's
changelog never changes).
"""

from __future__ import annotations

import glob
import gzip
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from ..util import run
from .php_releases import SYSTEM_CACHE_DIR

_ENTRY = re.compile(r"^(\S+) \(([^)\s]+)\)\s")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


def parse_changelog(text: str) -> list[tuple[str, list[str]]]:
    """[(version, [CVE ids in that entry])], newest first. Pure."""
    out: list[tuple[str, list[str]]] = []
    for ln in text.splitlines():
        m = _ENTRY.match(ln)
        if m:
            out.append((m.group(2), []))
        elif out:
            for c in _CVE.findall(ln):
                if c not in out[-1][1]:
                    out[-1][1].append(c)
    return out


def cves_between(entries, cur: str, new: str) -> list[str]:
    """CVEs of the entries newer than ``cur`` up to ``new``. Pure."""
    from .usn import deb_compare

    seen: list[str] = []
    for ver, cves in entries:
        if deb_compare(ver, cur) > 0 and deb_compare(ver, new) <= 0:
            seen += [c for c in cves if c not in seen]
    return sorted(seen)


def _cache_path() -> Path:
    if os.access(SYSTEM_CACHE_DIR, os.W_OK):
        return SYSTEM_CACHE_DIR / "changelog-cves.json"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "kevward" / "changelog-cves.json"


def _load(p: Path) -> dict:
    try:
        d = json.loads(p.read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def fetch_entries(pkg: str, new: str, runner=run) -> list | None:
    """Changelog entries of ``pkg=new`` (downloaded, never installed); None on failure."""
    tmp = tempfile.mkdtemp(prefix="kevward-changelog-")
    try:
        r = runner(["apt-get", "download", "-q", f"{pkg}={new}"], timeout=180, cwd=tmp)
        debs = glob.glob(os.path.join(tmp, "*.deb"))
        if r.rc != 0 or not debs:
            return None
        x = os.path.join(tmp, "x")
        if runner(["dpkg-deb", "-x", debs[0], x], timeout=120).rc != 0:
            return None
        cands = [os.path.join(x, "usr/share/doc", pkg, "changelog.Debian.gz")] + sorted(
            glob.glob(os.path.join(x, "usr/share/doc/*/changelog.Debian.gz")))
        for c in cands:
            if os.path.isfile(c) and not os.path.islink(c):
                with gzip.open(c, "rt", errors="replace") as fh:
                    return parse_changelog(fh.read(4 * 1024 * 1024))
        return None
    except OSError:
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def changelog_cves(pkg: str, cur: str, new: str, *, runner=run,
                   cache: Path | None = None) -> list[str] | None:
    """CVEs fixed between ``cur`` and ``new`` per the new package's changelog;
    None when the changelog could not be read."""
    p = cache or _cache_path()
    d = _load(p)
    key = f"{pkg}={new}"
    entries = d.get(key)
    if entries is None:
        entries = fetch_entries(pkg, new, runner=runner)
        if entries is None:
            return None
        d[key] = entries
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            if len(d) > 200:
                d = dict(list(d.items())[-200:])
            p.write_text(json.dumps(d))
        except OSError:
            pass
    return cves_between(entries, cur, new)
