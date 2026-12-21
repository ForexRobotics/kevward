# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Installed packages that come from a deprecated or frozen repository (#396).

When a third-party repository is retired, its maintainer usually marks the
Release file: the ondrej/php PPA's Label became "PPA for PHP (deprecated)" or
"Use https://packages.sury.org/php/ instead". apt keeps working, there are
simply no new versions, so a host on such a repository looks "up to date"
while it no longer gets security fixes. This reads apt's own list files
(no network), matches installed versions against the retired repository's
Packages index, and says so — naming the PHP-FPM that is serving, if it is
one of them. Read-only.
"""

from __future__ import annotations

import glob
import gzip
import os
import re

from .model import Finding, FindingKind, Severity

APT_LISTS = "/var/lib/apt/lists"
_RETIRED = re.compile(r"\bdeprecated\b|\bobsolete\b|\bfrozen\b|\binstead\b|^\s*use\s+https?://",
                      re.IGNORECASE)
_URL = re.compile(r"https?://[\w.-]+(?:/[\w./~+-]*)?")
_SHOWN = 8


def parse_release(text: str) -> dict[str, str]:
    """Origin / Label / Suite / Codename of an (In)Release file. Pure."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        if line.startswith((" ", "\t")) or ":" not in line:
            if line.strip() == "" and out:
                break   # end of the header paragraph
            continue
        k, _, v = line.partition(":")
        if k in ("Origin", "Label", "Suite", "Codename"):
            out[k] = v.strip()
    return out


def is_retired(rel: dict[str, str]) -> bool:
    """Does this Release say the repository is retired? Pure."""
    return any(_RETIRED.search(rel.get(k) or "") for k in ("Label", "Origin"))


def parse_packages(text: str) -> set[tuple[str, str]]:
    """(Package, Version) pairs of a Packages index. Pure."""
    out, pkg = set(), None
    for line in (text or "").splitlines():
        if line.startswith("Package:"):
            pkg = line.split(":", 1)[1].strip()
        elif line.startswith("Version:") and pkg:
            out.add((pkg, line.split(":", 1)[1].strip()))
        elif not line.strip():
            pkg = None
    return out


def _read(path: str) -> str:
    try:
        if path.endswith(".gz"):
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def retired_repos(lists_dir: str = APT_LISTS) -> list[dict]:
    """Each retired repository apt knows: {"name", "label", "origin",
    "packages": {(pkg, ver)}}. Read-only."""
    out = []
    for rel_path in sorted(glob.glob(os.path.join(lists_dir, "*Release"))):
        base = os.path.basename(rel_path)
        if base.endswith(".gpg"):
            continue
        rel = parse_release(_read(rel_path))
        if not is_retired(rel):
            continue
        prefix = rel_path[: -len("InRelease")] if base.endswith("InRelease") \
            else rel_path[: -len("Release")]
        pkgs: set[tuple[str, str]] = set()
        for idx in glob.glob(prefix + "*_Packages") + glob.glob(prefix + "*_Packages.gz"):
            pkgs |= parse_packages(_read(idx))
        name = os.path.basename(prefix).rstrip("_").replace("_", "/")
        out.append({"name": name, "label": rel.get("Label", ""),
                    "origin": rel.get("Origin", ""), "packages": pkgs})
    return out


def running_fpm(proc_root: str = "/proc") -> set[str]:
    """Packages of the PHP-FPM masters that run (``php-fpm8.3`` →
    ``php8.3-fpm``). Read-only."""
    out = set()
    for comm in glob.glob(os.path.join(proc_root, "[0-9]*", "comm")):
        name = _read(comm).strip()
        m = re.fullmatch(r"php-fpm(\d+\.\d+)", name)
        if m:
            out.add(f"php{m.group(1)}-fpm")
    return out


def findings(repos: list[dict], installed: set[tuple[str, str]],
             fpm: set[str] | None = None, service: str = "apt") -> list[Finding]:
    """MEDIUM per retired repository that installed package versions come
    from. Pure."""
    out = []
    for repo in repos:
        mine = sorted(p for p, v in installed if (p, v) in repo["packages"])
        if not mine:
            continue
        why = repo["label"] or repo["origin"]
        shown = ", ".join(mine[:_SHOWN]) + (f" (+{len(mine) - _SHOWN} more)"
                                            if len(mine) > _SHOWN else "")
        serving = sorted((fpm or set()) & set(mine))
        title = (f"{len(mine)} package(s) come from a deprecated repository "
                 f"({why}); no more security updates")
        if serving:
            title += f" — the PHP-FPM in use ({', '.join(serving)}) is one of them"
        moved = _URL.search(why)
        detail = (f"Repository {repo['name']} is marked as retired (Label/Origin: "
                  f"\"{why}\"). apt still sees it, but it gets no new versions, so these "
                  f"packages look up to date while security fixes go elsewhere: {shown}. ")
        detail += (f"Move to {moved.group(0)} and run the update."
                   if moved else "Move to the repository that replaced it and run the update.")
        fix = ("apt.repo.ondrej-php-to-sury"
               if re.search(r"ondrej[/_]php", repo["name"]) else None)
        if fix:
            detail += (" kevward can do the move: remediation " + fix
                       + " (`kevward remediate " + fix + "`, or remediate.apply from the "
                       "console). Accepting the new label with "
                       "--allow-releaseinfo-change-label keeps you on the frozen PPA.")
        out.append(Finding(service=service, kind=FindingKind.CONFIG,
                           severity=Severity.MEDIUM, title=title, detail=detail,
                           packages=mine, remediation=fix))
    return out


def host_findings(service: str = "apt", lists_dir: str = APT_LISTS) -> list[Finding]:
    """The findings for this host. Never raises."""
    try:
        repos = retired_repos(lists_dir)
        if not repos:
            return []
        from .plugins._apt import installed_by_source

        installed = {(p, v) for items in installed_by_source().values() for p, v in items}
        return findings(repos, installed, running_fpm(), service)
    except Exception:
        return []
