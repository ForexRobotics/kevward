# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Unpatched kernel CVEs that undermine the host firewall (#334).

kevward only matches CVEs that are in CISA KEV. A kernel bug that lets traffic
slip past nftables can sit unfixed for weeks with no KEV entry and no USN, and
the report would say nothing, although kevward's firewall depends on exactly
that code. This is a small, maintained watch list of such CVEs, checked
against Ubuntu's per-CVE data (``integrations.usn``) for the running kernel's
source package:

* no fix for this release yet (``needs-triage``, ``needed``, ``pending``,
  ``deferred``, ``ignored``) → a finding in the firewall section: INFO, or LOW
  when the CVE is IPv6-related and the host has a global IPv6 address;
* a fixed version exists → nothing here: an installed-but-old kernel is a
  normal ``security_update`` finding, and once installed it is fixed;
* ``not-affected`` / no data / lookup failure / Debian → nothing.

Maintainers add entries; each needs a public source.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Finding, FindingKind, Severity


@dataclass(frozen=True)
class WatchEntry:
    cve: str
    why: str            # one line: what it lets an attacker do to the firewall
    ipv6: bool          # only reachable over IPv6
    source: str         # public reference (https)
    added: str          # YYYY-MM-DD


WATCH: tuple[WatchEntry, ...] = (
    WatchEntry(
        cve="CVE-2026-139281",
        why="netfilter conntrack IPv6 fragment reassembly (u8 offset overflow): "
            "traffic can slip past stateful nftables rules",
        ipv6=True,
        source="https://ubuntu.com/security/CVE-2026-139281",
        added="2026-12-04",
    ),
)

#: Ubuntu statuses that leave this release exposed with no fixed version.
_NO_FIX = {"needs-triage", "needed", "pending", "deferred", "ignored"}


def kernel_status(data: dict | None, codename: str, src: str) -> str | None:
    """Ubuntu's status of a CVE for the running kernel's source package on this
    release (e.g. ``needed``), or None when there is no entry. Pure."""
    if not data or not codename or not src:
        return None
    for p in data.get("packages") or []:
        if (p.get("name") or "").strip() != src:
            continue
        for st in p.get("statuses") or []:
            rel = (st.get("release_codename") or st.get("release") or "").lower()
            if rel == codename:
                return (st.get("status") or "").lower() or None
    return None


def watch_findings(entries, lookup, *, codename: str, kernel: str, src: str,
                   global_ipv6: bool) -> list[Finding]:
    """Findings for watch-list CVEs with no fix for this kernel yet. ``lookup``
    returns Ubuntu's CVE JSON (or None). Pure apart from ``lookup``."""
    out: list[Finding] = []
    for e in entries:
        try:
            status = kernel_status(lookup(e.cve), codename, src)
        except Exception:  # noqa: BLE001 - a lookup must never break a report
            status = None
        if status not in _NO_FIX:
            continue
        low = e.ipv6 and global_ipv6
        reach = (f"; IPv6 reachable: {'yes' if global_ipv6 else 'no'}" if e.ipv6 else "")
        out.append(Finding(
            "firewall", FindingKind.VULNERABILITY, Severity.LOW if low else Severity.INFO,
            f"kernel {e.cve} unpatched (no fix for {codename} yet){reach}",
            detail=(f"{e.why}. Running kernel {kernel} ({src}); Ubuntu status: {status}. "
                    "The firewall's rules may not hold against it until a fixed "
                    f"kernel is out. Source: {e.source}"),
            cve=e.cve, current_version=kernel,
        ))
    return out


def kernel_cve_source(src: str) -> str:
    """The source name Ubuntu's CVE data uses for a kernel: signed images come
    from ``linux-signed[-flavour]``, the CVE data says ``linux[-flavour]``. Pure."""
    if src == "linux-signed":
        return "linux"
    if src.startswith("linux-signed-"):
        return "linux-" + src[len("linux-signed-"):]
    return src


def running_kernel_source() -> tuple[str, str]:
    """(``uname -r``, the running kernel's source package as Ubuntu's CVE data
    names it), or '' parts. The modules package is built from the kernel's own
    source (``linux``); the image may come from ``linux-signed``."""
    from .util import run

    r = run(["uname", "-r"], timeout=10)
    kernel = r.out.strip() if r.ok else ""
    if not kernel:
        return "", ""
    for pkg in (f"linux-modules-{kernel}", f"linux-image-{kernel}"):
        q = run(["dpkg-query", "-W", "-f=${source:Package}\\t${Package}", pkg], timeout=20)
        if q.ok and q.out.strip():
            src, _, name = q.out.strip().partition("\t")
            return kernel, kernel_cve_source((src or name).strip())
    return kernel, ""


def has_global_ipv6() -> bool:
    from .util import run

    r = run(["ip", "-6", "-o", "addr", "show", "scope", "global"], timeout=10)
    return r.ok and any(" inet6 " in f" {ln} " for ln in r.out.splitlines())


def host_findings() -> list[Finding]:
    """The watch list checked on this host. Never raises; [] off Ubuntu."""
    from .integrations import usn
    from .util import is_debian

    try:
        if is_debian():
            return []
        codename = usn.host_codename()
        kernel, src = running_kernel_source()
        if not (codename and src):
            return []
        return watch_findings(WATCH, usn.fetch_cve, codename=codename, kernel=kernel,
                              src=src, global_ipv6=has_global_ipv6())
    except Exception:  # noqa: BLE001
        return []
