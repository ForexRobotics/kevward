# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Which Ubuntu Security Notice a pending security update is (#390).

The "advisories" link of a security_update finding used to open Ubuntu's
notice search for the source package, so the report showed no USN number and
no CVEs. This looks up the package's recent notices
(``https://ubuntu.com/security/notices.json?details=<source>&release=<codename>``)
and picks the one whose source version on this release is exactly the update
apt offers. Cached (12h), bounded (count and time budget), read-only and
fail-soft: on any error the finding keeps the search link.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from dataclasses import replace
from pathlib import Path

from . import usn

NOTICES_URL = ("https://ubuntu.com/security/notices.json?details={source}"
               "&release={codename}&limit=10")
NOTICE_PAGE = "https://ubuntu.com/security/notices/{id}"
CACHE_TTL = 12 * 3600
MAX_LOOKUPS = 20
BUDGET_S = 20.0
_SAFE = re.compile(r"^[a-z0-9][a-z0-9.+-]*$")
_USN = re.compile(r"^(USN|LSN)-\d+-\d+$")
_CVE = re.compile(r"^CVE-\d{4}-\d+$")


def match(data: dict | None, source: str, codename: str, version: str) -> dict | None:
    """The notice in ``data`` that ships ``source`` ``version`` on ``codename``:
    ``{"id": "USN-9796-1", "cves": [...]}``, or None. Pure."""
    for n in (data or {}).get("notices") or []:
        try:
            pkgs = (n.get("release_packages") or {}).get(codename) or []
            hit = any(p.get("name") == source and p.get("version") == version
                      and p.get("is_source", True) for p in pkgs)
        except AttributeError:
            continue
        nid = str(n.get("id") or "")
        if not hit or not _USN.match(nid):
            continue
        cves = []
        for c in n.get("cves") or []:
            cid = c.get("id") if isinstance(c, dict) else c
            if isinstance(cid, str) and _CVE.match(cid) and cid not in cves:
                cves.append(cid)
        return {"id": nid, "cves": cves}
    return None


def related(data: dict | None, codename: str, cves: list[str]) -> str | None:
    """Ubuntu's notice on ``codename`` that names any of ``cves`` (for a
    non-Ubuntu build of the same source, #462). Pure."""
    want = set(cves or [])
    for n in (data or {}).get("notices") or []:
        nid = str(n.get("id") or "") if isinstance(n, dict) else ""
        if not _USN.match(nid) or codename not in (n.get("release_packages") or {}):
            continue
        ids = {c.get("id") if isinstance(c, dict) else c for c in n.get("cves") or []}
        if want & ids:
            return nid
    return None


def related_lookup(source: str, codename: str, cves: list[str]) -> str | None:
    """``related`` over the cached (or freshly fetched) notices. Never raises."""
    if not (_SAFE.match(source or "") and _SAFE.match(codename or "")):
        return None
    cp = _cache_file(source, codename)
    rid = related(_read(cp, True), codename, cves)
    if rid:
        return rid
    try:
        data = fetch(source, codename)
    except Exception:
        return related(_read(cp, False), codename, cves)
    if cp is not None:
        try:
            cp.write_text(json.dumps(data))
        except OSError:
            pass
    return related(data, codename, cves)


def _not_ubuntu(origin: str | None) -> bool:
    names = [p.strip().split(":", 1)[0]
             for p in re.sub(r"\s*\[[^\]]*\]\s*$", "", origin or "").split(",") if p.strip()]
    return bool(names) and "Ubuntu" not in names


def _cache_file(source: str, codename: str) -> Path | None:
    d = usn._write_dir()
    return (d / f"notices-{codename}-{source}.json") if d else None


def _read(cp: Path | None, fresh_only: bool) -> dict | None:
    try:
        if cp and cp.is_file() and (not fresh_only
                                    or time.time() - cp.stat().st_mtime < CACHE_TTL):
            return json.loads(cp.read_text())
    except (OSError, ValueError):
        pass
    return None


def fetch(source: str, codename: str, timeout: float = 8) -> dict | None:
    """Notices JSON for ``source`` on ``codename`` (network, no cache)."""
    url = NOTICES_URL.format(source=urllib.parse.quote(source),
                             codename=urllib.parse.quote(codename))
    req = urllib.request.Request(url, headers={"User-Agent": "kevward"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8"))


def lookup(source: str, codename: str, version: str) -> dict | None:
    """The notice for this update: from a fresh cache when it has it, else
    from ubuntu.com (a new notice may be newer than the cache), else from a
    stale cache. Never raises."""
    if not (_SAFE.match(source or "") and _SAFE.match(codename or "") and version):
        return None
    cp = _cache_file(source, codename)
    hit = match(_read(cp, True), source, codename, version)
    if hit:
        return hit
    try:
        data = fetch(source, codename)
    except Exception:
        return match(_read(cp, False), source, codename, version)
    if cp is not None:
        try:
            cp.write_text(json.dumps(data))
        except OSError:
            pass
    hit = match(data, source, codename, version)
    # #431: Ubuntu answered, but no notice carries this version (yet)
    return hit or ({"id": None, "cves": []} if isinstance(data, dict) else None)


PRIORITIES = ["negligible", "low", "medium", "high", "critical"]
VECTORS = ["network", "adjacent", "local", "physical"]
MAX_CVES_PER_UPDATE = 5
MAX_CVE_LOOKUPS = 40


def cve_traits(cve_jsons) -> tuple[str | None, list[str]]:
    """Highest Ubuntu priority and the attack vectors over these per-CVE
    JSONs (``ubuntu.com/security/cves/<id>.json``). Pure."""
    pri, vec = None, set()
    for d in cve_jsons:
        if not isinstance(d, dict):
            continue
        p = str(d.get("priority") or "").lower()
        if p in PRIORITIES and (pri is None or PRIORITIES.index(p) > PRIORITIES.index(pri)):
            pri = p
        try:
            av = str(d["impact"]["baseMetricV3"]["cvssV3"]["attackVector"]).lower()
        except (KeyError, TypeError):
            continue
        if av == "adjacent_network":
            av = "adjacent"
        if av in VECTORS:
            vec.add(av)
    return pri, [v for v in VECTORS if v in vec]


def enrich(services, codename: str | None = None) -> None:
    """Give security_update findings with a source package their USN and CVEs
    (in place). Bounded by MAX_LOOKUPS and BUDGET_S; never raises."""
    try:
        codename = codename if codename is not None else usn.host_codename()
        if not codename:
            return
        start, done, seen, traits, looked = time.monotonic(), 0, {}, {}, [0]

        def _traits(cves):
            key = tuple(cves[:MAX_CVES_PER_UPDATE])
            if key not in traits:
                js = []
                for c in key:
                    if looked[0] >= MAX_CVE_LOOKUPS or time.monotonic() - start > BUDGET_S:
                        js.append(usn.cached_cve(c))
                        continue
                    looked[0] += 1
                    js.append(usn.fetch_cve(c))
                traits[key] = cve_traits(js)
            return traits[key]
        for svc in services:
            for i, f in enumerate(svc.findings):
                if (getattr(f.kind, "value", f.kind) != "security_update"
                        or not f.source_package or not f.fixed_version):
                    continue
                if _not_ubuntu(f.origin):
                    # #462: a Surý build has no USN of its own; name Ubuntu's notice
                    # for the same CVEs as related, keep the changelog's CVEs.
                    if f.cves and done < MAX_LOOKUPS and time.monotonic() - start <= BUDGET_S:
                        done += 1
                        rid = related_lookup(f.source_package, codename, f.cves)
                        if rid:
                            svc.findings[i] = replace(f, related_advisory=rid)
                    continue
                key = (f.source_package, f.fixed_version)
                if key not in seen:
                    if done >= MAX_LOOKUPS or time.monotonic() - start > BUDGET_S:
                        continue
                    done += 1
                    seen[key] = lookup(f.source_package, codename, f.fixed_version)
                n = seen[key]
                if n and n.get("id") is None:     # #431: no USN for this version yet
                    svc.findings[i] = replace(f, advisory="none")
                elif n:
                    pri, vec = _traits(n["cves"]) if n["cves"] else (None, [])
                    svc.findings[i] = replace(f, advisory=n["id"], cves=list(n["cves"]),
                                              url=NOTICE_PAGE.format(id=n["id"]),
                                              priority=pri, attack_vectors=vec)
    except Exception:
        return
