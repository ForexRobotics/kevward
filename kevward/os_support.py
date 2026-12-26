# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""How long this OS release gets security updates, and an alert as the end
nears (#464).

Dates come from distro-info-data (``/usr/share/distro-info/{ubuntu,debian}.csv``,
updated by apt); a built-in copy is used only when it cannot be read.

- Ubuntu: standard support ends at ``eol-server``; with Ubuntu Pro's ESM
  (esm-infra enabled per ``pro status``) at ``eol-esm``.
- Debian: security updates continue through Debian LTS (``eol-lts``) after
  the regular ``eol``; LTS is free, so ``eol-lts`` is the end.

The finding grows as the end nears: LOW from 6 months, MEDIUM from 3 months,
HIGH from 1 month and after the end (every report). Whether to upgrade, buy
extended support or accept the risk is decided in the console; the finding's
``ident`` stays the same so it can be marked there.
"""

from __future__ import annotations

import csv
import io
import json
import os
from datetime import date

from .model import Finding, FindingKind, Severity

DISTRO_INFO = "/usr/share/distro-info/{}.csv"
#: Copied from distro-info-data 2026.10.12; used only when the CSV is missing.
BUILTIN = {
    "ubuntu": """version,codename,series,created,release,eol,eol-server,eol-esm
20.04 LTS,Focal Fossa,focal,2019-10-17,2020-04-23,2025-05-29,2025-05-29,2030-04-23
22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,2027-06-01,2027-06-01,2032-04-21
24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31,2029-05-31,2034-04-25
26.04 LTS,Resolute Raccoon,resolute,2025-10-09,2026-04-23,2031-05-29,2031-05-29,2036-04-23
""",
    "debian": """version,codename,series,created,release,eol,eol-lts,eol-elts
11,Bullseye,bullseye,2019-07-06,2021-08-14,2024-08-14,2026-08-31,2031-06-30
12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-06-30,2033-06-30
13,Trixie,trixie,2023-06-10,2025-08-09,2028-08-09,2030-06-30,2035-06-30
""",
}
LOW_DAYS, MEDIUM_DAYS, HIGH_DAYS = 182, 90, 30


def _d(s) -> date | None:
    try:
        return date.fromisoformat(str(s).strip())
    except ValueError:
        return None


def release_row(distro: str, codename: str, root: str = "/") -> tuple[dict | None, str]:
    """(the CSV row for ``codename``, source) — source is "distro-info" or "builtin"."""
    path = os.path.join(root, DISTRO_INFO.format(distro).lstrip("/"))
    for source, text in (("distro-info", None), ("builtin", BUILTIN.get(distro))):
        if text is None:
            try:
                text = open(path, encoding="utf-8").read()
            except OSError:
                continue
        for row in csv.DictReader(io.StringIO(text)):
            if (row.get("series") or "").strip() == codename:
                return row, source
    return None, ""


def pro_esm(run) -> bool:
    """Ubuntu Pro attached with esm-infra enabled (``pro status --format json``)."""
    r = run(["pro", "status", "--format", "json"], timeout=30)
    try:
        d = json.loads(r.out or "")
    except ValueError:
        return False
    if not d.get("attached"):
        return False
    return any(s.get("name") == "esm-infra" and s.get("status") == "enabled"
               for s in d.get("services") or [] if isinstance(s, dict))


def status(os_info: dict, *, today: date | None = None, root: str = "/",
           esm: bool = False) -> dict | None:
    """The support picture for ``os_info`` ({id, version, codename, name}). Pure
    apart from reading the CSV."""
    distro, codename = (os_info.get("id") or "").lower(), os_info.get("codename") or ""
    if distro not in ("ubuntu", "debian") or not codename:
        return None
    row, source = release_row(distro, codename, root)
    if row is None:
        return {"id": distro, "codename": codename, "known": False}
    today = today or date.today()
    out = {"id": distro, "codename": codename, "version": os_info.get("version", ""),
           "name": os_info.get("name", ""), "known": True, "source": source}
    if distro == "ubuntu":
        std, ext = _d(row.get("eol-server") or row.get("eol")), _d(row.get("eol-esm"))
        out.update(standard_end=str(std) if std else None, esm_end=str(ext) if ext else None,
                   pro_esm=esm, lts=("LTS" in (row.get("version") or "")))
        end = ext if (esm and ext) else std
        out["covered_by"] = "esm" if (esm and ext) else "standard"
    else:
        reg, lts = _d(row.get("eol")), _d(row.get("eol-lts"))
        out.update(regular_end=str(reg) if reg else None, lts_end=str(lts) if lts else None)
        end = lts or reg
        out["covered_by"] = "lts" if (lts and reg and today > reg) else "regular"
    out["end"] = str(end) if end else None
    out["days_left"] = (end - today).days if end else None
    return out


def _severity(days: int | None) -> Severity | None:
    if days is None or days > LOW_DAYS:
        return None
    if days > MEDIUM_DAYS:
        return Severity.LOW
    if days > HIGH_DAYS:
        return Severity.MEDIUM
    return Severity.HIGH


def findings(st: dict | None) -> list[Finding]:
    if not st or not st.get("known"):
        return []
    days = st.get("days_left")
    sev = _severity(days)
    if sev is None:
        return []
    name = st.get("name") or f"{st['id']} {st['codename']}"
    what = {"esm": "Ubuntu Pro (ESM) support", "standard": "standard support",
            "lts": "Debian LTS support", "regular": "security support"}[st["covered_by"]]
    if days < 0:
        title = f"{name}: {what} ended {-days} day(s) ago ({st['end']})"
    else:
        title = f"{name}: {what} ends in {days} day(s) ({st['end']})"
    opts = ["upgrade to the next LTS release (`kevward upgrade-check` shows what changes)"]
    if st["id"] == "ubuntu" and st["covered_by"] == "standard" and st.get("esm_end"):
        opts.append(f"attach Ubuntu Pro for ESM security updates until {st['esm_end']}")
    opts.append("or record the accepted risk and its end date in the console")
    return [Finding(service="os", kind=FindingKind.CONFIG, severity=sev, title=title,
                    detail="After that date no security updates arrive for this release. "
                           "Choose: " + "; ".join(opts) + ".",
                    ident=f"os:eol:{st['id']}:{st['codename']}")]
