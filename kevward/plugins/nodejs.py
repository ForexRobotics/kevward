# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Node.js: runtime EOL check + `npm audit` on configured projects.

Two layers:
  * the Node.js runtime itself (is this major line still in LTS/supported?)
  * each project's dependencies via `npm audit --json` (OSV-backed).
Report-only: kevward does not run `npm audit fix` for you.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from ..model import Finding, FindingKind, Severity
from ..plugin import ServicePlugin, register
from ..util import have, run
from ._eol import eol_phase

_DEFAULT_ROOTS = ["/var/www", "/srv", str(Path.home() / "website")]

# Node major line -> end-of-life (YYYY-MM). Even majors are LTS.
_NODE_EOL = {
    "16": "2023-09",
    "18": "2025-04",
    "20": "2026-04",
    "22": "2027-04",
    "24": "2028-04",
}

_SEV_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


def _find_node_projects(roots: list[str]) -> list[Path]:
    found: list[Path] = []
    for root in roots:
        r = Path(root)
        if not r.is_dir():
            continue
        for dirpath, dirnames, _filenames in os.walk(r):
            dirnames[:] = [d for d in dirnames if d not in {"node_modules", "vendor", ".git"}]
            p = Path(dirpath)
            if (p / "package.json").is_file():
                found.append(p)
                dirnames[:] = []
    return found


@register
class NodejsPlugin(ServicePlugin):
    name = "nodejs"
    supports_apply = False
    kev_terms = ["node.js", "nodejs"]
    roots: list[str] = _DEFAULT_ROOTS

    def detect(self) -> bool:
        return have("node")

    def version(self) -> str | None:
        res = run(["node", "-v"], timeout=15)
        return res.out.strip() if res.ok else None

    def check(self) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._runtime_check())
        findings.extend(self._upstream_check())
        for proj in _find_node_projects(self.roots):
            findings.extend(self._npm_audit(proj))
        return findings

    def _upstream_check(self) -> list[Finding]:
        """A newer security release on the installed major line (#153)."""
        from ..integrations import upstream

        v = self.version() or ""
        if not upstream.vtuple(v):
            return []
        origin, apt_newer = node_origin()
        if apt_newer:
            return []   # the apt layer already offers the update (#143 rule)
        return node_upstream_findings(self.name, v, upstream.node_releases(), origin)

    def _runtime_check(self) -> list[Finding]:
        v = self.version() or ""
        m = re.match(r"v?(\d+)\.", v)
        if not m:
            return []
        major = m.group(1)
        phase = eol_phase(_NODE_EOL[major]) if major in _NODE_EOL else None
        if not phase:
            return []
        after = phase == "after"
        return [
            Finding(
                service=self.name,
                kind=FindingKind.CONFIG,
                severity=Severity.MEDIUM if after else Severity.LOW,
                title=f"Node.js {v} {'end-of-life' if after else 'nearing end-of-life'} "
                f"~{_NODE_EOL[major]}",
                detail="Move to a current LTS line (even-numbered major) that "
                "still receives security updates.",
                current_version=v,
            )
        ]

    def _npm_audit(self, proj: Path) -> list[Finding]:
        if not have("npm") or not (proj / "package-lock.json").is_file():
            return []
        # Run inside the project: without cwd npm audited kevward's own working
        # directory and every project looked clean (#154).
        res = run(["npm", "audit", "--json"], timeout=120, cwd=proj)
        return npm_audit_findings(proj, res.out or res.err)


def npm_audit_findings(proj: Path, text: str) -> list[Finding]:
    """Findings from ``npm audit --json`` output for ``proj``. Pure.

    An error object or unreadable output becomes one INFO "not audited"
    finding instead of looking like "no vulnerabilities".
    """
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError, TypeError):
        data = None
    if not isinstance(data, dict) or "error" in data:
        err = data.get("error") if isinstance(data, dict) else None
        if isinstance(err, dict):
            why = err.get("summary") or err.get("code") or "npm error"
        else:
            why = (text or "no output").strip().splitlines()[0][:120] if text else "no output"
        return [
            Finding(
                service=f"npm:{proj.name}",
                kind=FindingKind.CONFIG,
                severity=Severity.INFO,
                title=f"npm audit could not run for {proj.name} (not checked)",
                detail=f"{proj}: {str(why)[:200]}",
            )
        ]
    out: list[Finding] = []
    for name, vuln in (data.get("vulnerabilities") or {}).items():
        sev = _SEV_MAP.get((vuln.get("severity") or "").lower(), Severity.MEDIUM)
        out.append(
            Finding(
                service=f"npm:{proj.name}",
                kind=FindingKind.VULNERABILITY,
                severity=sev,
                title=f"{name}: {vuln.get('severity')} severity advisory",
                detail=f"range: {vuln.get('range', '?')} (in {proj})",
            )
        )
    return out


def node_origin() -> tuple[str, bool]:
    """Where ``node`` comes from (apt package / nvm / tarball path) and whether
    apt has a newer candidate for that package. Read-only."""
    import shutil

    path = shutil.which("node")
    if not path:
        return "", False
    real = os.path.realpath(path)
    if "/.nvm/" in real:
        return f"nvm ({real})", False
    r = run(["dpkg", "-S", real], timeout=15)
    if not r.ok or ":" not in r.out:
        return f"not an apt package ({real})", False
    pkg = r.out.split(":", 1)[0].strip()
    pol = run(["apt-cache", "policy", pkg], timeout=30)
    inst = re.search(r"Installed:\s*(\S+)", pol.out or "")
    cand = re.search(r"Candidate:\s*(\S+)", pol.out or "")
    newer = bool(inst and cand and cand.group(1) not in (inst.group(1), "(none)"))
    src = "NodeSource" if "nodesource" in (inst.group(1) if inst else "") else "apt"
    return f"{src} package {pkg}", newer


def _n_sec(b: dict) -> str:
    n = b.get("security_releases") or 1
    return "a security release" if n == 1 else f"{n} security releases"


def node_upstream_findings(service: str, installed: str, releases: list[dict] | None,
                           origin: str = "") -> list[Finding]:
    """MEDIUM when a security release newer than ``installed`` is out on its
    major line; INFO "not checked" when the release list is unavailable (#153).
    Pure."""
    from ..integrations import upstream

    where = f" Installed from: {origin}." if origin else ""
    if releases is None:
        return [Finding(service=service, kind=FindingKind.CONFIG, severity=Severity.INFO,
                        title=f"Node.js {installed}: upstream security releases not checked "
                              "(nodejs.org/dist/index.json unavailable)",
                        detail="Without the release list kevward cannot tell whether a "
                               "security fix is out for this line." + where,
                        current_version=installed)]
    b = upstream.behind(installed, releases)
    if not b or not b["security"]:
        return []
    fix = b["security"]
    latest = f" (latest on the line: v{b['latest']})" if b["latest"] != fix else ""
    return [Finding(service=service, kind=FindingKind.SECURITY_UPDATE,
                    severity=Severity.MEDIUM,
                    title=f"Node.js {installed}: security release v{fix} available{latest}",
                    detail=(f"nodejs.org lists {_n_sec(b)} on this major line newer than "
                            f"the installed runtime; v{fix} is the newest and carries all their "
                            "fixes. Update to it (or later) the same way node was installed, "
                            "then restart the Node.js services." + where),
                    current_version=installed.lstrip("v"), fixed_version=fix,
                    url=f"https://nodejs.org/en/blog/release/v{fix}")]
