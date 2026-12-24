# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""php-fpm / php-cli: apt packages, EOL branches, and which FPM is in use.

Besides the apt layer this plugin answers, read-only (#85):
  * which PHP branches are on the host (CLI and every running phpX.Y-fpm),
    and whether any is past or near the end of security support, with the
    package origin (Ubuntu archive vs. a PPA);
  * which running FPM versions no nginx/Apache config references;
  * whether ``apt autoremove`` would remove an FPM that the web server uses.
"""

from __future__ import annotations

import re

from ..model import Finding, FindingKind, Severity
from ..plugin import register
from ..util import have, run
from . import _webserve as ws
from ._apt import AptServicePlugin
from ._eol import eol_phase

# Approximate PHP security-support end dates (YYYY-MM). Update as upstream moves.
_PHP_EOL = {
    "7.4": "2022-11",
    "8.0": "2023-11",
    "8.1": "2025-12",
    "8.2": "2026-12",
    "8.3": "2027-12",
    "8.4": "2028-12",
    "8.5": "2029-12",
}


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def php_findings(
    service: str,
    cli: str | None,
    running: list[str] | None,
    referenced: set[str] | None,
    autoremove: list[str] | None,
    origins: dict[str, str | None],
    today=None,
) -> list[Finding]:
    """EOL / unused-FPM / autoremove findings. Pure (all host data passed in)."""
    out: list[Finding] = []
    running = running or []
    versions = sorted(set(running) | ({cli} if cli else set()), key=_vkey)
    for v in versions:
        eol = _PHP_EOL.get(v)
        phase = eol_phase(eol, today=today) if eol else None
        if not phase:
            continue
        after = phase == "after"
        where = []
        if v in running:
            use = ("in use by the web server" if referenced and v in referenced
                   else "not referenced by the web server" if referenced is not None
                   else "running")
            where.append(f"php{v}-fpm ({use})")
        if v == cli:
            where.append("CLI")
        origin = origins.get(v)
        out.append(Finding(
            service=service,
            kind=FindingKind.CONFIG,
            severity=Severity.MEDIUM if after else Severity.LOW,
            title=f"PHP {v} {'past' if after else 'nearing'} end of security support ({eol})",
            detail=(f"{'; '.join(where)}. "
                    + (f"Package origin: {origin}. " if origin else "")
                    + "Upstream security fixes end " + eol + "; a PPA or distro may "
                    "backport longer, check the origin. Plan a move to a supported branch."),
            current_version=v,
            # #452: a running FPM the web server does not use can just be stopped
            remediation=(f"php.fpm.stop-unused-{v}" if v in running and referenced is not None
                         and v not in referenced else None),
        ))
    if referenced is not None and running:
        unused = [v for v in running if v not in referenced]
        if unused:
            shown = ", ".join(sorted(referenced, key=_vkey)) or "none"
            out.append(Finding(
                service=service,
                kind=FindingKind.CONFIG,
                severity=Severity.INFO,
                title="PHP-FPM running but not used by the web server: "
                      + ", ".join(unused),
                detail=f"nginx/Apache reference PHP {shown}. If nothing else uses "
                       "them, `systemctl disable --now php"
                       + "-fpm php".join(unused) + "-fpm` reduces attack surface "
                       "(remediation php.fpm.stop-unused-<version>).",
                remediation=(f"php.fpm.stop-unused-{unused[0]}" if len(unused) == 1 else None),
            ))
    if referenced and autoremove is not None:
        doomed = set(autoremove)
        for v in sorted(referenced, key=_vkey):
            if f"php{v}-fpm" in doomed:
                pkgs = sorted(p for p in doomed if p.startswith(f"php{v}"))
                out.append(Finding(
                    service=service,
                    kind=FindingKind.CONFIG,
                    severity=Severity.MEDIUM,
                    title=f"php{v}-fpm serves the web server but `apt autoremove` "
                          "would remove it",
                    detail="Marked as automatically installed. Keep it with "
                           f"`sudo apt-mark manual {' '.join(pkgs)}`.",
                ))
    return out


@register
class PhpPlugin(AptServicePlugin):
    name = "php"
    packages = ["php", "php-fpm", "php-cli", "php-common"]
    service_unit = "php-fpm.service"
    kev_terms = ["php"]

    def check(self) -> list[Finding]:
        findings = super().check()
        running = ws.running_fpm()
        cli = self._php_minor()
        nginx_present = have("nginx")
        apache_text = ws.apache_conf_text()
        referenced = ws.referenced_versions(
            ws.nginx_dump() if nginx_present else None, apache_text,
            nginx_present, apache_text is not None)
        need_origin = [v for v in sorted(set(running or []) | ({cli} if cli else set()))
                       if v in _PHP_EOL and eol_phase(_PHP_EOL[v])]
        origins = {v: ws.package_origin(f"php{v}-fpm" if v in (running or [])
                                        else f"php{v}-cli") for v in need_origin}
        autorm = ws.autoremovable() if referenced else None
        findings.extend(php_findings(self.name, cli, running, referenced, autorm, origins))
        try:   # Surý builds vs php.net's security releases (#398)
            findings.extend(self._upstream_check(cli, running or [], apache_text))
        except Exception:
            pass
        return findings

    def _upstream_check(self, cli, running, apache_text) -> list[Finding]:
        from ..integrations import upstream

        out: list[Finding] = []
        for v in sorted(set(running) | ({cli} if cli else set()), key=_vkey):
            pkg = f"php{v}-fpm" if v in running else f"php{v}-cli"
            inst, cand = _apt_versions(pkg)
            if not inst or "deb.sury.org" not in inst:
                continue   # Ubuntu's builds take fixes as backports: no upstream compare
            if cand and cand != inst:
                continue   # apt already offers a newer build (apt layer reports it)
            cond = php_conditions(v, apache_text, jit_state(v))
            out.extend(php_upstream_findings(self.name, v, inst, upstream.php_releases(v),
                                             pkg, cond))
        return out

    @staticmethod
    def _php_minor() -> str | None:
        res = run(["php", "-v"], timeout=15)
        if not res.ok:
            return None
        m = re.search(r"PHP (\d+\.\d+)", res.out)
        return m.group(1) if m else None


def _apt_versions(pkg: str) -> tuple[str | None, str | None]:
    """(installed, candidate) from ``apt-cache policy``. Read-only."""
    r = run(["apt-cache", "policy", pkg], timeout=30)
    if not r.ok:
        return None, None
    inst = re.search(r"Installed:\s*(\S+)", r.out)
    cand = re.search(r"Candidate:\s*(\S+)", r.out)
    i = inst.group(1) if inst and inst.group(1) != "(none)" else None
    c = cand.group(1) if cand and cand.group(1) != "(none)" else None
    return i, c


def parse_jit(ini_texts: list[str]) -> str | None:
    """"on" / "off" for the OPcache JIT over these ini files (later wins),
    None when nothing sets it. JIT runs only with opcache on, a non-zero
    jit_buffer_size and opcache.jit not off/disable/0. Pure."""
    vals: dict[str, str] = {}
    for text in ini_texts:
        for line in (text or "").splitlines():
            m = re.match(r"\s*(opcache\.(?:enable|jit|jit_buffer_size))\s*=\s*\"?([^\";]*)",
                         line)
            if m:
                vals[m.group(1)] = m.group(2).strip().lower()
    if "opcache.jit_buffer_size" not in vals and "opcache.jit" not in vals:
        return None
    buf = vals.get("opcache.jit_buffer_size", "0")
    if vals.get("opcache.enable", "1") in ("0", "off", "false") \
            or re.fullmatch(r"0+[kmg]?", buf) \
            or vals.get("opcache.jit", "tracing") in ("0", "off", "disable", "false"):
        return "off"
    return "on"


def jit_state(v: str, root: str = "/etc/php") -> str | None:
    """JIT of the FPM (else CLI) SAPI of PHP ``v`` from its ini files."""
    import glob
    import os

    for sapi in ("fpm", "cli"):
        base = os.path.join(root, v, sapi)
        files = [os.path.join(base, "php.ini")] + sorted(
            glob.glob(os.path.join(base, "conf.d", "*.ini")))
        texts = []
        for f in files:
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    texts.append(fh.read())
            except OSError:
                continue
        if texts:
            return parse_jit(texts)
    return None


def php_conditions(v: str, apache_text: str | None, jit: str | None) -> str:
    """"mod_php: not loaded; OPcache JIT: off" — the settings advisories often
    hinge on, like SSHole's n/a (config). Pure."""
    bits = []
    if apache_text is not None:
        mod = re.search(rf"php{re.escape(v)}_module|libphp{re.escape(v)}", apache_text)
        bits.append(f"mod_php: {'loaded' if mod else 'not loaded'}")
    if jit:
        bits.append(f"OPcache JIT: {jit}")
    return "; ".join(bits)


def php_upstream_findings(service: str, line: str, installed: str,
                          releases: list[dict] | None, pkg: str = "",
                          conditions: str = "") -> list[Finding]:
    """For a Surý build: MEDIUM when php.net has a newer security release on
    the same X.Y line, LOW when it has a newer release whose security status
    the data does not give, INFO when the list is unavailable (#398). Pure."""
    from ..integrations import upstream

    t = upstream.vtuple(installed)
    if not t:
        return []
    up = ".".join(map(str, t))
    cond = f" Conditions on this host: {conditions}." if conditions else ""
    if releases is None:
        return [Finding(service=service, kind=FindingKind.CONFIG, severity=Severity.INFO,
                        title=f"PHP {up} ({pkg or line}): upstream security releases not "
                              "checked (php.net unavailable)",
                        detail="Without php.net's release list kevward cannot tell whether "
                               "a security release is out for this line." + cond,
                        current_version=installed)]
    b = upstream.behind(up, releases, same_minor=True)
    if not b:
        return []
    url = f"https://www.php.net/ChangeLog-{t[0]}.php#{b['security'] or b['latest']}"
    detail = (f"{pkg or 'PHP'} {installed} is a Surý build; php.net has released "
              f"{b['security'] or b['latest']} on the {line} line and no newer build is "
              "offered by apt yet. Update once packages.sury.org has it (the old "
              "ondrej/php PPA no longer receives builds)." + cond)
    if b["security"]:
        return [Finding(service=service, kind=FindingKind.SECURITY_UPDATE,
                        severity=Severity.MEDIUM,
                        title=f"PHP {up} behind upstream security release {b['security']}",
                        detail=detail, current_version=installed, fixed_version=b["security"],
                        url=url, packages=[pkg] if pkg else [])]
    if b["security_known"]:
        return []   # newer, but not a security release
    return [Finding(service=service, kind=FindingKind.CONFIG, severity=Severity.LOW,
                    title=f"PHP {up} behind upstream release {b['latest']} "
                          "(security status not given)",
                    detail=detail, current_version=installed, fixed_version=b["latest"],
                    url=url, packages=[pkg] if pkg else [])]
