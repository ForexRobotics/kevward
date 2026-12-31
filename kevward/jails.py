# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""fail2ban jails beyond sshd (#472): web, PHP and mail entrances, and recidive.

- kevward only writes its own files, ``/etc/fail2ban/jail.d/kevward-jail-<jail>.local``,
  and only for jails in ``[fail2ban] jails`` whose service runs here and whose
  log file is there (and was written in the last 30 days). It never edits a jail
  you define yourself (in jail.local or another jail.d file): such a jail is
  "yours" in the plan.
- Filters are fail2ban's own (``filter.d``); kevward adds no regexes.
- ``apply`` checks the files with ``fail2ban-client -t``, reloads fail2ban and
  checks each jail came up reading its log; on any failure the previous files
  are put back.
- Bans from any jail already feed kevward's blocklist (``firewall``); recidive
  bans count as repeat offenders there (#470).

Host-only: the config list is changed by ``kevward jails enable/disable`` as
root, not through ssh-gate or a signed policy.
"""

from __future__ import annotations

import configparser
import glob
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from .config import KNOWN_JAILS
from .util import have, is_root, run

F2B_DIR = Path("/etc/fail2ban")
PREFIX = "kevward-jail-"
LOG_FRESH_DAYS = 30

NGINX_ERR, NGINX_ACC = "/var/log/nginx/error.log", "/var/log/nginx/access.log"
APACHE_ERR, APACHE_ACC = "/var/log/apache2/error.log", "/var/log/apache2/access.log"
APACHE_VH = "/var/log/apache2/other_vhosts_access.log"
MAIL_LOG = "/var/log/mail.log"
F2B_LOG = "/var/log/fail2ban.log"

#: jail -> (services, any of which must run; log files, any of which must exist)
CATALOG: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "recidive": (("fail2ban",), (F2B_LOG,)),
    "nginx-botsearch": (("nginx",), (NGINX_ERR,)),
    "nginx-http-auth": (("nginx",), (NGINX_ERR,)),
    "apache-badbots": (("apache2",), (APACHE_ACC, APACHE_VH)),
    "apache-noscript": (("apache2",), (APACHE_ERR,)),
    "apache-overflows": (("apache2",), (APACHE_ERR,)),
    "php-url-fopen": (("nginx", "apache2"), (NGINX_ACC, APACHE_ACC, APACHE_VH)),
    "postfix": (("postfix",), (MAIL_LOG,)),
    "postfix-sasl": (("postfix",), (MAIL_LOG,)),
}
WHAT = {
    "sshd": "SSH login failures (the distribution's own jail)",
    "recidive": "IPs fail2ban keeps banning: a long ban (kevward: repeat offender)",
    "nginx-botsearch": "nginx: scanners asking for paths that are not there "
                       "(wp-login.php, phpmyadmin, .env, ...)",
    "nginx-http-auth": "nginx: Basic-auth failures",
    "apache-badbots": "Apache: known bad crawlers / spam bots",
    "apache-noscript": "Apache: requests for scripts that are not there",
    "apache-overflows": "Apache: overlong request lines",
    "php-url-fopen": "PHP: attempts to make a script fetch a remote URL",
    "postfix": "Postfix: rejected SMTP clients",
    "postfix-sasl": "Postfix: SMTP authentication failures",
}


@dataclass
class JailPlan:
    jail: str
    state: str            # enable | enabled | yours | not_applicable | remove | distro
    why: str = ""
    logpath: list[str] = field(default_factory=list)
    wanted: bool = False


# --- what is on this host ------------------------------------------------------------

def service_active(unit: str) -> bool:
    if not have("systemctl"):
        return False
    r = run(["systemctl", "is-active", "--quiet", unit], timeout=10)
    return r.rc == 0


def _fresh(path: str, now: float) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return st.st_size > 0 and now - st.st_mtime <= LOG_FRESH_DAYS * 86400


def nginx_auth_basic(root: str = "/etc/nginx") -> bool:
    for path in glob.glob(f"{root}/**/*", recursive=True):
        try:
            text = Path(path).read_text(encoding="utf-8", errors="ignore")
        except (OSError, IsADirectoryError):
            continue
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            m = re.match(r"auth_basic\s+(\S+)", line)
            if m and m.group(1).strip("\"';") != "off":
                return True
    return False


def php_present() -> bool:
    return bool(glob.glob("/etc/php/*/fpm") or glob.glob("/etc/apache2/mods-enabled/php*.load"))


def host_facts(now: float | None = None) -> dict:
    """What decides applicability: running services, fresh logs, extras."""
    now = time.time() if now is None else now
    services = {u: service_active(u) for u in ("nginx", "apache2", "postfix", "fail2ban")}
    logs = sorted({p for _, ps in CATALOG.values() for p in ps if _fresh(p, now)})
    return {"services": services, "logs": logs,
            "nginx_auth_basic": services["nginx"] and nginx_auth_basic(),
            "php": php_present()}


# --- what fail2ban already has -------------------------------------------------------

def _conf_files(f2b: Path) -> list[Path]:
    jd = f2b / "jail.d"
    return [p for p in [f2b / "jail.local", *sorted(jd.glob("*.conf")),
                        *sorted(jd.glob("*.local"))]
            if p.is_file() and not p.name.startswith(PREFIX)]


def operator_jails(f2b: Path = F2B_DIR) -> dict[str, bool]:
    """{jail: enabled} for jails set outside kevward's files (jail.local and
    other jail.d files; jail.conf is the distribution's template, not here)."""
    out: dict[str, bool] = {}
    for path in _conf_files(f2b):
        cp = configparser.RawConfigParser(strict=False, interpolation=None,
                                          inline_comment_prefixes=("#", ";"))
        try:
            cp.read_string(path.read_text(encoding="utf-8", errors="replace"))
        except (configparser.Error, OSError):
            continue
        for sec in cp.sections():
            if "enabled" in cp._sections[sec]:  # noqa: SLF001
                out[sec] = str(cp._sections[sec]["enabled"]).strip().lower() \
                    in ("true", "yes", "1", "on")  # noqa: SLF001
    return out


def kevward_files(f2b: Path = F2B_DIR) -> dict[str, Path]:
    jd = f2b / "jail.d"
    return {p.name[len(PREFIX):-len(".local")]: p
            for p in sorted(jd.glob(f"{PREFIX}*.local"))} if jd.is_dir() else {}


# --- the plan ------------------------------------------------------------------------

def applicable(jail: str, facts: dict) -> tuple[bool, str, list[str]]:
    services, logs = CATALOG[jail]
    run_ = [s for s in services if facts["services"].get(s)]
    if not run_:
        return False, f"{' / '.join(services)} is not running", []
    paths = [p for p in logs if p in facts["logs"]]
    if not paths:
        return False, f"no recent log ({', '.join(logs)})", []
    if jail == "nginx-http-auth" and not facts.get("nginx_auth_basic"):
        return False, "nginx does not use auth_basic", []
    if jail == "php-url-fopen" and not facts.get("php"):
        return False, "no PHP here", []
    return True, f"{', '.join(run_)} running, reads {', '.join(paths)}", paths


def plan(wanted: list[str], facts: dict, operator: dict[str, bool],
         ours: dict[str, Path]) -> list[JailPlan]:
    """One line per known jail. Pure."""
    out = []
    for jail in KNOWN_JAILS:
        w = jail in wanted
        if jail == "sshd":
            out.append(JailPlan(jail, "distro", "left to the distribution's settings",
                                wanted=w))
            continue
        if jail in operator:
            out.append(JailPlan(jail, "yours", "set in your fail2ban config ("
                                + ("enabled" if operator[jail] else "disabled")
                                + "); kevward leaves it alone", wanted=w))
            continue
        ok, why, paths = applicable(jail, facts)
        if w and ok:
            out.append(JailPlan(jail, "enabled" if jail in ours else "enable", why, paths, w))
        elif jail in ours:
            out.append(JailPlan(jail, "remove", "not in [fail2ban] jails" if not w else why,
                                wanted=w))
        else:
            out.append(JailPlan(jail, "not_applicable" if not ok else "available", why,
                                paths, w))
    return out


def render(p: JailPlan) -> str:
    return (f"# Written by kevward (#472): {WHAT.get(p.jail, p.jail)}.\n"
            "# kevward rewrites or removes this file; change [fail2ban] jails in\n"
            "# kevward's config (`kevward jails enable/disable`) instead.\n"
            f"[{p.jail}]\nenabled = true\n"
            # Ubuntu/Debian may set backend = systemd in [DEFAULT]; these jails
            # read log files (recidive: fail2ban.log, which is not in the journal).
            "backend = auto\n"
            f"logpath = {(chr(10) + '          ').join(p.logpath)}\n")


# --- apply ---------------------------------------------------------------------------

VERIFY_TRIES, VERIFY_WAIT = 5, 2.0


def apply(lines: list[JailPlan], *, f2b: Path = F2B_DIR, runner=None,
          sleep=time.sleep) -> dict:
    """Write / remove kevward's jail files, check, reload, verify; put the old
    files back on any failure. Returns {"written", "removed", "errors"}."""
    from .setup import _atomic

    runner = runner or run
    jd = f2b / "jail.d"
    if not jd.is_dir():
        return {"written": [], "removed": [], "errors": ["fail2ban is not installed here"]}
    ours = kevward_files(f2b)
    before = {j: p.read_text(encoding="utf-8") for j, p in ours.items()}
    want = {p.jail: render(p) for p in lines if p.state in ("enable", "enabled")}
    drop = [p.jail for p in lines if p.state == "remove"]
    changed = {j: t for j, t in want.items() if before.get(j) != t}
    if not changed and not drop:
        return {"written": [], "removed": [], "errors": []}

    def restore(why: str) -> dict:
        for j in set(changed) | set(drop):
            path = jd / f"{PREFIX}{j}.local"
            if j in before:
                _atomic(path, before[j], 0o644)
            else:
                path.unlink(missing_ok=True)
        runner(["fail2ban-client", "reload"], timeout=60)
        return {"written": [], "removed": [], "errors": [why + "; the previous jail "
                                                        "files were put back"]}

    for j, text in changed.items():
        _atomic(jd / f"{PREFIX}{j}.local", text, 0o644)
    for j in drop:
        (jd / f"{PREFIX}{j}.local").unlink(missing_ok=True)
    t = runner(["fail2ban-client", "-t"], timeout=60)
    if t.rc != 0:
        return restore("fail2ban-client -t rejected the jail files: "
                       + (t.err or t.out).strip()[-200:])
    r = runner(["fail2ban-client", "reload"], timeout=60)
    if r.rc != 0:
        return restore("fail2ban-client reload failed: " + (r.err or r.out).strip()[:200])
    for j in want:
        paths = next(p.logpath for p in lines if p.jail == j)
        s = None
        for i in range(VERIFY_TRIES):      # the reload may still be starting jails
            s = runner(["fail2ban-client", "get", j, "logpath"], timeout=20)
            if s.rc == 0 and any(lp in (s.out or "") for lp in paths):
                break
            sleep(VERIFY_WAIT if i < VERIFY_TRIES - 1 else 0)
        else:
            said = " ".join(((s.out or "") + " " + (s.err or "")).split())[:200]
            return restore(f"jail {j} did not come up reading {', '.join(paths)} "
                           f"(fail2ban-client get {j} logpath: {said or 'no output'})")
    return {"written": sorted(changed), "removed": sorted(drop), "errors": []}


def host_plan(cfg, f2b: Path = F2B_DIR) -> list[JailPlan]:
    return plan(list(cfg.fail2ban.jails), host_facts(), operator_jails(f2b), kevward_files(f2b))


def available_findings(lines: list[JailPlan]) -> list:
    """INFO for jails that fit this host but are not enabled (#472)."""
    from .model import Finding, FindingKind, Severity

    out = []
    pending = [p for p in lines if p.state in ("enable", "remove")]
    if pending:
        out.append(Finding(
            service="fail2ban", kind=FindingKind.CONFIG, severity=Severity.INFO,
            title="fail2ban jails in kevward's config not applied yet: "
                  + ", ".join(f"{p.jail} ({'add' if p.state == 'enable' else 'remove'})"
                              for p in pending),
            detail="Run `sudo kevward jails apply --yes` (dry run without --yes).",
            ident="fail2ban:jails:pending"))
    avail = [p for p in lines if p.state == "available"]
    if not avail:
        return out
    names = ", ".join(p.jail for p in avail)
    return out + [Finding(
        service="fail2ban", kind=FindingKind.CONFIG, severity=Severity.INFO,
        title=f"fail2ban jails that fit this host but are off: {names}",
        detail="; ".join(f"{p.jail}: {WHAT[p.jail]} ({p.why})" for p in avail)
               + ". See `sudo kevward jails plan`; enable with "
               f"`sudo kevward jails enable {avail[0].jail}`.",
        ident="fail2ban:jails:available")]


def can_manage() -> bool:
    return have("fail2ban-client") and is_root()
