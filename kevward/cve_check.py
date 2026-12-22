# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""ssh-gate ``cve.check`` (read role): is this host hit by these CVEs? (#413)

FR Security Centre pastes CVE ids and asks every host. Per CVE the answer is
one of ``fixed`` / ``vulnerable`` / ``not_applicable`` / ``not_installed`` /
``unknown`` with the packages, the conditions checked and why.

Material, in order:

1. Ubuntu's per-CVE JSON (the cache kevward fills for its KEV matching; a
   fetch only when not cached and the time budget allows) — for packages
   built by Ubuntu: status and fixed version for this release.
2. ``integrations.cve_rules`` — for builds Ubuntu's data does not describe
   (Surý PHP): the upstream fixed release per branch; and the conditions a
   CVE needs (mod_php, OPcache JIT …).
3. The host, read-only: installed packages (dpkg), apt's candidate, retired
   repositories, Apache modules, PHP ini, listening sockets, kernel modules,
   the KEV catalog cache, apply_history for when the fix went in.

Never changes the host (no apt update). Bounded: 20 ids, ~25 s.
"""

from __future__ import annotations

import glob
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .util import run

MAX_IDS = 20
BUDGET_S = 25.0
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_TEXT = 240
_UBUNTU_VULN = {"needed", "pending", "deferred", "needs-triage"}


def _clean(s, n: int = _TEXT) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(s or "")).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


# --- conditions (read-only) ------------------------------------------------------------

def _cond(check: str, result: str, detail: str) -> dict:
    return {"check": check, "result": result, "detail": _clean(detail)}


def check_apache_mod_php(etc: str = "/etc/apache2", active=None) -> dict:
    """mod_php loaded: apache2 running with a php*.load enabled."""
    loads = sorted(glob.glob(os.path.join(etc, "mods-enabled", "php*.load")))
    if active is None:
        r = run(["systemctl", "is-active", "apache2"], timeout=10)
        active = (r.out or "").strip() == "active"
    if not os.path.isdir(etc):
        return _cond("apache2 mod_php loaded", "no", "apache2 not installed")
    if not loads:
        return _cond("apache2 mod_php loaded", "no",
                     f"apache2 {'active' if active else 'inactive'}; no php*.load in "
                     "mods-enabled")
    names = ", ".join(os.path.basename(p) for p in loads)
    if not active:
        return _cond("apache2 mod_php loaded", "no",
                     f"{names} enabled but apache2 is not running")
    return _cond("apache2 mod_php loaded", "yes", f"apache2 active; {names} enabled")


def check_php_mysql(etc: str = "/etc/php") -> dict:
    """A MySQL extension is enabled for a web SAPI (the charset itself is the
    application's choice and cannot be read here)."""
    hits = sorted({os.path.basename(p) for sapi in ("fpm", "apache2", "cgi")
                   for p in glob.glob(os.path.join(etc, "*", sapi, "conf.d", "*mysql*.ini"))})
    if not hits:
        return _cond("PHP MySQL extension enabled", "no",
                     "no mysqli / pdo_mysql / mysqlnd ini for fpm, apache2 or cgi")
    return _cond("PHP MySQL extension enabled", "unknown",
                 f"{', '.join(hits)} enabled; whether the application uses the gb18030 "
                 "charset cannot be read from the host")


def check_php_opcache_jit(etc: str = "/etc/php") -> dict:
    from .plugins.php import jit_state

    states = {}
    for d in sorted(glob.glob(os.path.join(etc, "*"))):
        v = os.path.basename(d)
        if re.fullmatch(r"\d+\.\d+", v):
            states[v] = jit_state(v, etc)
    on = [v for v, s in states.items() if s == "on"]
    if on:
        return _cond("OPcache JIT on", "yes", "JIT on for PHP " + ", ".join(on))
    if states and all(s == "off" for s in states.values()):
        return _cond("OPcache JIT on", "no", "JIT off for PHP " + ", ".join(states))
    return _cond("OPcache JIT on", "unknown",
                 "JIT not set in the ini files (PHP's default applies)" if states
                 else "no PHP configuration found")


def check_dev_server_exposed(ss_out: str | None = None) -> dict:
    """A node / vite / webpack dev server listening beyond loopback."""
    if ss_out is None:
        r = run(["ss", "-tlnpH"], timeout=10)
        if not r.ok:
            return _cond("dev server exposed", "unknown", "ss not available")
        ss_out = r.out
    bad = []
    for line in ss_out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        procs = re.findall(r'\("([^"]+)"', line)
        if not any(p in ("node", "vite", "esbuild", "bun", "deno") for p in procs):
            continue
        if local.startswith(("127.", "[::1]", "localhost")):
            continue
        bad.append(f"{'/'.join(procs)} on {local}")
    if bad:
        return _cond("dev server exposed", "yes", "; ".join(bad[:4]))
    return _cond("dev server exposed", "no", "no node / vite listener beyond loopback")


def check_kernel_module(name: str, proc: str = "/proc/modules",
                        modprobe_d: str = "/etc/modprobe.d") -> dict:
    loaded = False
    try:
        with open(proc) as fh:
            loaded = any(line.split(" ", 1)[0] == name for line in fh)
    except OSError:
        return _cond(f"kernel module {name} loaded", "unknown", "/proc/modules unreadable")
    blocked = []
    for p in glob.glob(os.path.join(modprobe_d, "*.conf")):
        try:
            with open(p) as fh:
                for line in fh:
                    w = line.split()
                    if len(w) >= 2 and w[1] == name and w[0] in ("blacklist", "install"):
                        blocked.append(os.path.basename(p))
        except OSError:
            continue
    if loaded:
        return _cond(f"kernel module {name} can load", "yes",
                     "loaded" + (f" (despite {', '.join(blocked)})" if blocked else ""))
    if blocked:
        return _cond(f"kernel module {name} can load", "no",
                     f"not loaded; blocked by {', '.join(sorted(set(blocked)))}")
    return _cond(f"kernel module {name} can load", "unknown",
                 "not loaded now, but nothing stops it from loading on demand")


CHECKS: dict[str, Callable[[], dict]] = {
    "apache_mod_php": check_apache_mod_php,
    "php_mysql": check_php_mysql,
    "php_opcache_jit": check_php_opcache_jit,
    "dev_server_exposed": check_dev_server_exposed,
    "kernel_module_tls": lambda: check_kernel_module("tls"),
}


# --- host facts ---------------------------------------------------------------------

@dataclass
class Host:
    """Read-only facts, injectable for tests."""
    codename: str = ""
    installed: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # src→bins
    version_lt: Callable[[str, str], bool] | None = None
    candidate: Callable[[str], str | None] | None = None
    retired: dict[tuple[str, str], str] = field(default_factory=dict)   # (pkg, ver)→label
    kev: set[str] = field(default_factory=set)
    kev_actions: dict[str, str] = field(default_factory=dict)   # CVE → requiredAction
    history: list[dict] = field(default_factory=list)
    checks: dict[str, Callable[[], dict]] = field(default_factory=lambda: dict(CHECKS))
    fetch: Callable[[str], dict | None] | None = None
    cached: Callable[[str], dict | None] | None = None
    cache_time: Callable[[str], str | None] | None = None

    def lt(self, a: str, b: str) -> bool:
        if self.version_lt:
            return self.version_lt(a, b)
        from .integrations.usn import version_lt
        return version_lt(a, b)


def load_host() -> Host:
    from .integrations import usn
    from .plugins._apt import installed_by_source

    h = Host(codename=usn.host_codename(), installed=installed_by_source())
    h.candidate = _apt_candidate
    try:
        from .deprecated_repos import retired_repos

        for repo in retired_repos():
            for pv in repo["packages"]:
                h.retired[pv] = repo["label"] or repo["origin"] or repo["name"]
    except Exception:
        pass
    h.kev, h.kev_actions = _kev_ids(), _kev_actions()
    try:
        from .apply_history import host_history

        h.history = host_history()
    except Exception:
        h.history = []
    h.fetch, h.cached, h.cache_time = usn.fetch_cve, usn.cached_cve, _cve_cache_time
    return h


def _apt_candidate(pkg: str) -> str | None:
    r = run(["apt-cache", "policy", pkg], timeout=15)
    m = re.search(r"Candidate:\s*(\S+)", r.out or "")
    return m.group(1) if m and m.group(1) != "(none)" else None


def _kev_ids() -> set[str]:
    import json

    from .integrations.trends import CACHE

    try:
        raw = json.loads(CACHE.read_text())
        return {v.get("cveID") for v in raw.get("vulnerabilities", []) if v.get("cveID")}
    except (OSError, ValueError, AttributeError):
        return set()


def _kev_actions() -> dict[str, str]:
    import json

    from .integrations.trends import CACHE

    try:
        raw = json.loads(CACHE.read_text())
        return {v["cveID"]: v.get("requiredAction") or ""
                for v in raw.get("vulnerabilities", []) if v.get("cveID")}
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return {}


def _cve_cache_time(cve: str) -> str | None:
    from .integrations.usn import _cache_path

    try:
        t = _cache_path(cve).stat().st_mtime
    except OSError:
        return None
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds") \
        .replace("+00:00", "Z")


# --- the verdict --------------------------------------------------------------------------

def _branch(src: str) -> str | None:
    m = re.match(r"^php(\d+\.\d+)$", src)
    return m.group(1) if m else None


def _upstream(ver: str) -> str | None:
    m = re.match(r"^(?:\d+:)?(\d+\.\d+\.\d+)", ver or "")
    return m.group(1) if m else None


def _ubuntu_built(ver: str) -> bool:
    return "deb.sury.org" not in ver and "nodesource" not in ver


def _origin(pkg: str, ver: str, h: Host) -> str:
    if (pkg, ver) in h.retired:
        return "ppa:ondrej/php" if "deb.sury.org" in ver else "retired repository"
    if "deb.sury.org" in ver:
        return "packages.sury.org"
    if "nodesource" in ver:
        return "nodesource"
    return "ubuntu"


def _fixed_at(pkg: str, fixed: str, h: Host, upstream: bool) -> str | None:
    for rec in h.history:   # newest first
        for it in rec.get("items") or []:
            if it.get("package") != pkg or not it.get("ok", True) or not it.get("to"):
                continue
            to = _upstream(it["to"]) if upstream else it["to"]
            fr = (_upstream(it["from"]) if upstream else it["from"]) if it.get("from") else None
            if to and not h.lt(to, fixed) and (fr is None or h.lt(fr, fixed)):
                return rec.get("finished") or rec.get("started")
    return None


def _pkg_entry(pkg, src, inst, fixed, fixed_by, h: Host) -> dict:
    cand = h.candidate(pkg) if h.candidate else None
    if fixed_by == "upstream":
        avail = bool(cand and _upstream(cand) and fixed and not h.lt(_upstream(cand), fixed))
    else:
        avail = bool(cand and fixed and not h.lt(cand, fixed))
    e = {"package": pkg, "source": src, "installed": inst, "fixed": fixed,
         "fixed_by": fixed_by, "origin": _origin(pkg, inst, h), "update_available": avail}
    if (pkg, inst) in h.retired:
        e["update_blocked"] = f"repository frozen ({_clean(h.retired[(pkg, inst)], 80)})"
        if "deb.sury.org" in inst:     # the move that unblocks it (#416)
            e["remediation"] = "apt.repo.ondrej-php-to-sury"
    elif fixed and not avail:
        e["update_blocked"] = "no build with the fix in the configured repositories"
    return e


def check_one(cve: str, h: Host, data: dict | None, data_age: str | None) -> dict:
    from .integrations.cve_rules import RULES
    from .remediate import for_cve

    out = {"id": cve, "verdict": "unknown", "summary": "", "packages": [],
           "conditions": [], "kev": cve in h.kev, "fixed_at": None,
           "data_age": data_age, "note": "", "remediations": for_cve(cve)}
    from .integrations.trends import published_mitigations

    out["published_mitigations"] = published_mitigations(   # display only (#419)
        data, h.kev_actions.get(cve, ""))
    rule = RULES.get(cve)
    if rule:
        out["summary"] = _clean(rule.get("summary"))
    elif data:
        out["summary"] = _clean(data.get("description"))
    pkg_states: list[str] = []      # "fixed" | "vulnerable" | "not_affected"
    fixed_times: list[str] = []

    # 1. builds Ubuntu describes
    for p in (data or {}).get("packages") or []:
        src = (p.get("name") or "").strip()
        bins = [(b, v) for b, v in h.installed.get(src, []) if _ubuntu_built(v)]
        if not bins:
            continue
        from .integrations.usn import _status_for

        st = _status_for(p, h.codename) or {}
        status = (st.get("status") or "").lower()
        if status in ("dne", ""):
            continue
        fixed = (st.get("description") or "").strip() if status == "released" else None
        for b, v in bins:
            if status == "released" and fixed:
                state = "vulnerable" if h.lt(v, fixed) else "fixed"
            elif status in _UBUNTU_VULN:
                state = "vulnerable"
            elif status == "not-affected":
                state = "not_affected"
            else:
                continue
            pkg_states.append(state)
            out["packages"].append(_pkg_entry(b, src, v, fixed, "ubuntu", h))
            if state == "fixed" and fixed:
                t = _fixed_at(b, fixed, h, upstream=False)
                if t:
                    fixed_times.append(t)

    # 2. builds Ubuntu does not describe: upstream release per branch
    if rule and rule.get("product") == "php":
        for src, bins in sorted(h.installed.items()):
            br = _branch(src)
            if not br:
                continue
            for b, v in bins:
                if _ubuntu_built(v) and data and data.get("packages"):
                    continue          # Ubuntu's own build: answered above
                up = _upstream(v)
                fixed = rule["fixed"].get(br)
                if not up:
                    continue
                if not fixed:
                    pkg_states.append("vulnerable")
                    e = _pkg_entry(b, src, v, None, "upstream", h)
                    e["update_blocked"] = f"PHP {br} gets no fix (end of life)"
                    out["packages"].append(e)
                    continue
                state = "vulnerable" if h.lt(up, fixed) else "fixed"
                pkg_states.append(state)
                out["packages"].append(_pkg_entry(b, src, v, fixed, "upstream", h))
                if state == "fixed":
                    t = _fixed_at(b, fixed, h, upstream=True)
                    if t:
                        fixed_times.append(t)

    if not pkg_states:
        if data is None and not rule:
            out["note"] = "no data for this CVE (not cached, and not fetched)"
        elif data and data.get("not_tracked_by_ubuntu") and not rule:
            out["note"] = "Ubuntu does not track this CVE and kevward has no rule for it"
        elif data and data.get("not_available_on_debian"):
            out["note"] = data.get("reason") or "no per-CVE data on Debian"
        else:
            out["verdict"] = "not_installed"
        return out
    if "vulnerable" in pkg_states:
        conds = [h.checks[c]() for c in (rule or {}).get("conditions", []) if c in h.checks]
        out["conditions"] = conds
        if any(c["result"] == "no" for c in conds):
            out["verdict"] = "not_applicable"
            out["note"] = "an older build is installed, but a condition the CVE needs " \
                          "does not hold here; update when the fix is available"
        else:
            out["verdict"] = "vulnerable"
        # SSHole-style config rules kevward already has (#86)
        try:
            from .integrations.conditions import evaluate

            why = evaluate([cve]).get(cve)
            if why and out["verdict"] == "vulnerable":
                out["verdict"] = "not_applicable"
                out["note"] = _clean(why)
        except Exception:
            pass
        return out
    if all(s == "not_affected" for s in pkg_states):
        out["verdict"] = "not_applicable"
        out["note"] = "Ubuntu: this release's package is not affected"
        return out
    out["verdict"] = "fixed"
    out["fixed_at"] = max(fixed_times) if fixed_times else None
    return out


def check(ids, h: Host | None = None, *, budget: float = BUDGET_S,
          clock=time.monotonic) -> list[dict]:
    """The answers, one per id, in the order given."""
    h = h or load_host()
    start = clock()
    out = []
    for raw in ids:
        cve = str(raw).strip().upper()
        if not CVE_ID.match(cve):
            out.append({"id": _clean(raw, 40), "verdict": "invalid",
                        "note": "not a CVE id (CVE-YYYY-NNNN…)"})
            continue
        if clock() - start > budget:
            data = h.cached(cve) if h.cached else None
        else:
            data = h.fetch(cve) if h.fetch else None
        try:
            out.append(check_one(cve, h, data, h.cache_time(cve) if h.cache_time else None))
        except Exception as e:  # noqa: BLE001 — one CVE never sinks the others
            out.append({"id": cve, "verdict": "unknown",
                        "note": _clean(f"check failed: {type(e).__name__}")})
    return out


def op_cve_check(args: dict, host: Host | None = None) -> dict:
    from .ssh_gate import GateError

    ids = args.get("ids")
    if not isinstance(ids, list) or not ids:
        raise GateError("bad_request", 'cve.check needs {"ids": ["CVE-…", …]}')
    if len(ids) > MAX_IDS:
        raise GateError("bad_request", f"at most {MAX_IDS} ids per call")
    return {"results": check(ids, host),
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")
            .replace("+00:00", "Z")}
