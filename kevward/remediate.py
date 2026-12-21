# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Fixes kevward knows how to apply: ``remediate.list`` / ``remediate.apply`` (#416).

FR Security Centre manages many hosts; a finding with a known fix should not
need an SSH session per host. Only the fixes written here exist — no command
comes from the caller. Each one has:

* ``check(host)``  — does it apply here, and is it safe? (read-only)
* ``plan(host)``   — what it would do: commands, files, packages, restarts
* ``apply(host)``  — do it, recording what is needed to undo it
* ``verify(host)`` — did it work? A failed verification fails the run; it is
  not undone automatically (the result says whether it can be undone)
* ``undo(host, state)`` when ``reversible``

Things that change the trust of the ssh-gate itself (``[ssh_gate]
known_sources``, signers) are deliberately NOT here: they stay host-only.

Runs as root through the operate role, as a job like ``apply.start``.
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .util import run

STATE_DIR = Path("/var/lib/kevward/remediate")
SUPPORTED_CODENAMES = ("jammy", "noble")
_PPA = re.compile(r"^\s*(deb|deb-src|URIs:)\b.*ppa\.launchpad(?:content)?\.net/ondrej/php",
                  re.IGNORECASE)
_SURY = re.compile(r"packages\.sury\.org/php", re.IGNORECASE)
_MOD_PHP = re.compile(r"^libapache2-mod-php(\d+\.\d+)?$")
TLS_CONF = "kevward-tls.conf"
TLS_LINE = "install tls /bin/false"


class RemediateError(Exception):
    pass


# --- the host (paths and commands injectable for tests) ------------------------------

@dataclass
class Host:
    root: str = "/"
    codename: str = ""
    runner: object = None
    state_dir: Path = STATE_DIR
    installed: dict[str, str] | None = None      # package → version
    # unit → (is-active, is-enabled)
    service_state: dict[str, tuple[str, str]] = field(default_factory=dict)

    def path(self, p: str) -> str:
        return os.path.join(self.root, p.lstrip("/"))

    def run(self, argv, timeout=600):
        return (self.runner or run)(argv, timeout=timeout)

    def pkgs(self) -> dict[str, str]:
        if self.installed is None:
            fmt = "${Package}\\t${Version}\\t${db:Status-Abbrev}\\n"
            r = self.run(["dpkg-query", "-W", "-f", fmt], timeout=60)
            out = {}
            for line in (r.out or "").splitlines():
                parts = line.split("\t")
                if len(parts) == 3 and parts[2].startswith("ii"):
                    out[parts[0]] = parts[1]
            self.installed = out
        return self.installed

    def unit(self, name: str) -> tuple[str, str]:
        if name not in self.service_state:
            a = self.run(["systemctl", "is-active", name], timeout=15)
            e = self.run(["systemctl", "is-enabled", name], timeout=15)
            self.service_state[name] = ((a.out or "").strip() or "unknown",
                                        (e.out or "").strip() or "unknown")
        return self.service_state[name]


def load_host() -> Host:
    from .integrations.usn import host_codename

    return Host(codename=host_codename())


# --- the remediation shape ---------------------------------------------------------------

@dataclass
class Remediation:
    id: str
    title: str
    risk: str
    reversible: bool
    summary: str
    restarts: list[str] = field(default_factory=list)
    needs: str = "operate"
    # How the console's risk register counts it (#416): "avoid" removes the
    # exposure, "reduce" mitigates it, "prepare" changes nothing by itself
    # but lets the next step (``next``) bring the fix.
    treatment: str = "reduce"
    next: str | None = None
    cves: list[str] = field(default_factory=list)   # CVEs this fix answers

    def check(self, h: Host) -> tuple[bool, str]:
        raise NotImplementedError

    def plan(self, h: Host) -> dict:
        raise NotImplementedError

    def apply(self, h: Host) -> dict:
        raise NotImplementedError

    def verify(self, h: Host) -> tuple[bool, str]:
        raise NotImplementedError

    def undo(self, h: Host, state: dict) -> dict:
        raise RemediateError(f"{self.id} cannot be undone")

    def describe(self, h: Host) -> dict:
        try:
            applies, why = self.check(h)
        except Exception as e:  # noqa: BLE001
            applies, why = False, f"check failed: {type(e).__name__}"
        return {"id": self.id, "title": self.title, "applies": applies, "reason": why,
                "risk": self.risk, "restarts": list(self.restarts),
                "reversible": self.reversible, "needs": self.needs, "summary": self.summary,
                "treatment": self.treatment, "next": self.next, "cves": list(self.cves),
                "applied": _load_state(h, self.id) is not None}


def _apt_ok(r) -> None:
    if r.rc != 0:
        raise RemediateError(((r.err or r.out or "").strip().splitlines() or ["failed"])[-1][:200])


_APT_ENV = ["env", "DEBIAN_FRONTEND=noninteractive"]


# --- 1. ondrej/php PPA → packages.sury.org -------------------------------------------------

def _sources(h: Host) -> list[str]:
    files = [h.path("/etc/apt/sources.list")]
    files += sorted(glob.glob(h.path("/etc/apt/sources.list.d/*.list")))
    files += sorted(glob.glob(h.path("/etc/apt/sources.list.d/*.sources")))
    return [f for f in files if os.path.isfile(f)]


def _read(p: str) -> str:
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def ppa_files(h: Host) -> list[str]:
    return [f for f in _sources(h)
            if any(_PPA.match(line) for line in _read(f).splitlines())]


def sury_files(h: Host) -> list[str]:
    return [f for f in _sources(h)
            if any(_SURY.search(line) and not line.lstrip().startswith("#")
                   for line in _read(f).splitlines())]


class OndrejToSury(Remediation):
    def check(self, h):
        if h.codename not in SUPPORTED_CODENAMES:
            return False, f"Ubuntu {h.codename or '?'} is not supported (jammy, noble)"
        if not ppa_files(h):
            return False, "no ondrej/php PPA entry in the apt sources"
        return True, "ondrej/php PPA entry in " + ", ".join(
            os.path.relpath(f, h.root) for f in ppa_files(h))

    def plan(self, h):
        files = [os.path.relpath(f, h.root) for f in ppa_files(h)]
        return {"commands": ["apt-get install -y debsuryorg-repository-php",
                             *[f"disable the PPA entry in /{f}" for f in files],
                             "apt-get update"],
                "files_changed": ["/" + f for f in files],
                "packages_in": ["debsuryorg-repository-php"], "packages_out": [],
                "restarts": []}

    def apply(self, h):
        # The package comes from the PPA itself, signed by the key apt already trusts.
        _apt_ok(h.run([*_APT_ENV, "apt-get", "install", "-y", "debsuryorg-repository-php"]))
        backups = []
        for f in ppa_files(h):
            text = _read(f)
            bak = _backup(h, self.id, f)
            backups.append({"path": f, "backup": bak})
            if f.endswith(".list") and os.path.basename(f) != "sources.list" and \
                    all(_PPA.match(line) or not line.strip() or line.lstrip().startswith("#")
                        for line in text.splitlines()):
                os.remove(f)
            elif f.endswith(".sources"):
                os.remove(f)
            else:
                _write(f, "\n".join(("# disabled by kevward (#416): " + line)
                                    if _PPA.match(line) else line
                                    for line in text.splitlines()) + "\n")
        _apt_ok(h.run([*_APT_ENV, "apt-get", "update"], timeout=600))
        return {"backups": backups, "installed": ["debsuryorg-repository-php"]}

    def verify(self, h):
        if ppa_files(h):
            return False, "an ondrej/php PPA entry is still active"
        if not sury_files(h):
            return False, "no packages.sury.org/php entry after installing " \
                          "debsuryorg-repository-php"
        return True, "apt now uses " + ", ".join(
            "/" + os.path.relpath(f, h.root) for f in sury_files(h))

    def undo(self, h, state):
        for b in state.get("backups") or []:
            shutil.copy2(b["backup"], b["path"])
        _apt_ok(h.run([*_APT_ENV, "apt-get", "remove", "-y", "debsuryorg-repository-php"]))
        _apt_ok(h.run([*_APT_ENV, "apt-get", "update"], timeout=600))
        return {"restored": [b["path"] for b in state.get("backups") or []]}


# --- 2. unused libapache2-mod-php* ------------------------------------------------------------

def mod_php_pkgs(h: Host) -> list[str]:
    return sorted(p for p in h.pkgs() if _MOD_PHP.match(p))


def removal_set(h: Host, pkgs: list[str]) -> list[str] | None:
    r = h.run(["apt-get", "-s", "remove", *pkgs], timeout=120)
    if r.rc != 0:
        return None
    return sorted({m.group(1) for m in re.finditer(r"^Remv (\S+)", r.out or "", re.M)})


class UnusedModPhp(Remediation):
    def check(self, h):
        pkgs = mod_php_pkgs(h)
        if not pkgs:
            return False, "no libapache2-mod-php package installed"
        active, enabled = h.unit("apache2")
        if active == "active" or enabled == "enabled":
            return False, f"apache2 is {active} / {enabled}: mod_php may be in use"
        loads = glob.glob(h.path("/etc/apache2/mods-enabled/php*.load"))
        if loads:
            return False, "php is enabled in apache2 mods-enabled"
        gone = removal_set(h, pkgs)
        if gone is None:
            return False, "apt-get -s remove failed"
        extra = [p for p in gone if not _MOD_PHP.match(p)]
        if extra:
            return False, "removing would also remove: " + ", ".join(extra[:8])
        return True, f"{', '.join(pkgs)} installed; apache2 {active} / {enabled}"

    def plan(self, h):
        pkgs = mod_php_pkgs(h)
        return {"commands": ["apt-get remove -y " + " ".join(pkgs)], "files_changed": [],
                "packages_in": [], "packages_out": removal_set(h, pkgs) or pkgs,
                "restarts": []}

    def apply(self, h):
        pkgs = mod_php_pkgs(h)
        vers = {p: h.pkgs()[p] for p in pkgs}
        _apt_ok(h.run([*_APT_ENV, "apt-get", "remove", "-y", *pkgs]))
        h.installed = None
        return {"removed": vers}

    def verify(self, h):
        left = mod_php_pkgs(h)
        return (not left, "removed" if not left else "still installed: " + ", ".join(left))

    def undo(self, h, state):
        pkgs = sorted(state.get("removed") or {})
        if pkgs:
            _apt_ok(h.run([*_APT_ENV, "apt-get", "install", "-y", *pkgs]))
        return {"reinstalled": pkgs}


# --- 3. Dirty Wrap: keep the tls module from loading --------------------------------------

def tls_state(h: Host) -> tuple[bool, int]:
    try:
        with open(h.path("/proc/modules")) as fh:
            for line in fh:
                w = line.split()
                if w and w[0] == "tls":
                    return True, int(w[2]) if len(w) > 2 and w[2].isdigit() else 0
    except OSError:
        pass
    return False, 0


def ktls_users(h: Host) -> list[str]:
    hits = []
    for p in glob.glob(h.path("/etc/nginx/**/*.conf"), recursive=True) + \
            glob.glob(h.path("/etc/nginx/sites-enabled/*")):
        if re.search(r"^\s*ssl_conf_command\s+Options\s+.*KTLS", _read(p), re.M | re.I):
            hits.append("/" + os.path.relpath(p, h.root))
    return hits


class TlsModule(Remediation):
    def conf(self, h):
        return h.path(f"/etc/modprobe.d/{TLS_CONF}")

    def check(self, h):
        if TLS_LINE in _read(self.conf(h)):
            return False, f"/etc/modprobe.d/{TLS_CONF} already blocks tls"
        users = ktls_users(h)
        if users:
            return False, "nginx uses kernel TLS (KTLS) in " + ", ".join(users[:4])
        loaded, refs = tls_state(h)
        if refs:
            return False, f"tls is loaded and in use ({refs} user(s))"
        return True, "tls is " + ("loaded but unused" if loaded else "not loaded") + \
            "; nothing uses kernel TLS"

    def plan(self, h):
        loaded, _ = tls_state(h)
        return {"commands": [f"write /etc/modprobe.d/{TLS_CONF}: {TLS_LINE}"],
                "files_changed": [f"/etc/modprobe.d/{TLS_CONF}"],
                "packages_in": [], "packages_out": [], "restarts": [],
                "reboot": "recommended: tls is loaded now" if loaded else None}

    def apply(self, h):
        _write(self.conf(h), "# written by kevward remediate kernel.mitigate.tls-module "
                             "(#416); remove this file to undo\n" + TLS_LINE + "\n")
        loaded, _ = tls_state(h)
        return {"file": f"/etc/modprobe.d/{TLS_CONF}", "reboot_recommended": loaded}

    def verify(self, h):
        ok = TLS_LINE in _read(self.conf(h))
        return ok, (f"/etc/modprobe.d/{TLS_CONF} blocks tls" if ok else "file not written")

    def undo(self, h, state):
        try:
            os.remove(self.conf(h))
        except FileNotFoundError:
            pass
        return {"removed": f"/etc/modprobe.d/{TLS_CONF}"}


REMEDIATIONS: dict[str, Remediation] = {r.id: r for r in (
    OndrejToSury(
        id="apt.repo.ondrej-php-to-sury",
        title="Move PHP from the frozen ondrej/php PPA to packages.sury.org",
        risk="low", reversible=True, treatment="prepare", next="apply",
        summary="Installs debsuryorg-repository-php (from the PPA, signed by the key apt "
                "already trusts), disables the PPA entry, runs apt update. No package is "
                "removed or downgraded; apply the PHP updates afterwards."),
    UnusedModPhp(
        id="apt.remove.unused-mod-php",
        title="Remove the unused Apache PHP module (libapache2-mod-php*)",
        risk="low", reversible=True, treatment="avoid",
        cves=["CVE-2026-151113", "CVE-2026-150630"],
        summary="apache2 is stopped and disabled and has no php module enabled; removes "
                "libapache2-mod-php* only (refused if apt would remove anything else). "
                "Undo reinstalls them."),
    TlsModule(
        id="kernel.mitigate.tls-module",
        title="Keep the kernel tls module from loading (Dirty Wrap mitigation)",
        risk="low", reversible=True, treatment="reduce", cves=["CVE-2026-145930"],
        summary=f"Writes /etc/modprobe.d/{TLS_CONF} with '{TLS_LINE}'. Refused when "
                "nginx uses kernel TLS or tls is in use. A loaded module stays until the "
                "next reboot."),
)}


# --- state for undo ----------------------------------------------------------------------

def _backup(h: Host, rid: str, path: str) -> str:
    d = Path(h.path(str(h.state_dir))) / "backup" / rid
    d.mkdir(parents=True, exist_ok=True)
    dst = d / (path.strip("/").replace("/", "__"))
    shutil.copy2(path, dst)
    return str(dst)


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".kevward-tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _state_file(h: Host, rid: str) -> Path:
    return Path(h.path(str(h.state_dir))) / f"{rid}.json"


def _load_state(h: Host, rid: str) -> dict | None:
    try:
        return json.loads(_state_file(h, rid).read_text())
    except (OSError, ValueError):
        return None


def _save_state(h: Host, rid: str, state: dict | None) -> None:
    p = _state_file(h, rid)
    if state is None:
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        return
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, ensure_ascii=False, default=str))


# --- operations ------------------------------------------------------------------------------

def get(rid) -> Remediation:
    if not isinstance(rid, str) or rid not in REMEDIATIONS:
        raise RemediateError(f"unknown remediation {rid!r}; known: "
                             + ", ".join(sorted(REMEDIATIONS)))
    return REMEDIATIONS[rid]


def op_list(h: Host | None = None) -> dict:
    h = h or load_host()
    return {"remediations": [r.describe(h) for r in REMEDIATIONS.values()]}


def dry_run(rid: str, h: Host, undo: bool = False) -> dict:
    r = get(rid)
    if undo:
        st = _load_state(h, rid)
        if not r.reversible or st is None:
            return {"id": rid, "undo": True, "applies": False,
                    "reason": "nothing to undo (not applied by kevward on this host)"}
        return {"id": rid, "undo": True, "applies": True, "reason": "applied "
                f"{st.get('applied_at', '?')} (job {st.get('job_id') or '-'})", "state": st}
    applies, why = r.check(h)
    out = {"id": rid, "applies": applies, "reason": why, "reversible": r.reversible,
           "risk": r.risk, "treatment": r.treatment, "next": r.next}
    if applies:
        out["plan"] = r.plan(h)
    return out


def execute(rid: str, h: Host, *, undo: bool = False, job_id: str | None = None,
            now: datetime | None = None) -> dict:
    """Check → apply → verify (or undo). Returns the job result; raises
    RemediateError when it did not apply."""
    r = get(rid)
    now = now or datetime.now(timezone.utc)
    if undo:
        st = _load_state(h, rid)
        if not r.reversible or st is None:
            raise RemediateError("nothing to undo (not applied by kevward on this host)")
        done = r.undo(h, st)
        _save_state(h, rid, None)
        return {"id": rid, "undo": True, "done": done}
    applies, why = r.check(h)
    if not applies:
        raise RemediateError(f"does not apply: {why}")
    plan = r.plan(h)
    done = r.apply(h)
    _save_state(h, rid, {"applied_at": now.isoformat(timespec="seconds"),
                         "job_id": job_id, **done})
    h.installed = None
    ok, detail = r.verify(h)
    res = {"id": rid, "plan": plan, "done": done, "verified": ok, "verify": detail,
           "reversible": r.reversible, "treatment": r.treatment, "next": r.next}
    if not ok:
        res["undo_available"] = r.reversible
        raise RemediateError(f"verification failed: {detail}", res)
    return res


def for_cve(cve: str) -> list[str]:
    """Ids of the fixes that answer ``cve`` (#416). Pure."""
    return [r.id for r in REMEDIATIONS.values() if cve in r.cves]
