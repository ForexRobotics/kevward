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


class RemediateError(Exception):
    pass


class Why(str):
    """A reason: English text (logs, unknown codes) plus a stable ``code`` and
    ``args`` the console translates (#428)."""

    code: str
    args: dict

    def __new__(cls, code: str, text: str, **args):
        s = super().__new__(cls, text)
        s.code, s.args = code, {k: v for k, v in args.items() if v is not None}
        return s


def why_fields(reason) -> dict:
    """``reason``, ``reason_code``, ``reason_args`` for an answer."""
    return {"reason": str(reason), "reason_code": getattr(reason, "code", "other"),
            "reason_args": dict(getattr(reason, "args", {}) or {})}


def reboot(need: str, why_code: str | None = None, text: str | None = None, **args) -> dict:
    """``plan.reboot`` (#428): need "no" | "recommended" | "required"."""
    out = {"need": need}
    if why_code:
        out["why_code"] = why_code
    if args:
        out["why_args"] = args
    if text:
        out["text"] = text
    return out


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
    # PHP versions the web server config points at; None = read it (#452)
    php_referenced: set[str] | None = None
    php_referenced_read: bool = False

    def path(self, p: str) -> str:
        return os.path.join(self.root, p.lstrip("/"))

    def run(self, argv, timeout=600, input_=None):
        if input_ is not None and self.runner is None:     # stdin (e.g. s_client, #446)
            return run(argv, timeout=timeout, input_=input_)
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
    """A named fix = one plugin primitive with fixed arguments (#420). The
    primitive does the work; the remediation says when to offer it (CVEs,
    treatment) and keeps its own undo state."""
    id: str
    title: str
    risk: str
    summary: str
    plugin: str = ""
    primitive: str = ""
    args: dict = field(default_factory=dict)
    needs: str = "operate"
    # How the console's risk register counts it (#416): "avoid" removes the
    # exposure, "reduce" mitigates it, "prepare" changes nothing by itself
    # but lets the next step (``next``) bring the fix.
    treatment: str | None = None
    next: str | None = None
    cves: list[str] = field(default_factory=list)   # CVEs this fix answers
    # PQC Compass actions this fix carries out, as "<id>@<variant>" (#439):
    # the action's stable id and its variant (which service it is for), as in
    # pqc-compass's docs/json-schema.md (0.7.0+). One action may map to several
    # fixes (the console offers them side by side).
    pqc_actions: list[str] = field(default_factory=list)
    source: str | None = None     # where a rule came from (rule-based fixes, #423)

    @property
    def prim(self):
        from .primitives import get_primitive

        return get_primitive(self.plugin, self.primitive)

    @property
    def reversible(self) -> bool:
        return self.prim.reversible

    @property
    def restarts(self) -> list[str]:
        return list(self.prim.restarts)

    def check(self, h: Host) -> tuple[bool, str]:
        return self.prim.check(h, self.args)

    def plan(self, h: Host) -> dict:
        return self.prim.plan(h, self.args)

    def apply(self, h: Host) -> dict:
        return self.prim.apply(h, self.args)

    def verify(self, h: Host) -> tuple[bool, str]:
        return self.prim.verify(h, self.args)

    def health(self, h: Host) -> tuple[bool, str]:
        return self.prim.health(h, self.args)

    def undo(self, h: Host, state: dict) -> dict:
        if not self.reversible:
            raise RemediateError(f"{self.id} cannot be undone")
        return self.prim.undo(h, self.args, state)

    def describe(self, h: Host) -> dict:
        try:
            applies, why = self.check(h)
        except Exception as e:  # noqa: BLE001
            applies, why = False, Why("check_failed", f"check failed: {type(e).__name__}",
                                      error=type(e).__name__)
        out = {"id": self.id, "title": self.title, "applies": applies, **why_fields(why),
               "risk": self.risk, "restarts": self.restarts,
               "reversible": self.reversible, "needs": self.needs, "summary": self.summary,
               "treatment": self.treatment or self.prim.treatment, "next": self.next,
               "cves": list(self.cves), "pqc_actions": list(self.pqc_actions),
               "plugin": self.plugin,
               "primitive": self.primitive, "args": dict(self.args),
               "applied": _load_state(h, self.id) is not None}
        if self.source:
            out["source"] = self.source
        return out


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


# --- 2. unused libapache2-mod-php* ------------------------------------------------------------

def removal_set(h: Host, pkgs: list[str]) -> list[str] | None:
    r = h.run(["apt-get", "-s", "remove", *pkgs], timeout=120)
    if r.rc != 0:
        return None
    return sorted({m.group(1) for m in re.finditer(r"^Remv (\S+)", r.out or "", re.M)})


# --- 3. Dirty Wrap: keep the tls module from loading --------------------------------------

def ktls_users(h: Host) -> list[str]:
    hits = []
    for p in glob.glob(h.path("/etc/nginx/**/*.conf"), recursive=True) + \
            glob.glob(h.path("/etc/nginx/sites-enabled/*")):
        if re.search(r"^\s*ssl_conf_command\s+Options\s+.*KTLS", _read(p), re.M | re.I):
            hits.append("/" + os.path.relpath(p, h.root))
    return hits


REMEDIATIONS: dict[str, Remediation] = {r.id: r for r in (
    Remediation(
        id="apt.repo.ondrej-php-to-sury",
        title="Move PHP from the frozen ondrej/php PPA to packages.sury.org",
        risk="low", plugin="apt_base", primitive="repo.migrate",
        args={"migration": "ondrej-php-to-sury"}, treatment="prepare", next="apply",
        summary="Installs debsuryorg-repository-php (from the PPA, signed by the key apt "
                "already trusts), disables the PPA entry, runs apt update. No package is "
                "removed or downgraded; apply the PHP updates afterwards."),
    Remediation(
        id="apt.remove.unused-mod-php",
        title="Remove the unused Apache PHP module (libapache2-mod-php*)",
        risk="low", plugin="apache", primitive="package.remove-unused-module",
        args={"module": "php"}, treatment="avoid",
        cves=["CVE-2026-151113", "CVE-2026-150630"],
        summary="apache2 is stopped and disabled and has no php module enabled; removes "
                "libapache2-mod-php* only (refused if apt would remove anything else). "
                "Undo reinstalls them."),
    Remediation(
        id="postfix.tls.enable",
        title="Postfix: turn TLS on with this host's certbot certificate",
        risk="low", plugin="postfix", primitive="tls.enable", args={}, treatment="reduce",
        pqc_actions=["enable-tls@postfix"],
        summary="smtpd_tls_security_level = may with /etc/letsencrypt/live/<this host>/ "
                "fullchain.pem and privkey.pem, protocols >=TLSv1.2, and a certbot deploy "
                "hook that reloads Postfix (skipped if one already does). Senders without "
                "TLS still deliver in plain text. Only when exactly one valid certificate "
                "matches the host name; none is created. postfix check, then reload; "
                "restored automatically if either fails. Apply this before the min-1.2 "
                "fixes."),
    Remediation(
        id="postfix.tls.min-1.2-mandatory",
        title="Postfix: require TLS 1.2 or later where TLS is mandatory",
        risk="low", plugin="postfix", primitive="tls.set",
        args={"profile": "min-1.2-mandatory"}, treatment="reduce",
        pqc_actions=["disable-legacy-tls@postfix"],
        summary="smtpd_tls_mandatory_protocols = >=TLSv1.2 (submission and other ports "
                "where TLS is required). postfix check, then reload; restored "
                "automatically if either fails."),
    Remediation(
        id="postfix.tls.min-1.2-all",
        title="Postfix: TLS 1.2 or later everywhere, including port 25",
        risk="medium", plugin="postfix", primitive="tls.set",
        args={"profile": "min-1.2-all"}, treatment="reduce",
        pqc_actions=["disable-legacy-tls@postfix"],
        summary="Also smtpd_tls_protocols = >=TLSv1.2: senders that only speak TLS 1.0 / "
                "1.1 will deliver to port 25 in plain text instead. postfix check, then "
                "reload; restored automatically if either fails."),
    Remediation(
        id="postfix.tls.add-x25519mlkem768",
        title="Postfix: offer the post-quantum key exchange X25519MLKEM768",
        risk="low", plugin="postfix", primitive="tls.set",
        args={"profile": "add-x25519mlkem768"}, treatment="reduce",
        pqc_actions=["postfix-pq-curves@generic"],
        summary="Puts X25519MLKEM768 first in tls_eecdh_auto_curves (OpenSSL 3.5 or later). "
                "postfix check, then reload; restored automatically if either fails."),
    Remediation(
        id="kernel.mitigate.tls-module",
        title="Keep the kernel tls module from loading (Dirty Wrap and other kTLS flaws)",
        risk="low", plugin="kernel", primitive="module.block", args={"module": "tls"},
        treatment="reduce", cves=["CVE-2026-145930", "CVE-2026-23240"],
        summary="Writes /etc/modprobe.d/kevward-tls.conf with 'install tls /bin/false'. "
                "Refused when nginx uses kernel TLS or tls is in use. A loaded module "
                "stays until the next reboot."),
) + tuple(
    Remediation(
        id=f"php.fpm.stop-unused-{v}",
        title=f"Stop php{v}-fpm: running, but the web server does not use it",
        risk="low", plugin="php", primitive="fpm.stop-unused", args={"version": v},
        treatment="avoid",
        summary=f"Stops and masks php{v}-fpm.service. Only when nginx / Apache do not "
                f"reference PHP {v} (their configuration is read; refused when it cannot "
                "be). Undo unmasks it and starts it again if it was running. Anything else "
                "that talks to its socket stops working.")
    for v in ("7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5")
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
    from .primitives import catalog

    h = h or load_host()
    return {"remediations": [r.describe(h) for r in REMEDIATIONS.values()],
            "primitives": catalog()}


def dry_run(rid: str, h: Host, undo: bool = False) -> dict:
    r = get(rid)
    r.prim.validate(r.args)
    if undo:
        st = _load_state(h, rid)
        if not r.reversible or st is None:
            return {"id": rid, "undo": True, "applies": False, **why_fields(Why(
                "nothing_to_undo", "nothing to undo (not applied by kevward on this host)"))}
        return {"id": rid, "undo": True, "applies": True, **why_fields(Why(
            "applied_by_kevward", f"applied {st.get('applied_at', '?')} "
            f"(job {st.get('job_id') or '-'})", at=st.get("applied_at"),
            job_id=st.get("job_id"))), "state": st}
    applies, why = r.check(h)
    out = {"id": rid, "applies": applies, **why_fields(why), "reversible": r.reversible,
           "risk": r.risk, "treatment": r.treatment or r.prim.treatment, "next": r.next}
    if applies:
        out["plan"] = r.plan(h)
    return out


def execute(rid: str, h: Host, *, undo: bool = False, job_id: str | None = None,
            now: datetime | None = None) -> dict:
    """Check → apply → verify (or undo). Returns the job result; raises
    RemediateError when it did not apply."""
    r = get(rid)
    r.prim.validate(r.args)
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
    healthy, hdetail = r.health(h) if ok else (None, "not checked")
    res = {"id": rid, "plan": plan, "done": done, "verified": ok, "verify": detail,
           "healthy": healthy, "health": hdetail, "reversible": r.reversible,
           "treatment": r.treatment or r.prim.treatment, "next": r.next}
    if not ok:
        res["undo_available"] = r.reversible
        raise RemediateError(f"verification failed: {detail}", res)
    if not healthy:
        res["undo_available"] = r.reversible
        raise RemediateError(f"health check failed: {hdetail}", res)
    return res


def for_cve(cve: str) -> list[str]:
    """Ids of the fixes that answer ``cve`` (#416). Pure."""
    return [r.id for r in REMEDIATIONS.values() if cve in r.cves]
