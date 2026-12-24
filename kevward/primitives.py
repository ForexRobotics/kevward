# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Mitigation primitives that plugins declare (#420).

A primitive is a fixed operation of one service plugin that takes typed,
bounded arguments: ``kernel`` ``module.block`` {module: tls}. Remediations
(code, #416) and rules (data, #421) can only pick a primitive and give it
arguments its schema allows — nothing else can be expressed, so a rule can
never carry a command.

Every primitive has: an argument schema, ``check`` (applies? safe?),
``plan``, ``apply`` (returns what undo needs), ``verify`` (did it take),
``health`` (did it break anything), ``undo``, a ``treatment`` and the
restarts / reloads it causes. New primitives come with kevward releases.
"""

from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .remediate import (
    _APT_ENV,
    _MOD_PHP,
    SUPPORTED_CODENAMES,
    Host,
    RemediateError,
    Why,
    _apt_ok,
    _backup,
    _read,
    _write,
    ktls_users,
    ppa_files,
    reboot,
    removal_set,
    sury_files,
)


class ArgError(ValueError):
    pass


@dataclass
class Arg:
    """One argument: ``kind`` "str" or "int"; ``choices`` (exact values) or
    ``pattern`` (fullmatch) bound it. Every argument is required."""
    kind: str = "str"
    choices: tuple = ()
    pattern: str | None = None

    def check(self, name: str, v):
        if self.kind == "int":
            if not isinstance(v, int) or isinstance(v, bool):
                raise ArgError(f"{name} must be an integer")
        elif not isinstance(v, str):
            raise ArgError(f"{name} must be a string")
        if self.choices and v not in self.choices:
            raise ArgError(f"{name} must be one of {', '.join(map(str, self.choices))}")
        if self.pattern and not re.fullmatch(self.pattern, str(v)):
            raise ArgError(f"{name} has a value this primitive does not allow")


@dataclass
class Primitive:
    plugin: str
    name: str
    title: str
    args: dict[str, Arg]
    treatment: str
    reversible: bool = True
    restarts: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.plugin}.{self.name}"

    def validate(self, args) -> dict:
        if not isinstance(args, dict):
            raise ArgError("args must be an object")
        extra = set(args) - set(self.args)
        if extra:
            raise ArgError(f"unknown argument(s) for {self.key}: {', '.join(sorted(extra))}")
        for n, spec in self.args.items():
            if n not in args:
                raise ArgError(f"{self.key} needs {n}")
            spec.check(n, args[n])
        self.validate_more(args)
        return dict(args)

    def validate_more(self, args) -> None:
        pass

    def schema(self) -> dict:
        return {"plugin": self.plugin, "primitive": self.name, "title": self.title,
                "treatment": self.treatment, "reversible": self.reversible,
                "restarts": list(self.restarts),
                "args": {n: {"type": a.kind,
                             **({"enum": list(a.choices)} if a.choices else {}),
                             **({"pattern": a.pattern} if a.pattern else {})}
                         for n, a in self.args.items()}}

    # the steps; ``args`` already validated
    def check(self, h: Host, args) -> tuple[bool, str]:
        raise NotImplementedError

    def plan(self, h: Host, args) -> dict:
        raise NotImplementedError

    def apply(self, h: Host, args) -> dict:
        raise NotImplementedError

    def verify(self, h: Host, args) -> tuple[bool, str]:
        raise NotImplementedError

    def health(self, h: Host, args) -> tuple[bool, str]:
        return True, "nothing else to check"

    def undo(self, h: Host, args, state: dict) -> dict:
        raise RemediateError(f"{self.key} cannot be undone")


# --- apt_base: repo.migrate -------------------------------------------------------------------

class RepoMigrate(Primitive):
    def check(self, h, args):
        if h.codename not in SUPPORTED_CODENAMES:
            return False, Why("unsupported_release", f"Ubuntu {h.codename or '?'} is not supported "
                               "(jammy, noble)", codename=h.codename or None)
        if not ppa_files(h):
            return False, Why("no_ppa_entry", "no ondrej/php PPA entry in the apt sources")
        files = ["/" + os.path.relpath(f, h.root) for f in ppa_files(h)]
        return True, Why("ppa_entry_found", "ondrej/php PPA entry in " + ", ".join(files),
                         files=files)

    def plan(self, h, args):
        files = [os.path.relpath(f, h.root) for f in ppa_files(h)]
        return {"commands": ["apt-get install -y debsuryorg-repository-php",
                             *[f"disable the PPA entry in /{f}" for f in files],
                             "apt-get update"],
                "files_changed": ["/" + f for f in files],
                "packages_in": ["debsuryorg-repository-php"], "packages_out": [],
                "restarts": []}

    def apply(self, h, args):
        from .remediate import _PPA

        # The package comes from the PPA itself, signed by the key apt already trusts.
        _apt_ok(h.run([*_APT_ENV, "apt-get", "install", "-y", "debsuryorg-repository-php"]))
        backups = []
        for f in ppa_files(h):
            text = _read(f)
            bak = _backup(h, self.key, f)
            backups.append({"path": f, "backup": bak})
            own_file = os.path.basename(f) != "sources.list" and (
                f.endswith(".sources") or all(
                    _PPA.match(line) or not line.strip() or line.lstrip().startswith("#")
                    for line in text.splitlines()))
            if own_file:
                os.remove(f)
            else:
                _write(f, "\n".join(("# disabled by kevward (#416): " + line)
                                    if _PPA.match(line) else line
                                    for line in text.splitlines()) + "\n")
        _apt_ok(h.run([*_APT_ENV, "apt-get", "update"], timeout=600))
        return {"backups": backups, "installed": ["debsuryorg-repository-php"]}

    def verify(self, h, args):
        if ppa_files(h):
            return False, "an ondrej/php PPA entry is still active"
        if not sury_files(h):
            return False, "no packages.sury.org/php entry after installing " \
                          "debsuryorg-repository-php"
        return True, "apt now uses " + ", ".join(
            "/" + os.path.relpath(f, h.root) for f in sury_files(h))

    def health(self, h, args):
        r = h.run(["apt-cache", "policy"], timeout=60)
        return (r.rc == 0, "apt reads its sources" if r.rc == 0 else
                "apt-cache policy failed after the move")

    def undo(self, h, args, state):
        import shutil

        for b in state.get("backups") or []:
            shutil.copy2(b["backup"], b["path"])
        _apt_ok(h.run([*_APT_ENV, "apt-get", "remove", "-y", "debsuryorg-repository-php"]))
        _apt_ok(h.run([*_APT_ENV, "apt-get", "update"], timeout=600))
        return {"restored": [b["path"] for b in state.get("backups") or []]}


# --- apache: package.remove-unused-module -----------------------------------------------------

_APACHE_MODS = {"php": _MOD_PHP,
                "perl": re.compile(r"^libapache2-mod-perl2$"),
                "python": re.compile(r"^libapache2-mod-(?:python|wsgi-py3)$")}


class RemoveUnusedModule(Primitive):
    def pkgs(self, h, args):
        rx = _APACHE_MODS[args["module"]]
        return sorted(p for p in h.pkgs() if rx.match(p))

    def check(self, h, args):
        import glob

        pkgs = self.pkgs(h, args)
        if not pkgs:
            return False, Why("no_module_package", f"no libapache2-mod-{args['module']} package "
                             "installed", module=args["module"])
        active, enabled = h.unit("apache2")
        if active == "active" or enabled == "enabled":
            return False, Why("apache_may_use_module", f"apache2 is {active} / {enabled}: "
                              f"mod_{args['module']} may be in use", module=args["module"],
                              active=active, enabled=enabled)
        if glob.glob(h.path(f"/etc/apache2/mods-enabled/{args['module']}*.load")):
            return False, Why("module_enabled_in_apache", f"{args['module']} is enabled in apache2 "
                              "mods-enabled", module=args["module"])
        gone = removal_set(h, pkgs)
        if gone is None:
            return False, Why("apt_simulation_failed", "apt-get -s remove failed")
        rx = _APACHE_MODS[args["module"]]
        extra = [p for p in gone if not rx.match(p)]
        if extra:
            return False, Why("would_remove_more",
                              "removing would also remove: " + ", ".join(extra[:8]),
                              packages=extra[:8])
        return True, Why("unused_module_installed",
                         f"{', '.join(pkgs)} installed; apache2 {active} / {enabled}",
                         packages=pkgs, active=active, enabled=enabled)

    def plan(self, h, args):
        pkgs = self.pkgs(h, args)
        return {"commands": ["apt-get remove -y " + " ".join(pkgs)], "files_changed": [],
                "packages_in": [], "packages_out": removal_set(h, pkgs) or pkgs,
                "restarts": []}

    def apply(self, h, args):
        pkgs = self.pkgs(h, args)
        vers = {p: h.pkgs()[p] for p in pkgs}
        _apt_ok(h.run([*_APT_ENV, "apt-get", "remove", "-y", *pkgs]))
        h.installed = None
        return {"removed": vers}

    def verify(self, h, args):
        left = self.pkgs(h, args)
        return (not left, "removed" if not left else "still installed: " + ", ".join(left))

    def undo(self, h, args, state):
        pkgs = sorted(state.get("removed") or {})
        if pkgs:
            _apt_ok(h.run([*_APT_ENV, "apt-get", "install", "-y", *pkgs]))
        return {"reinstalled": pkgs}


# --- kernel: module.block -----------------------------------------------------------------------

#: Modules that may be blocked: rarely needed on a server and a common
#: mitigation target. Anything else (storage, network drivers …) could
#: leave a host unbootable, so it is not allowed.
BLOCKABLE_MODULES = (
    "tls", "dccp", "sctp", "rds", "tipc", "n_hdlc", "cramfs", "freevxfs", "jffs2",
    "hfs", "hfsplus", "udf", "usb_storage", "firewire_core", "bluetooth", "btusb",
    "ksmbd", "nfc", "rxrpc", "af_rxrpc", "can", "atm", "ax25", "netrom", "rose", "x25",
    "appletalk", "llc2", "vivid", "cifs", "nfsd", "esp4_offload", "esp6_offload",
)


def module_state(h: Host, name: str) -> tuple[bool, int]:
    try:
        with open(h.path("/proc/modules")) as fh:
            for line in fh:
                w = line.split()
                if w and w[0] == name:
                    return True, int(w[2]) if len(w) > 2 and w[2].isdigit() else 0
    except OSError:
        pass
    return False, 0


class ModuleBlock(Primitive):
    def conf(self, h, args):
        return h.path(f"/etc/modprobe.d/kevward-{args['module']}.conf")

    def line(self, args):
        return f"install {args['module']} /bin/false"

    def check(self, h, args):
        m = args["module"]
        if self.line(args) in _read(self.conf(h, args)):
            return False, Why("already_blocked",
                              f"/etc/modprobe.d/kevward-{m}.conf already blocks {m}", module=m)
        if m == "tls":
            users = ktls_users(h)
            if users:
                return False, Why("nginx_ktls_in_use", "nginx uses kernel TLS (KTLS) in "
                                  + ", ".join(users[:4]), files=users[:4])
        loaded, refs = module_state(h, m)
        if refs:
            return False, Why("module_in_use", f"{m} is loaded and in use ({refs} user(s))",
                              module=m, refs=refs)
        if loaded:
            return True, Why("module_loaded_unused", f"{m} is loaded but unused"
                             + ("; nothing uses kernel TLS" if m == "tls" else ""), module=m)
        return True, Why("module_not_loaded", f"{m} is not loaded"
                         + ("; nothing uses kernel TLS" if m == "tls" else ""), module=m)

    def plan(self, h, args):
        m = args["module"]
        loaded, _ = module_state(h, m)
        cmds = [f"write /etc/modprobe.d/kevward-{m}.conf: {self.line(args)}"]
        if loaded:     # #428: unload it now when nothing uses it
            cmds.append(f"modprobe -r {m}")
        return {"commands": cmds,
                "files_changed": [f"/etc/modprobe.d/kevward-{m}.conf"],
                "packages_in": [], "packages_out": [], "restarts": [],
                "reboot": reboot("no", "module_unloaded_now" if loaded else None,
                                 text=(f"not needed: {m} is unloaded now" if loaded
                                       else "not needed"), module=m)}

    def apply(self, h, args):
        m = args["module"]
        _write(self.conf(h, args), f"# written by kevward ({self.key}, #420); remove this "
                                   f"file to undo\n{self.line(args)}\n")
        loaded, refs = module_state(h, m)
        unloaded, why = False, None
        if loaded and not refs:
            r = h.run(["modprobe", "-r", m], timeout=60)
            unloaded = r.rc == 0 and not module_state(h, m)[0]
            if not unloaded:
                why = "module_busy" if "in use" in (r.err or r.out or "").lower() \
                    else "unload_failed"
        elif loaded:
            why = "module_in_use"
        still = module_state(h, m)[0]
        return {"file": f"/etc/modprobe.d/kevward-{m}.conf", "unloaded": unloaded,
                "loaded": still, "reboot_recommended": still,
                "reboot": (reboot("recommended", why or "module_loaded",
                                  text=f"recommended: {m} is still loaded", module=m)
                           if still else reboot("no", text="not needed"))}

    def verify(self, h, args):
        m = args["module"]
        ok = self.line(args) in _read(self.conf(h, args))
        if not ok:
            return False, Why("not_written", "file not written", module=m)
        if module_state(h, m)[0]:
            return True, Why("blocked_still_loaded", f"/etc/modprobe.d/kevward-{m}.conf "
                             f"blocks {m}; {m} stays loaded until a reboot", module=m)
        return True, Why("blocked_and_unloaded", f"/etc/modprobe.d/kevward-{m}.conf blocks "
                         f"{m}; {m} is not loaded", module=m)

    def undo(self, h, args, state):
        try:
            os.remove(self.conf(h, args))
        except FileNotFoundError:
            pass
        return {"removed": f"/etc/modprobe.d/kevward-{args['module']}.conf"}


# --- kernel: sysctl.set --------------------------------------------------------------------------

#: Hardening sysctls a mitigation may set, with the values allowed.
SYSCTLS = {
    "kernel.unprivileged_bpf_disabled": (1, 2),
    "kernel.kptr_restrict": (1, 2),
    "kernel.dmesg_restrict": (1,),
    "kernel.yama.ptrace_scope": (1, 2, 3),
    "kernel.io_uring_disabled": (1, 2),
    "kernel.kexec_load_disabled": (1,),
    "kernel.unprivileged_userns_clone": (0,),
    "user.max_user_namespaces": (0,),
    "net.core.bpf_jit_harden": (1, 2),
    "net.ipv4.conf.all.rp_filter": (1, 2),
    "fs.suid_dumpable": (0,),
}


def _proc_sys(h: Host, key: str) -> str:
    return h.path("/proc/sys/" + key.replace(".", "/"))


class SysctlSet(Primitive):
    def validate_more(self, args):
        if args["value"] not in SYSCTLS[args["key"]]:
            raise ArgError(f"{args['key']} may only be set to "
                           + ", ".join(map(str, SYSCTLS[args["key"]])))

    def conf(self, h, args):
        return h.path(f"/etc/sysctl.d/90-kevward-{args['key']}.conf")

    def current(self, h, args) -> str | None:
        v = _read(_proc_sys(h, args["key"])).strip()
        return v or None

    def check(self, h, args):
        cur = self.current(h, args)
        if cur is None:
            return False, Why("sysctl_missing", f"{args['key']} does not exist on this kernel",
                              key=args["key"])
        if cur == str(args["value"]) and os.path.isfile(self.conf(h, args)):
            return False, Why("sysctl_already_set", f"{args['key']} is already {cur} (kevward)",
                              key=args["key"], value=cur)
        return True, Why("sysctl_current", f"{args['key']} is {cur}", key=args["key"], value=cur)

    def plan(self, h, args):
        return {"commands": [f"sysctl -w {args['key']}={args['value']}"],
                "files_changed": [f"/etc/sysctl.d/90-kevward-{args['key']}.conf"],
                "packages_in": [], "packages_out": [], "restarts": []}

    def apply(self, h, args):
        old = self.current(h, args)
        _write(self.conf(h, args), f"# written by kevward ({self.key}, #420)\n"
                                   f"{args['key']} = {args['value']}\n")
        r = h.run(["sysctl", "-w", f"{args['key']}={args['value']}"], timeout=30)
        if r.rc != 0:
            raise RemediateError(((r.err or r.out or "").strip() or "sysctl failed")[:200])
        return {"old": old}

    def verify(self, h, args):
        cur = self.current(h, args)
        return cur == str(args["value"]), f"{args['key']} = {cur}"

    def undo(self, h, args, state):
        try:
            os.remove(self.conf(h, args))
        except FileNotFoundError:
            pass
        if state.get("old") is not None:
            h.run(["sysctl", "-w", f"{args['key']}={state['old']}"], timeout=30)
        return {"restored": state.get("old")}


# --- common: service.stop ------------------------------------------------------------------------

#: Never stopped by a mitigation: the host would become unreachable or unmanaged.
PROTECTED_UNITS = re.compile(
    r"^(ssh|sshd|systemd-.*|dbus|networking|NetworkManager|network-manager|"
    r"kevward.*|truthgate.*|cron|rsyslog|journald|getty@.*|serial-getty@.*|"
    r"cloud-init.*|unattended-upgrades|fail2ban)(\.service)?$")


class ServiceStop(Primitive):
    def validate_more(self, args):
        if PROTECTED_UNITS.match(args["service"]):
            raise ArgError(f"{args['service']} may not be stopped by a mitigation")

    def unit(self, args):
        s = args["service"]
        return s if s.endswith(".service") else s + ".service"

    def check(self, h, args):
        active, enabled = h.unit(self.unit(args))
        if enabled in ("masked", "masked-runtime"):
            return False, Why("service_masked", f"{self.unit(args)} is already masked",
                              service=self.unit(args))
        if active in ("unknown", "") and enabled in ("unknown", "", "not-found"):
            return False, Why("service_missing", f"{self.unit(args)} does not exist",
                              service=self.unit(args))
        return True, Why("service_state", f"{self.unit(args)} is {active} / {enabled}",
                         service=self.unit(args), active=active, enabled=enabled)

    def plan(self, h, args):
        u = self.unit(args)
        return {"commands": [f"systemctl stop {u}", f"systemctl mask {u}"],
                "files_changed": [f"/etc/systemd/system/{u}"], "packages_in": [],
                "packages_out": [], "restarts": [u]}

    def apply(self, h, args):
        u = self.unit(args)
        was = h.unit(u)
        for argv in (["systemctl", "stop", u], ["systemctl", "mask", u]):
            r = h.run(argv, timeout=120)
            if r.rc != 0:
                raise RemediateError(((r.err or r.out or "").strip() or "systemctl failed")
                                     [:200])
        h.service_state.pop(u, None)
        return {"was": list(was)}

    def verify(self, h, args):
        active, enabled = h.unit(self.unit(args))
        ok = active != "active" and enabled.startswith("masked")
        return ok, f"{self.unit(args)} is {active} / {enabled}"

    def undo(self, h, args, state):
        u = self.unit(args)
        h.run(["systemctl", "unmask", u], timeout=60)
        was = state.get("was") or ["", ""]
        if was[1] == "enabled":
            h.run(["systemctl", "enable", u], timeout=60)
        if was[0] == "active":
            h.run(["systemctl", "start", u], timeout=120)
        h.service_state.pop(u, None)
        return {"restored": was}


class PhpFpmStopUnused(ServiceStop):
    """php<v>-fpm only when the web server does not use it (#452). The service
    name is derived from a fixed list of versions, never passed in."""

    def _args(self, args):
        return {"service": f"php{args['version']}-fpm"}

    def validate_more(self, args):
        return None

    @staticmethod
    def referenced(h):
        if not h.php_referenced_read:
            h.php_referenced_read = True
            if h.php_referenced is None and h.root == "/":
                from .plugins import _webserve as ws
                from .util import have
                n = have("nginx")
                a = ws.apache_conf_text()
                h.php_referenced = ws.referenced_versions(ws.nginx_dump() if n else None, a,
                                                          n, a is not None)
        return h.php_referenced

    def check(self, h, args):
        u = self.unit(self._args(args))
        active, enabled = h.unit(u)
        if active != "active":
            return False, Why("service_state", f"{u} is {active} / {enabled}", service=u,
                              active=active, enabled=enabled)
        refs = self.referenced(h)
        if refs is None:
            return False, Why("webserver_config_unreadable", "the web server configuration "
                              f"could not be read, so whether {u} is used is unknown",
                              service=u)
        if args["version"] in refs:
            return False, Why("php_fpm_in_use", f"the web server uses PHP {args['version']}",
                              service=u, version=args["version"])
        return True, Why("php_fpm_unused", f"{u} is running but nginx / Apache reference "
                         f"PHP {', '.join(sorted(refs)) or 'none'}", service=u,
                         version=args["version"], referenced=sorted(refs))

    def plan(self, h, args):
        return super().plan(h, self._args(args))

    def apply(self, h, args):
        return super().apply(h, self._args(args))

    def verify(self, h, args):
        return super().verify(h, self._args(args))

    def undo(self, h, args, state):
        return super().undo(h, self._args(args), state)


# --- postfix: tls.set -----------------------------------------------------------------------

PQ_GROUP = "X25519MLKEM768"
#: profile → the main.cf keys it sets (#434). Values are fixed here; only the
#: curve list is derived (the PQ hybrid group put in front of what is there).
POSTFIX_PROFILES = {
    "min-1.2-mandatory": {"smtpd_tls_mandatory_protocols": ">=TLSv1.2"},
    "min-1.2-all": {"smtpd_tls_mandatory_protocols": ">=TLSv1.2",
                    "smtpd_tls_protocols": ">=TLSv1.2"},
    "add-x25519mlkem768": {"tls_eecdh_auto_curves": None},
}


def _ver(s: str | None) -> tuple[int, ...] | None:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", s or "")
    return tuple(int(x) for x in m.groups() if x is not None) if m else None


class PostfixTls(Primitive):
    """postconf -e with a fixed profile; postfix check + reload; restores the
    saved values automatically when check or reload fails (#434)."""

    def _postconf(self, h, *args) -> str | None:
        r = h.run(["postconf", *args], timeout=30)
        return (r.out or "").strip() if r.rc == 0 else None

    def version(self, h):
        return self._postconf(h, "-d", "-h", "mail_version")

    def tls_off(self, h) -> str | None:
        """The security level when smtpd offers no TLS ("" = default none); None when
        it does. A blank level falls back to the legacy smtpd_use_tls."""
        lvl = (self._postconf(h, "-h", "smtpd_tls_security_level") or "").strip()
        if lvl in ("", "none"):
            if lvl == "" and (self._postconf(h, "-h", "smtpd_use_tls") or "").lower() \
                    in ("yes", "true", "1"):
                return None
            return lvl
        return None

    def openssl(self, h):
        r = h.run(["openssl", "version"], timeout=15)
        return (r.out or "").strip() if r.rc == 0 else None

    def targets(self, h, args) -> dict[str, str]:
        out = {}
        for k, v in POSTFIX_PROFILES[args["profile"]].items():
            if k == "tls_eecdh_auto_curves":
                cur = (self._postconf(h, "-h", k) or "").split()
                v = " ".join([PQ_GROUP] + [c for c in cur if c != PQ_GROUP]) if cur \
                    else f"{PQ_GROUP} X25519 prime256v1 secp384r1"
            out[k] = v
        return out

    def check(self, h, args):
        ver = self.version(h)
        if not ver:
            return False, Why("postfix_missing", "Postfix is not installed")
        if (_ver(ver) or (0,)) < (3, 6):
            return False, Why("postfix_too_old", f"Postfix {ver} is older than 3.6",
                              version=ver)
        if args["profile"].startswith("min-1.2"):
            off = self.tls_off(h)            # #446: protocols do nothing without TLS
            if off is not None:
                return False, Why("postfix_tls_off", "Postfix does not use TLS "
                                  f"(smtpd_tls_security_level = {off or '(default: none)'}); "
                                  "turn TLS on first (postfix.tls.enable)", level=off)
        if args["profile"] == "add-x25519mlkem768":
            ossl = self.openssl(h)
            if (_ver(ossl) or (0,)) < (3, 5):
                return False, Why("openssl_too_old", f"{ossl or 'OpenSSL ?'} is older than "
                                  f"3.5 ({PQ_GROUP} needs it)", version=ossl)
            cur = (self._postconf(h, "-h", "tls_eecdh_auto_curves") or "").split()
            if cur[:1] == [PQ_GROUP]:
                return False, Why("postfix_already_set", f"tls_eecdh_auto_curves already "
                                  f"starts with {PQ_GROUP}", key="tls_eecdh_auto_curves",
                                  value=" ".join(cur))
            return True, Why("postfix_current", f"tls_eecdh_auto_curves = {' '.join(cur)}",
                             key="tls_eecdh_auto_curves", value=" ".join(cur))
        todo = {k: v for k, v in self.targets(h, args).items()
                if self._postconf(h, "-h", k) != v}
        if not todo:
            k, v = next(iter(POSTFIX_PROFILES[args["profile"]].items()))
            return False, Why("postfix_already_set", f"{k} is already {v}", key=k, value=v)
        k = next(iter(todo))
        cur = self._postconf(h, "-h", k) or ""
        return True, Why("postfix_current", f"{k} = {cur or '(default)'}", key=k, value=cur)

    def plan(self, h, args):
        t = self.targets(h, args)
        return {"commands": [f"postconf -e '{k} = {v}'" for k, v in t.items()]
                + ["postfix check", "postfix reload"],
                "files_changed": ["/etc/postfix/main.cf"], "packages_in": [],
                "packages_out": [], "restarts": ["postfix (reload)"]}

    def _restore(self, h, saved: dict) -> None:
        for k, v in saved.items():
            if v is None:
                h.run(["postconf", "-X", k], timeout=30)
            else:
                h.run(["postconf", "-e", f"{k} = {v}"], timeout=30)

    def _reload(self, h) -> None:
        if h.run(["postfix", "status"], timeout=30).rc == 0:
            r = h.run(["postfix", "reload"], timeout=60)
            if r.rc != 0:
                raise RemediateError((r.err or r.out or "postfix reload failed").strip()[:200])

    def apply(self, h, args):
        t = self.targets(h, args)
        saved = {}
        for k in t:      # what main.cf says now (None: not set there)
            line = self._postconf(h, "-n", k) or ""
            saved[k] = line.split("=", 1)[1].strip() if "=" in line else None
        for k, v in t.items():
            r = h.run(["postconf", "-e", f"{k} = {v}"], timeout=30)
            if r.rc != 0:
                self._restore(h, saved)
                raise RemediateError(Why("postfix_check_failed", f"postconf -e {k} failed",
                                         error=(r.err or r.out or "").strip()[:200]))
        chk = h.run(["postfix", "check"], timeout=60)
        try:
            if chk.rc != 0:
                raise RemediateError((chk.err or chk.out or "postfix check failed").strip()
                                     [:200])
            self._reload(h)
        except RemediateError as e:
            self._restore(h, saved)
            try:
                self._reload(h)
            except RemediateError:
                pass
            raise RemediateError(Why("postfix_check_failed",
                                     f"postfix check/reload failed, restored: {e}",
                                     error=str(e)[:200])) from None
        return {"saved": saved, "set": t}

    def verify(self, h, args):
        t = self.targets(h, args) if args["profile"] != "add-x25519mlkem768" else None
        if t is None:
            cur = (self._postconf(h, "-h", "tls_eecdh_auto_curves") or "").split()
            ok = cur[:1] == [PQ_GROUP]
            return ok, Why("postfix_current", f"tls_eecdh_auto_curves = {' '.join(cur)}",
                           key="tls_eecdh_auto_curves", value=" ".join(cur))
        bad = {k: self._postconf(h, "-h", k) for k, v in t.items()
               if self._postconf(h, "-h", k) != v}
        if bad:
            k, v = next(iter(bad.items()))
            return False, Why("postfix_current", f"{k} = {v}", key=k, value=v)
        return True, Why("postfix_already_set", "; ".join(f"{k} = {v}" for k, v in t.items()),
                         key=next(iter(t)), value=next(iter(t.values())))

    def health(self, h, args):
        r = h.run(["postfix", "status"], timeout=30)
        return (r.rc == 0, "postfix is running" if r.rc == 0 else "postfix is not running")

    def undo(self, h, args, state):
        self._restore(h, state.get("saved") or {})
        self._reload(h)
        return {"restored": state.get("saved") or {}}


LE_LIVE = "/etc/letsencrypt/live"
LE_DEPLOY = "/etc/letsencrypt/renewal-hooks/deploy"
KEVWARD_HOOK = LE_DEPLOY + "/kevward-reload-postfix.sh"
HOOK_BODY = "#!/bin/sh\n# kevward (#446): reload Postfix when certbot renews its certificate\n" \
            "systemctl reload postfix\n"


def _not_after(s: str) -> datetime | None:
    m = re.search(r"notAfter=(.+)", s or "")
    if not m:
        return None
    try:
        return datetime.strptime(" ".join(m.group(1).split()), "%b %d %H:%M:%S %Y %Z") \
            .replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class PostfixTlsEnable(PostfixTls):
    """Turn smtpd TLS on with the host's own certbot certificate (#446):
    security level may, cert/key from /etc/letsencrypt/live/<name>/, protocols
    >=TLSv1.2, and a certbot deploy hook that reloads Postfix. Never creates or
    renews a certificate; refuses when none or more than one fits."""

    def names(self, h) -> list[str]:
        out = []
        r = h.run(["hostname", "-f"], timeout=15)
        for n in ((r.out or "").strip() if r.rc == 0 else "",
                  self._postconf(h, "-h", "myhostname") or ""):
            n = n.strip().rstrip(".").lower()
            if n and n not in out:
                out.append(n)
        return out

    def certificate(self, h) -> tuple[str | None, Why | None]:
        """(name, None) for the one certificate to use, else (None, the reason)."""
        names = self.names(h)
        found = [n for n in names
                 if os.path.exists(h.path(f"{LE_LIVE}/{n}/fullchain.pem"))
                 and os.path.exists(h.path(f"{LE_LIVE}/{n}/privkey.pem"))]
        if not found:
            hn = names[0] if names else ""
            return None, Why("tls_cert_not_found", f"no certbot certificate in {LE_LIVE}/ "
                             f"for {' or '.join(names) or 'this host'}", hostname=hn)
        valid, expired = [], []
        now = datetime.now(timezone.utc)
        for n in found:
            r = h.run(["openssl", "x509", "-noout", "-enddate", "-in",
                       h.path(f"{LE_LIVE}/{n}/fullchain.pem")], timeout=15)
            na = _not_after(r.out) if r.rc == 0 else None
            if na is None or na <= now:
                expired.append((n, na.strftime("%Y-%m-%dT%H:%M:%SZ") if na else ""))
            else:
                valid.append(n)
        if len(valid) > 1:
            return None, Why("tls_cert_ambiguous", f"more than one certificate fits: "
                             f"{', '.join(valid)}", names=valid)
        if not valid:
            n, na = expired[0]
            return None, Why("tls_cert_expired", f"the certificate for {n} has expired"
                             + (f" ({na})" if na else ""), name=n, not_after=na)
        return valid[0], None

    def targets(self, h, args) -> dict[str, str]:
        name, why = self.certificate(h)
        if name is None:
            raise RemediateError(why)
        return {"smtpd_tls_security_level": "may",
                "smtpd_tls_cert_file": f"{LE_LIVE}/{name}/fullchain.pem",
                "smtpd_tls_key_file": f"{LE_LIVE}/{name}/privkey.pem",
                "smtpd_tls_mandatory_protocols": ">=TLSv1.2",
                "smtpd_tls_protocols": ">=TLSv1.2"}

    def existing_hook(self, h) -> str | None:
        """A deploy hook (not kevward's) that already reloads Postfix."""
        d = h.path(LE_DEPLOY)
        for f in sorted(glob.glob(os.path.join(d, "*"))):
            if os.path.basename(f) == os.path.basename(KEVWARD_HOOK) or not os.path.isfile(f):
                continue
            try:
                body = open(f, errors="replace").read(65536)
            except OSError:
                continue
            if re.search(r"reload\s+postfix|postfix\s+reload", body):
                return "/" + os.path.relpath(f, h.root)
        return None

    def check(self, h, args):
        ver = self.version(h)
        if not ver:
            return False, Why("postfix_missing", "Postfix is not installed")
        if (_ver(ver) or (0,)) < (3, 6):
            return False, Why("postfix_too_old", f"Postfix {ver} is older than 3.6",
                              version=ver)
        off = self.tls_off(h)
        if off is None:
            lvl = self._postconf(h, "-h", "smtpd_tls_security_level") or ""
            return False, Why("postfix_tls_already_on", "Postfix already offers TLS "
                              f"(smtpd_tls_security_level = {lvl or '(smtpd_use_tls)'})",
                              level=lvl)
        name, why = self.certificate(h)
        if name is None:
            return False, why
        cert = f"{LE_LIVE}/{name}/fullchain.pem"
        return True, Why("postfix_tls_off", f"TLS is off (smtpd_tls_security_level = "
                         f"{off or '(default: none)'}); will use {cert}", level=off, cert=cert)

    def plan(self, h, args):
        p = super().plan(h, args)
        if not self.existing_hook(h):
            p["commands"].append(f"install -m 755 (systemctl reload postfix) {KEVWARD_HOOK}")
            p["files_changed"].append(KEVWARD_HOOK)
        return p

    def apply(self, h, args):
        done = super().apply(h, args)
        hook = self.existing_hook(h)
        done["hook"], done["hook_existing"] = None, hook
        if not hook:
            try:
                path = h.path(KEVWARD_HOOK)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as fh:
                    fh.write(HOOK_BODY)
                os.chmod(path, 0o755)
                done["hook"] = KEVWARD_HOOK
            except OSError as e:
                self._restore(h, done["saved"])
                self._reload(h)
                raise RemediateError(Why("postfix_check_failed", f"could not write the certbot "
                                         f"hook, restored: {e}", error=str(e)[:200])) from None
        return done

    def verify(self, h, args):
        try:
            t = self.targets(h, args)
        except RemediateError as e:
            return False, e.args[0]
        for k, v in t.items():
            cur = self._postconf(h, "-h", k)
            if cur != v:
                return False, Why("postfix_current", f"{k} = {cur}", key=k, value=cur or "")
        name = t["smtpd_tls_cert_file"].split("/")[-2]
        x = h.run(["openssl", "x509", "-noout", "-subject", "-ext", "subjectAltName", "-in",
                   h.path(t["smtpd_tls_cert_file"])], timeout=15)
        if x.rc != 0 or name not in (x.out or "").lower():
            return False, Why("tls_cert_not_found", f"the certificate does not name {name}",
                              hostname=name)
        s = h.run(["openssl", "s_client", "-starttls", "smtp", "-connect", "127.0.0.1:25",
                   "-servername", name, "-brief"], timeout=30, input_="")
        out = (s.out or "") + (s.err or "")
        m = re.search(r"Protocol version:\s*(\S+)", out)
        if not m:
            return False, Why("postfix_check_failed", "STARTTLS on 127.0.0.1:25 did not "
                              "complete", error=out.strip()[-200:])
        return True, Why("postfix_tls_already_on", f"STARTTLS works ({m.group(1)}) with "
                         f"{t['smtpd_tls_cert_file']}", level="may")

    def undo(self, h, args, state):
        r = super().undo(h, args, state)
        if state.get("hook"):
            try:
                os.remove(h.path(state["hook"]))
                r["hook_removed"] = state["hook"]
            except FileNotFoundError:
                pass
        return r


PRIMITIVES: dict[str, Primitive] = {p.key: p for p in (
    RepoMigrate("apt_base", "repo.migrate", "Move packages to a maintained repository",
                {"migration": Arg(choices=("ondrej-php-to-sury",))}, "prepare"),
    RemoveUnusedModule("apache", "package.remove-unused-module",
                       "Remove an Apache module package that is not in use",
                       {"module": Arg(choices=tuple(_APACHE_MODS))}, "avoid"),
    ModuleBlock("kernel", "module.block", "Keep a kernel module from loading",
                {"module": Arg(choices=BLOCKABLE_MODULES)}, "reduce"),
    SysctlSet("kernel", "sysctl.set", "Set a hardening sysctl",
              {"key": Arg(choices=tuple(SYSCTLS)), "value": Arg(kind="int")}, "reduce"),
    PostfixTls("postfix", "tls.set", "Tighten Postfix TLS (protocols, key exchange)",
               {"profile": Arg(choices=tuple(POSTFIX_PROFILES))}, "reduce",
               restarts=["postfix (reload)"]),
    PostfixTlsEnable("postfix", "tls.enable",
                     "Turn Postfix TLS on with the host's certbot certificate", {}, "reduce",
                     restarts=["postfix (reload)"]),
    PhpFpmStopUnused("php", "fpm.stop-unused",
                     "Stop and mask a PHP-FPM the web server does not use",
                     {"version": Arg(choices=("7.4", "8.0", "8.1", "8.2", "8.3", "8.4",
                                              "8.5"))}, "avoid"),
    ServiceStop("common", "service.stop", "Stop and mask a service",
                {"service": Arg(pattern=r"[A-Za-z0-9][A-Za-z0-9@._-]{0,80}")}, "avoid"),
)}


def get_primitive(plugin: str, name: str) -> Primitive:
    p = PRIMITIVES.get(f"{plugin}.{name}")
    if p is None:
        raise RemediateError(f"unknown primitive {plugin}.{name}")
    return p


def catalog() -> list[dict]:
    """Every primitive and its argument schema (for rule authors / CI, #421)."""
    return [p.schema() for p in PRIMITIVES.values()]
