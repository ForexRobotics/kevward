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

import os
import re
from dataclasses import dataclass, field

from .remediate import (
    _APT_ENV,
    _MOD_PHP,
    SUPPORTED_CODENAMES,
    Host,
    RemediateError,
    _apt_ok,
    _backup,
    _read,
    _write,
    ktls_users,
    ppa_files,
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
            return False, f"Ubuntu {h.codename or '?'} is not supported (jammy, noble)"
        if not ppa_files(h):
            return False, "no ondrej/php PPA entry in the apt sources"
        return True, "ondrej/php PPA entry in " + ", ".join(
            os.path.relpath(f, h.root) for f in ppa_files(h))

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
            return False, f"no libapache2-mod-{args['module']} package installed"
        active, enabled = h.unit("apache2")
        if active == "active" or enabled == "enabled":
            return False, (f"apache2 is {active} / {enabled}: mod_{args['module']} may be "
                           "in use")
        if glob.glob(h.path(f"/etc/apache2/mods-enabled/{args['module']}*.load")):
            return False, f"{args['module']} is enabled in apache2 mods-enabled"
        gone = removal_set(h, pkgs)
        if gone is None:
            return False, "apt-get -s remove failed"
        rx = _APACHE_MODS[args["module"]]
        extra = [p for p in gone if not rx.match(p)]
        if extra:
            return False, "removing would also remove: " + ", ".join(extra[:8])
        return True, f"{', '.join(pkgs)} installed; apache2 {active} / {enabled}"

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
            return False, f"/etc/modprobe.d/kevward-{m}.conf already blocks {m}"
        if m == "tls":
            users = ktls_users(h)
            if users:
                return False, "nginx uses kernel TLS (KTLS) in " + ", ".join(users[:4])
        loaded, refs = module_state(h, m)
        if refs:
            return False, f"{m} is loaded and in use ({refs} user(s))"
        return True, f"{m} is " + ("loaded but unused" if loaded else "not loaded") + \
            ("; nothing uses kernel TLS" if m == "tls" else "")

    def plan(self, h, args):
        loaded, _ = module_state(h, args["module"])
        return {"commands": [f"write /etc/modprobe.d/kevward-{args['module']}.conf: "
                             f"{self.line(args)}"],
                "files_changed": [f"/etc/modprobe.d/kevward-{args['module']}.conf"],
                "packages_in": [], "packages_out": [], "restarts": [],
                "reboot": (f"recommended: {args['module']} is loaded now" if loaded
                           else None)}

    def apply(self, h, args):
        _write(self.conf(h, args), f"# written by kevward ({self.key}, #420); remove this "
                                   f"file to undo\n{self.line(args)}\n")
        loaded, _ = module_state(h, args["module"])
        return {"file": f"/etc/modprobe.d/kevward-{args['module']}.conf",
                "reboot_recommended": loaded}

    def verify(self, h, args):
        ok = self.line(args) in _read(self.conf(h, args))
        return ok, (f"/etc/modprobe.d/kevward-{args['module']}.conf blocks "
                    f"{args['module']}" if ok else "file not written")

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
            return False, f"{args['key']} does not exist on this kernel"
        if cur == str(args["value"]) and os.path.isfile(self.conf(h, args)):
            return False, f"{args['key']} is already {cur} (kevward)"
        return True, f"{args['key']} is {cur}"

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
            return False, f"{self.unit(args)} is already masked"
        if active in ("unknown", "") and enabled in ("unknown", "", "not-found"):
            return False, f"{self.unit(args)} does not exist"
        return True, f"{self.unit(args)} is {active} / {enabled}"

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
