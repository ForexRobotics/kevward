# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Host compromise indicators (`kevward audit`) — read-only, local host only.

This is a *detection* aid, not a scanner and not a cleaner. It looks at the
host kevward runs on for the tell-tale signs of a post-intrusion foothold:

- **Reverse SSH / tunnels** — local ``ssh``/``autossh`` processes doing remote
  (``-R``) or dynamic (``-D``) forwarding, a classic exfil/pivot backdoor.
- **Suspicious outbound / listeners** — an established *outbound* connection to
  an external host owned by a shell/interpreter (a reverse shell), or a shell
  listening on a non-loopback address (a bind backdoor).
  Beyond shells, an outbound connection from a process with implant traits
  (a temp/hidden or deleted executable, a known tunnel/relay tool name, a
  kernel-thread disguise, or ``HISTFILE=/dev/null`` in its environment) is
  flagged too, on any port (#31).
- **Persistence** — ``/etc/ld.so.preload``, cron, admin-added systemd units,
  shell rc / ``profile.d``, ``authorized_keys`` carrying reverse-shell or
  downloader patterns, forced commands or world-writable permissions, a PHP
  ``auto_prepend_file``/``auto_append_file`` pointed at a temp/hidden/writable
  file, plus ``at`` jobs and user-level systemd units (a malicious timer's
  payload is its paired ``.service``, caught with the units).
- **Rogue local accounts** — a UID-0 account other than ``root``, a login
  account with an empty password, a ``NOPASSWD: ALL`` sudoers grant, or a
  world-writable sudoers file.
- **SUID/SGID anomalies** — a setuid/setgid shell or interpreter, or a
  setuid/setgid file in a temp or hidden path (a classic root backdoor the
  patch/port view misses).
- **Dangerous file capabilities** — a binary granted ``cap_setuid``,
  ``cap_dac_override``, ``cap_sys_admin`` and the like (``getcap``): privilege
  without the setuid bit, so the SUID scan misses it. HIGH on a shell or
  interpreter, in a temp or hidden path, or with every capability; MEDIUM on a
  file no package owns; LOW on a packaged system file (confirm it is intended).
- **Shell-rc hijacks** — a function or redirecting alias wrapping
  ``sudo``/``ssh``/``su``/``passwd`` (a credential logger), or
  ``PROMPT_COMMAND``/``BASH_ENV`` wired to run a command.
- **Rogue process origin** — a process backed by a deleted, temp-resident or
  hidden executable (an in-memory implant), or one wearing a kernel-thread name
  while backed by a real binary (a ``[kcached]``-style disguise).
- **Rootkit indicators** — in-guest discrepancies only, never touching the
  kernel (#40): a live process absent from the ``/proc`` listing (hidden PID),
  a TCP listener netlink (``ss``) sees but ``/proc/net/tcp*`` does not (hidden
  port), a userspace listener no visible process owns, a loaded module in
  ``/sys/module`` missing from ``/proc/modules`` (hidden module), and
  out-of-tree / unsigned / force-loaded modules (LOW, to confirm).
- **Package integrity** — installed files whose checksum no longer matches the
  package (``dpkg --verify``), i.e. a modified/backdoored system binary — with
  no stored baseline for an attacker to tamper with.

Everything here is read-only: it never changes the system and never touches any
remote host. Findings flag things for a human to look at — they say *possible*,
not *confirmed*. Blocking belongs to ``firewall`` / ``harden``; this only
reports. Full visibility into other users' processes, sockets and files needs
root (``sudo``).
"""

from __future__ import annotations

import fnmatch
import glob
import ipaddress
import os
import re
import time
from dataclasses import dataclass

from .model import Finding, FindingKind, Severity
from .util import have, is_root, run

# Processes that should not normally hold a socket to an external host or
# listen on a public address — doing so is a strong reverse/bind-shell signal.
_SHELLS = {
    "bash", "sh", "dash", "zsh", "ksh", "busybox",
    "nc", "ncat", "netcat", "socat",
    "python", "python2", "python3", "perl", "ruby", "php", "node", "lua",
}

# Outbound destination ports where a connection is ordinary (http/s, DNS, NTP,
# mail submission/retrieval, SSH, common DBs). Used only to keep the *info*
# "unexpected outbound" list quiet; it never suppresses a shell-owned socket.
_WELL_KNOWN_OUT = {
    20, 21, 22, 25, 53, 80, 110, 123, 143, 389, 443, 465, 587, 636,
    853, 993, 995, 2049, 3306, 5432, 6379, 11211, 27017,
}

# Reverse-shell / downloader / obfuscation patterns, shared by the cron, unit,
# rc and in-line checks. Conservative: aimed at high-signal, low-noise hits.
_REVSHELL = re.compile(
    r"(/dev/tcp/\d|/dev/udp/\d|bash\s+-i|sh\s+-i|"
    r"\bnc(?:at)?\b[^|&;]*\s-e\b|\bsocat\b[^|&;]*\bexec|mkfifo\b.*\|)",
    re.I,
)
_DOWNLOAD_PIPE = re.compile(
    r"\b(curl|wget|fetch)\b[^|]*\|\s*(sudo\s+)?(ba|da|z)?sh\b", re.I
)
_OBFUSC = re.compile(
    r"\bbase64\b\s+-d|\bpython[0-9]?\b\s+-c\b[^\n]*\bsocket\b|"
    r"\bperl\b\s+-e\b[^\n]*\bsocket\b",
    re.I,
)

# Paths an ExecStart/cmd should not normally run from (also matches after
# "ExecStart=" and "ExecStart=-", i.e. an "=" immediately before the path).
_TEMP_PATH = re.compile(r"(?:^|[\s=])-?(/tmp/|/var/tmp/|/dev/shm/|/run/user/)")

# An executable path a process should not normally be backed by.
_SUSPECT_EXE_DIR = re.compile(r"^(/tmp/|/var/tmp/|/dev/shm/|/run/user/)")

# Packaged files whose checksum legitimately changes in normal operation
# (regenerated by post-install hooks — CA bundles via update-ca-certificates,
# bundled pip wheels). Reporting these would be constant noise, so they are not
# treated as a package-integrity signal.
_PKG_VERIFY_IGNORE = re.compile(
    r"(/etc/ssl/certs/|ca-certificates\.crt|ca-?bundle|cacert\.pem"
    r"|libnssckbi\.so|/ensurepip/|/python-wheels/)", re.I)

# PHP auto_prepend_file / auto_append_file: a file executed before/after every
# request. Matches both a plain ini directive and an FPM-pool
# "php_admin_value[auto_prepend_file] = ..." form.
_PHP_PREPEND = re.compile(
    r"^\s*(?:php_admin_value\[|php_value\[)?"
    r"(auto_prepend_file|auto_append_file)\]?\s*=\s*(.+?)\s*$", re.I)


# --------------------------------------------------------------------------- #
# Pure classifiers (unit-tested without root, a network, or the real host)
# --------------------------------------------------------------------------- #
def is_external_ip(ip: str) -> bool:
    """True for a routable, non-local peer (not RFC1918/loopback/link-local)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        a.is_private or a.is_loopback or a.is_link_local
        or a.is_multicast or a.is_reserved or a.is_unspecified
    )


def is_suspicious_cmdline(text: str) -> bool:
    """Reverse-shell, download-pipe-to-shell, or obfuscated-exec pattern."""
    return bool(
        _REVSHELL.search(text) or _DOWNLOAD_PIPE.search(text) or _OBFUSC.search(text)
    )


def is_reverse_ssh(argv: list[str]) -> str | None:
    """Reverse/dynamic SSH forwarding *from* this host (backdoor / pivot).

    Returns a short reason for ``-R`` / ``RemoteForward`` (reverse tunnel) or
    ``-D`` / ``DynamicForward`` (SOCKS proxy), else None. Handles clustered
    short flags like ``-fNR``."""
    joined = " ".join(argv)
    short = [a[1:] for a in argv if a.startswith("-") and not a.startswith("--")]
    if any("R" in c for c in short) or re.search(r"\bRemoteForward\b", joined, re.I):
        return "reverse SSH tunnel (-R / RemoteForward)"
    if any("D" in c for c in short) or re.search(r"\bDynamicForward\b", joined, re.I):
        return "SSH dynamic SOCKS proxy (-D / DynamicForward)"
    return None


def is_suspicious_exec(exec_line: str) -> str | None:
    """Why a systemd ExecStart line looks like a foothold, or None."""
    if _TEMP_PATH.search(exec_line):
        return "runs from a world-writable/temp path"
    if is_suspicious_cmdline(exec_line):
        return "reverse-shell / downloader pattern"
    return None


def _unquote(v: str) -> str:
    return v.strip().strip('"').strip("'").strip()


def is_suspicious_php_prepend(value: str) -> str | None:
    """Why a php ``auto_prepend_file``/``auto_append_file`` *value* looks like a
    foothold, by path shape alone (writability is checked by the collector).

    A legitimate app (Sentry, New Relic, Xdebug) points these at an in-package
    path, so only a temp / hidden target is flagged here."""
    v = _unquote(value)
    if not v or v.lower() in ("none", "no value"):
        return None
    if _SUSPECT_EXE_DIR.match(v) or _TEMP_PATH.search(v):
        return "points to a temp/world-writable path"
    if any(p.startswith(".") and p not in (".", "..") for p in v.split("/")):
        return "points to a hidden path"
    return None


def classify_proc_exe(exe: str, comm: str = "") -> str | None:
    """Why a process's backing executable looks like a foothold, or None.

    ``exe`` is the ``/proc/<pid>/exe`` target and may end in ``' (deleted)'``.
    Only a *suspect location* (temp / hidden) is flagged — a plain deleted exe
    at a normal path is almost always a daemon pending restart after a package
    upgrade, so it is deliberately ignored to stay low-noise."""
    deleted = exe.endswith(" (deleted)")
    path = exe[: -len(" (deleted)")] if deleted else exe
    base = path.rsplit("/", 1)[-1]
    if _SUSPECT_EXE_DIR.match(path):
        where = "temp/world-writable path"
    elif base.startswith(".") and base not in (".", ".."):
        where = "hidden executable"
    else:
        return None
    return f"runs from a deleted {where}" if deleted else f"runs from a {where}"


def is_masqueraded(exe: str, comm: str) -> bool:
    """A userland process wearing a kernel-thread name (bracketed ``comm``)
    while backed by a real on-disk executable. Real kernel threads have no
    ``exe`` link, so they never match."""
    if not exe or exe == "(none)":
        return False
    return len(comm) > 2 and comm.startswith("[") and comm.endswith("]")



#: Tunnel / relay tools seen beaconing in real campaigns (Unit 42 CL-UNK-1211):
#: GSocket (gs-netcat, gs-dbus ...), revsocks, pysoxy. Kept deliberately small;
#: socat/nc are already covered as shells. Compared against the process name
#: and the executable's basename.
_TUNNEL_NAMES = {
    "gs-netcat", "gs-dbus", "gs-sftp", "gs-mount", "gsocket",
    "revsocks", "pysoxy",
}


_DELETED_WHY = "runs from a deleted executable"


def classify_outbound_proc(exe: str, comm: str = "",
                           histfile_null: bool = False) -> str | None:
    """Why the owner of an external outbound connection looks like an implant
    or tunnel, or None (#31). ``exe`` is the ``/proc/<pid>/exe`` target (may
    end in ``' (deleted)'``), ``comm`` the process name. Pure.

    Ordinary clients (``/usr/bin/curl`` to a mirror, a browser, apt) have none
    of these traits and are not flagged."""
    where = classify_proc_exe(exe, comm)
    if where:
        return where
    if "/." in exe:
        return "runs from a hidden directory"
    if exe.endswith(" (deleted)"):
        return _DELETED_WHY + " (or a daemon not restarted after an upgrade)"
    path = exe[: -len(" (deleted)")] if exe.endswith(" (deleted)") else exe
    names = {comm.strip().lower(), os.path.basename(path).lower()} - {""}
    hit = names & _TUNNEL_NAMES
    if hit:
        return f"tunnel/relay tool ({sorted(hit)[0]})"
    if is_masqueraded(exe, comm):
        return f"wears a kernel-thread name ({comm})"
    if histfile_null:
        return "HISTFILE=/dev/null in its environment"
    return None


def histfile_disabled(environ: bytes) -> bool:
    """``HISTFILE=/dev/null`` in a NUL-separated ``/proc/<pid>/environ``. Pure."""
    return any(v.strip() == b"HISTFILE=/dev/null" for v in environ.split(b"\x00"))


def classify_dpkg_verify(line: str) -> tuple[str, str] | None:
    """Parse one ``dpkg --verify`` line; return ``(path, reason)`` for a
    security-relevant change (a non-conffile whose checksum no longer matches
    the package — i.e. a modified binary/library), else None.

    Lines look like ``??5??????   /usr/bin/foo`` (position 3 ``5`` = md5
    differs) or ``??5?????? c /etc/x`` (``c`` marks a conffile — skipped, since
    admins edit configs legitimately)."""
    s = line.strip()
    if not s or s.startswith("missing"):
        return None
    parts = s.split(None, 2)
    flags = parts[0]
    if not re.fullmatch(r"[?.A-Za-z0-9]{9}", flags):
        return None
    if len(parts) == 3 and parts[1] == "c":
        return None  # conffile — not a signal
    path = parts[-1]
    if not path.startswith("/"):
        return None
    if _PKG_VERIFY_IGNORE.search(path):
        return None  # regenerated by a post-install hook — not a signal
    if flags[2] == "5":
        return (path, "on-disk file differs from its package (possible tampering)")
    return None


def _split_hostport(addr: str) -> tuple[str | None, int | None]:
    """'1.2.3.4:443' or '[::1]:443' -> (host, port); (None, None) if not sane."""
    if addr.startswith("["):
        host, _, port = addr[1:].partition("]:")
    else:
        host, _, port = addr.rpartition(":")
    if not port.isdigit():
        return None, None
    return host or None, int(port)


@dataclass(frozen=True)
class OutboundRule:
    """One ``[audit] allowed_outbound`` entry: ``proc:port`` or ``proc:port@cidr``."""

    text: str
    proc: str
    port: str
    net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    def matches(self, proc: str, host: str, port: int | None) -> bool:
        # An unknown process ("" / "?", e.g. a non-root run) only matches "*".
        if not proc or proc == "?":
            if self.proc != "*":
                return False
        elif not fnmatch.fnmatchcase(proc, self.proc):
            return False
        if port is None or not fnmatch.fnmatchcase(str(port), self.port):
            return False
        if self.net is not None:
            try:
                return ipaddress.ip_address(host) in self.net
            except ValueError:
                return False
        return True


def parse_outbound_allow(patterns: list[str] | None) -> tuple[list[OutboundRule], list[str]]:
    """Parse ``[audit] allowed_outbound`` (#155) into rules and error messages.

    ``<process glob>:<port glob>[@<CIDR>]``, e.g. ``tor:9001``,
    ``node-exporter:*``, ``*:5222@203.0.113.0/24``. A ``*`` process is only
    accepted with a concrete port or a CIDR, so ``*:*`` cannot silence every
    outbound connection. Pure.
    """
    rules: list[OutboundRule] = []
    errors: list[str] = []
    for raw in patterns or []:
        text = str(raw).strip()
        spec, _, cidr = text.partition("@")
        proc, sep, port = spec.rpartition(":")
        if not sep or not proc or not port or any(c.isspace() for c in spec):
            errors.append(f"{text!r}: expected <process>:<port>[@<cidr>]")
            continue
        if not re.fullmatch(r"[0-9*?\[\]-]+", port):
            errors.append(f"{text!r}: port must be a number or glob")
            continue
        net = None
        if cidr:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                errors.append(f"{text!r}: invalid CIDR {cidr!r}")
                continue
        if proc == "*" and set(port) <= {"*"} and net is None:
            errors.append(f"{text!r}: too broad (give a port or a CIDR)")
            continue
        rules.append(OutboundRule(text, proc, port, net))
    return rules, errors


def _proc_of(ss_line: str) -> str:
    m = re.search(r'\(\("([^"]+)",pid=\d+', ss_line)
    return m.group(1) if m else ""


def _pid_of(ss_line: str) -> int | None:
    m = re.search(r'\(\("[^"]+",pid=(\d+)', ss_line)
    return int(m.group(1)) if m else None


def _exe_of(pid: int | None) -> str:
    if pid is None:
        return ""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""



def _proc_info(pid: int | None) -> tuple[str, str, bool, str]:
    """(exe, comm, HISTFILE=/dev/null, owner uid) for a pid; blanks when
    unreadable (needs root for other users' processes)."""
    if pid is None:
        return "", "", False, ""
    exe = _exe_of(pid)
    comm = uid = ""
    env = b""
    try:
        with open(f"/proc/{pid}/comm") as fh:
            comm = fh.read().strip()
        with open(f"/proc/{pid}/status") as fh:
            for ln in fh:
                if ln.startswith("Uid:"):
                    uid = ln.split()[1]
                    break
        with open(f"/proc/{pid}/environ", "rb") as fh:
            env = fh.read(65536)
    except OSError:
        pass
    return exe, comm, histfile_disabled(env), uid

# multipass's own plumbing on a Linux host (#252): only when the executable
# really is multipass's / LXD's (from the snap) and the address is private.
_VM_PLUMBING = {
    # process name -> snap(s) it must come from
    "multipassd": ("multipass",),
    "dnsmasq": ("multipass", "lxd"),
    "lxd": ("lxd",),
}


def vm_plumbing(proc: str, exe: str, state: str, local: str, peer: str) -> str | None:
    """"multipass" / "lxd" when this ss row is that product's own plumbing:
    a dnsmasq / lxd listener on a private address, or multipassd's SSH to a
    VM (private peer, port 22); None otherwise. Pure."""
    snaps = _VM_PLUMBING.get(proc)
    if not snaps:
        return None
    m = re.match(r"^/snap/([\w.+-]+)/", exe or "")
    if not m or m.group(1) not in snaps:
        return None
    if state == "LISTEN":
        host, _ = _split_hostport(local)
        host = (host or "").split("%", 1)[0]
        if proc in ("dnsmasq", "lxd") and host and not is_external_ip(host) \
                and host not in ("0.0.0.0", "::", "*"):
            return m.group(1)
        return None
    if state == "ESTAB" and proc == "multipassd":
        host, port = _split_hostport(peer)
        if host and port == 22 and not is_external_ip(host):
            return m.group(1)
    return None


# --------------------------------------------------------------------------- #
# Collectors (read the host; resilient and read-only)
# --------------------------------------------------------------------------- #
def _f(sev: Severity, title: str, detail: str = "") -> Finding:
    return Finding(service="audit", kind=FindingKind.CONFIG,
                   severity=sev, title=title, detail=detail)


def _iter_procs():
    """Yield (pid, basename, argv) for every readable process."""
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return
    for pid in pids:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\x00") if a]
        if argv:
            yield pid, os.path.basename(argv[0]), argv


def check_reverse_ssh() -> list[Finding]:
    out: list[Finding] = []
    for pid, name, argv in _iter_procs():
        if name not in ("ssh", "autossh"):
            continue
        reason = is_reverse_ssh(argv)
        if reason:
            sev = Severity.HIGH if reason.startswith("reverse") else Severity.MEDIUM
            out.append(_f(sev, f"{reason} — review (pid {pid})",
                          detail=" ".join(argv)[:200]))
    return out


def check_connections(max_info: int = 15,
                      allow: list[OutboundRule] | None = None,
                      hits: dict[str, int] | None = None,
                      recognised: dict[str, int] | None = None,
                      exe_of=None, proc_info=None,
                      peers: list | None = None) -> list[Finding]:
    """Established outbound + listeners via ``ss``. Inbound to our own listening
    ports is skipped (it is not a foothold signal).

    ``allow`` (``[audit] allowed_outbound``, #155) silences the INFO
    "unexpected outbound" rows it matches and counts them in ``hits`` (rule
    text -> connections). It never silences a shell-owned socket, nor one whose
    process has implant traits (``classify_outbound_proc``, #31)."""
    out: list[Finding] = []
    allow = allow or []
    r = run(["ss", "-tnap"], timeout=20)
    if not r.ok:
        return out
    rows = []
    listen_ports: set[int] = set()
    for line in r.out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        state, local, peer = parts[0], parts[3], parts[4]
        rows.append((state, local, peer, line))
        if state == "LISTEN":
            _, lport = _split_hostport(local)
            if lport is not None:
                listen_ports.add(lport)
    info_count = 0
    exe_of = exe_of or _exe_of
    proc_info = proc_info or _proc_info
    for state, local, peer, line in rows:
        proc = _proc_of(line)
        if recognised is not None and proc in _VM_PLUMBING:
            what = vm_plumbing(proc, exe_of(_pid_of(line)), state, local, peer)
            if what:
                recognised[what] = recognised.get(what, 0) + 1
                continue
        if state == "LISTEN":
            lhost, _ = _split_hostport(local)
            if proc in _SHELLS and lhost not in (None, "127.0.0.1", "::1"):
                out.append(_f(Severity.HIGH,
                              f"shell listening on {local} (possible bind backdoor): "
                              f"{proc}", detail=line.strip()[:200]))
            continue
        if state != "ESTAB":
            continue
        lhost, lport = _split_hostport(local)
        phost, pport = _split_hostport(peer)
        if phost is None or lport in listen_ports:
            continue  # inbound to a local service — not this check's concern
        if not is_external_ip(phost):
            continue
        if peers is not None:     # every external outbound socket (#458)
            peers.append((proc, phost, pport))
        if proc in _SHELLS:
            out.append(_f(Severity.HIGH,
                          f"possible reverse shell: {proc or '?'} -> {phost}:{pport}",
                          detail=line.strip()[:200]))
            continue
        pid = _pid_of(line)
        exe, comm, histnull, uid = proc_info(pid)
        why = classify_outbound_proc(exe, comm or proc, histnull)
        if why:
            # A plain deleted executable is usually a daemon not restarted after
            # an upgrade (needrestart's case): worth a look, not an alarm (#280).
            # A deleted file in a temp/hidden path stays HIGH (classified above).
            sev = Severity.MEDIUM if why.startswith(_DELETED_WHY) else Severity.HIGH
            out.append(_f(sev,
                          f"possible implant/tunnel: {proc or '?'} (pid {pid}, uid "
                          f"{uid or '?'}) -> {phost}:{pport}: {why}",
                          detail=f"{exe} | {line.strip()}"[:200]))
        elif pport not in _WELL_KNOWN_OUT:
            rule = next((a for a in allow if a.matches(proc, phost, pport)), None)
            if rule is not None:
                if hits is not None:
                    hits[rule.text] = hits.get(rule.text, 0) + 1
                continue
            if info_count >= max_info:
                continue
            info_count += 1
            out.append(_f(Severity.INFO,
                          f"unexpected outbound: {proc or '?'} -> {phost}:{pport}",
                          detail=line.strip()[:200]))
    return out


def _read_head(path: str, n: int = 200) -> str:
    try:
        with open(path, errors="replace") as fh:
            return fh.read(n).strip()
    except OSError:
        return ""


def _home_dirs() -> list[str]:
    homes: list[str] = []
    try:
        homes = [os.path.join("/home", n) for n in os.listdir("/home")]
    except OSError:
        pass
    return homes


def _check_cron() -> list[Finding]:
    out: list[Finding] = []
    files = ["/etc/crontab"]
    for d in ("/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
              "/etc/cron.weekly", "/etc/cron.monthly",
              "/var/spool/cron/crontabs", "/var/spool/cron"):
        try:
            files += [os.path.join(d, n) for n in os.listdir(d)]
        except OSError:
            continue
    for f in files:
        try:
            with open(f, errors="replace") as fh:
                for ln in fh:
                    s = ln.strip()
                    if s and not s.startswith("#") and is_suspicious_cmdline(s):
                        out.append(_f(Severity.HIGH,
                                      f"suspicious cron entry in {f}",
                                      detail=s[:200]))
        except OSError:
            continue
    return out


def _check_units() -> list[Finding]:
    out: list[Finding] = []
    base = "/etc/systemd/system"
    try:
        names = [n for n in os.listdir(base) if n.endswith(".service")]
    except OSError:
        return out
    for n in names:
        try:
            with open(os.path.join(base, n), errors="replace") as fh:
                for ln in fh:
                    s = ln.strip()
                    if s.startswith("ExecStart"):
                        reason = is_suspicious_exec(s)
                        if reason:
                            out.append(_f(Severity.HIGH,
                                          f"suspicious systemd unit {n}: {reason}",
                                          detail=s[:200]))
        except OSError:
            continue
    return out


def _check_rc() -> list[Finding]:
    out: list[Finding] = []
    files = ["/etc/bash.bashrc", "/etc/profile"]
    try:
        files += [os.path.join("/etc/profile.d", n)
                  for n in os.listdir("/etc/profile.d")]
    except OSError:
        pass
    for home in ["/root", *_home_dirs()]:
        files += [os.path.join(home, rc)
                  for rc in (".bashrc", ".profile", ".bash_profile", ".bash_login")]
    for f in files:
        try:
            with open(f, errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue
        for ln in content.splitlines():
            s = ln.strip()
            if s and not s.startswith("#") and is_suspicious_cmdline(s):
                out.append(_f(Severity.MEDIUM, f"suspicious line in {f}",
                              detail=s[:200]))
                break  # one finding per file is enough to prompt a look
    return out


# The `command="..."` option of an authorized_keys line (\" escapes allowed).
_FORCED_CMD = re.compile(r'(?:^|,)\s*command="((?:[^"\\]|\\.)*)"')


def forced_commands(line: str) -> list[str]:
    """The forced command(s) on one authorized_keys line (usually 0 or 1)."""
    return [m.replace('\\"', '"') for m in _FORCED_CMD.findall(line)]


# kevward's own forced command (#185): `[sudo -n ]/abs/path/kevward ssh-gate
# --role read|operate [--key-name NAME]`, exactly (#223). Not a finding;
# anything else still is.
_OWN_GATE = re.compile(r"^(?:sudo -n )?/[\w./-]*/kevward ssh-gate --role (?:read|operate)"
                       r"(?: --key-name [a-z0-9._-]{1,40})?$")


def _is_allowed(cmd: str, allow: list[str], hits: dict[str, int] | None = None) -> bool:
    """``hits`` (pattern -> keys it matched) is counted when given (#224)."""
    if _OWN_GATE.match(cmd.strip()):
        return True
    matched = [pat for pat in allow if fnmatch.fnmatchcase(cmd, pat)]
    if hits is not None:
        for pat in matched:
            hits[pat] = hits.get(pat, 0) + 1
    return bool(matched)


def _not_allowed(allow: list[str]) -> str:
    """The [audit] allowed_forced_commands rules, kept apart from the key's
    command so the two are not mistaken for each other (#224)."""
    if not allow:
        return ("It is not covered by [audit] allowed_forced_commands (no rules set); "
                "add a pattern that matches it if it is expected.")
    n = len(allow)
    rules = ", ".join(repr(p) for p in allow[:5]) + (f", +{n - 5}" if n > 5 else "")
    return (f"It is not covered by [audit] allowed_forced_commands ({n} rule"
            f"{'s' if n != 1 else ''} loaded: {rules}; none matches this key); add a "
            "pattern that matches it if it is expected.")


#: Forced-command keys kevward has already reported (#215), so a key that
#: appears between two reports stands out from the ones seen every day.
FORCED_STATE = "/var/lib/kevward/forced-commands.json"
#: A key is "new" in the reports of its first two days (daily timer + a
#: manual run the same morning).
NEW_FOR_S = 2 * 86400


def _key_id(path: str, line: str) -> str:
    import hashlib

    return hashlib.sha256(f"{path}\0{line}".encode()).hexdigest()[:20]


def _track_new(seen: dict[str, tuple[str, str]], state_path: str,
               now: float) -> set[str]:
    """Update the state with ``seen`` (id -> (path, command)); return the ids
    first seen within NEW_FOR_S. The first run records a baseline and marks
    nothing new. Keys that disappear are forgotten, so one re-added later is
    new again. Fail-soft: without a writable state nothing is marked."""
    import json

    try:
        with open(state_path, encoding="utf-8") as fh:
            state = json.load(fh)
        first = dict(state.get("first_seen") or {})
        baseline = False
    except FileNotFoundError:
        first, baseline = {}, True
    except (OSError, ValueError, AttributeError):
        return set()
    new = set()
    out = {}
    for kid in seen:
        t = first.get(kid)
        if t is None:
            t = 0 if baseline else now
        out[kid] = t
        if t and now - float(t) < NEW_FOR_S:
            new.add(kid)
    try:
        os.makedirs(os.path.dirname(state_path), exist_ok=True)
        tmp = state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"first_seen": out}, fh, indent=1)
        os.replace(tmp, state_path)
    except OSError:
        return set()
    return new


def _check_authkeys(allow_forced: list[str] | None = None,
                    paths: list[str] | None = None,
                    state_path: str | None = None,
                    now: float | None = None,
                    hits: dict[str, int] | None = None) -> list[Finding]:
    """Only emit when something is off (world-writable or a forced command);
    an ordinary authorized_keys is not a finding. Forced commands matching
    ``allow_forced`` (``[audit] allowed_forced_commands``) are expected and
    not reported (#87). With ``state_path``, keys that were not there at the
    previous run are reported separately as NEW at medium (#215)."""
    import time

    allow = allow_forced or []
    out: list[Finding] = []
    seen: dict[str, tuple[str, str]] = {}
    per_file: list[tuple[str, list[tuple[str, str]]]] = []
    if paths is None:
        paths = ["/root/.ssh/authorized_keys"]
        for home in _home_dirs():
            paths.append(os.path.join(home, ".ssh", "authorized_keys"))
    for p in paths:
        try:
            st = os.stat(p)
        except OSError:
            continue
        unexpected: list[tuple[str, str]] = []  # (key id, command)
        try:
            with open(p, errors="replace") as fh:
                for ln in fh:
                    s = ln.strip()
                    if not s or s.startswith("#"):
                        continue
                    for cmd in forced_commands(s):
                        if not _is_allowed(cmd, allow, hits):
                            kid = _key_id(p, s)
                            unexpected.append((kid, cmd))
                            seen[kid] = (p, cmd)
        except OSError:
            continue
        world_writable = bool(st.st_mode & 0o022)
        if world_writable:
            out.append(_f(Severity.MEDIUM,
                          f"authorized_keys is group/world-writable: {p}",
                          detail=f"mode {oct(st.st_mode & 0o777)}"))
        per_file.append((p, unexpected))
    new = (_track_new(seen, state_path, time.time() if now is None else now)
           if state_path else set())
    for p, unexpected in per_file:
        fresh = [c for k, c in unexpected if k in new]
        known = [c for k, c in unexpected if k not in new]
        if fresh:
            shown = ", ".join(repr(c[:80]) for c in fresh[:3])
            out.append(_f(Severity.MEDIUM,
                          f"NEW: authorized_keys has {len(fresh)} forced-command "
                          f"key(s) added since the previous report: {p}",
                          detail=f"Command on this key: {shown}. Not there at the "
                                 "previous run: if you did not add it, remove it and "
                                 "check how it got there. " + _not_allowed(allow)))
        if known:
            shown = ", ".join(repr(c[:80]) for c in known[:3])
            out.append(_f(Severity.LOW,
                          f"authorized_keys has {len(known)} forced-command "
                          f"key(s): {p}",
                          detail=f"Command on this key: {shown}. Forced commands can be "
                                 "legitimate (backup/rsync) but are worth confirming. "
                                 + _not_allowed(allow)))
    return out


def check_persistence(allow_forced: list[str] | None = None,
                      forced_hits: dict[str, int] | None = None) -> list[Finding]:
    out: list[Finding] = []
    try:
        if os.path.getsize("/etc/ld.so.preload") > 0:
            out.append(_f(Severity.HIGH,
                          "system-wide LD_PRELOAD set (/etc/ld.so.preload non-empty)",
                          detail=_read_head("/etc/ld.so.preload")))
    except OSError:
        pass
    out += _check_cron()
    out += _check_units()
    out += _check_rc()
    out += _check_authkeys(allow_forced, state_path=FORCED_STATE if is_root() else None,
                           hits=forced_hits)
    out += _check_php_prepend()
    out += _check_rc_hijack()
    out += _check_at()
    out += _check_user_units()
    return out


def _writable_target(path: str) -> str | None:
    """World-writable file, or a file inside a world-writable dir (collector)."""
    p = _unquote(path)
    if not p.startswith("/"):
        return None
    try:
        if os.stat(p).st_mode & 0o002:
            return "points to a world-writable file"
    except OSError:
        pass
    d = os.path.dirname(p)
    try:
        if d and os.stat(d).st_mode & 0o002:
            return "points to a file in a world-writable directory"
    except OSError:
        pass
    return None


def _check_php_prepend() -> list[Finding]:
    out: list[Finding] = []
    files: list[str] = []
    for pat in ("/etc/php.ini", "/etc/php/*/*/php.ini",
                "/etc/php/*/fpm/pool.d/*.conf",
                "/opt/plesk/php/*/etc/php.ini",
                "/opt/plesk/php/*/etc/php-fpm.d/*.conf"):
        files += glob.glob(pat)
    for f in files:
        try:
            with open(f, errors="replace") as fh:
                for ln in fh:
                    m = _PHP_PREPEND.match(ln)
                    if not m:
                        continue
                    directive, value = m.group(1).lower(), m.group(2)
                    reason = is_suspicious_php_prepend(value) or _writable_target(value)
                    if reason:
                        out.append(_f(Severity.HIGH,
                                      f"PHP {directive} {reason}: {f}",
                                      detail=_unquote(value)[:200]))
        except OSError:
            continue
    return out


def _check_proc_origin() -> list[Finding]:
    """Processes backed by a deleted / temp-resident / hidden / masqueraded
    executable (in-memory implants, `[kcached]`-style disguises)."""
    out: list[Finding] = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            continue  # kernel thread / gone / not permitted (needs root)
        try:
            with open(f"/proc/{pid}/comm", errors="replace") as fh:
                comm = fh.read().strip()
        except OSError:
            comm = ""
        reason = classify_proc_exe(exe, comm)
        if reason:
            out.append(_f(Severity.HIGH, f"process {pid} ({comm or '?'}) {reason}",
                          detail=exe[:200]))
        elif is_masqueraded(exe, comm):
            out.append(_f(Severity.MEDIUM,
                          f"process {pid} wears a kernel-thread name ({comm}) "
                          "but has a real executable",
                          detail=exe[:200]))
    return out


def _check_pkg_integrity(max_report: int = 40) -> list[Finding]:
    """Compare installed files against the package manager's own checksums
    (`dpkg --verify`). Catches a modified/backdoored system binary with no
    stored baseline. Non-Debian hosts are skipped (an apk/dnf backend can come
    later)."""
    out: list[Finding] = []
    if not have("dpkg"):
        return out
    r = run(["dpkg", "--verify"], timeout=120)
    # dpkg --verify exits non-zero when it finds differences — that is expected,
    # so we read r.out regardless of r.ok.
    if not r.out:
        return out
    shown = 0
    for line in r.out.splitlines():
        res = classify_dpkg_verify(line)
        if not res:
            continue
        path, reason = res
        out.append(_f(Severity.HIGH, f"package file modified: {path}", detail=reason))
        shown += 1
        if shown >= max_report:
            out.append(_f(Severity.INFO, "package-integrity list truncated",
                          detail=f"showing first {max_report}; run "
                                 "`sudo dpkg --verify` for the full list"))
            break
    return out


# --------------------------------------------------------------------------- #
# Rogue local accounts (#37), SUID/SGID anomalies (#29), rc hijacks (#32),
# extended persistence (#39). Pure classifiers first, then collectors.
# --------------------------------------------------------------------------- #

# Login shells a would-be attacker account would use; a nologin/false shell
# means the account can't log in, so an empty password there is not a finding.
_NOLOGIN_SHELLS = {
    "", "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false",
    "/dev/null",
}

# Shell/interpreter basenames whose setuid copy is a classic root backdoor.
_SUID_INTERP = {
    "bash", "sh", "dash", "zsh", "ksh", "ash", "busybox",
    "python", "perl", "ruby", "lua", "php", "node",
    "env", "awk", "gawk", "find", "vim", "nmap", "tclsh", "expect",
}

_SUDO_NOPASSWD_ALL = re.compile(r"\bNOPASSWD:\s*ALL\b", re.I)
_RC_CRED = r"(sudo|ssh|su|passwd|doas)"


def classify_passwd_line(line: str) -> str | None:
    """Flag a ``/etc/passwd`` line that is a rogue account. Conservative: only
    a UID-0 account other than ``root`` (a hidden second superuser)."""
    parts = line.rstrip("\n").split(":")
    if len(parts) < 7:
        return None
    name, uid = parts[0], parts[2]
    try:
        uidn = int(uid)
    except ValueError:
        return None
    if uidn == 0 and name != "root":
        return "UID 0 account other than root"
    return None


def classify_shadow_line(line: str) -> str | None:
    """Return the account name if its ``/etc/shadow`` password field is empty
    (login with no password), else None. ``*`` / ``!`` are locked, not empty."""
    parts = line.rstrip("\n").split(":")
    if len(parts) < 2:
        return None
    name, pw = parts[0], parts[1]
    return name if pw == "" else None


def locked_accounts(shadow_text: str) -> set[str]:
    """Accounts whose ``/etc/shadow`` password is locked or unset (``!...``,
    ``*``, ``!!``). Pure; never returns or keeps the hash itself."""
    out: set[str] = set()
    for ln in shadow_text.splitlines():
        parts = ln.split(":")
        if len(parts) >= 2 and parts[1][:1] in ("!", "*"):
            out.add(parts[0])
    return out


_ACCEPTED_PW = re.compile(
    r"sshd\[\d+\]: Accepted (password|keyboard-interactive/pam) for "
    r"(?:invalid user )?(\S+) from (\S+) port \d+"
)


def password_off_since(files: list[tuple[str, float, str]]) -> tuple[float, str] | None:
    """When ``PasswordAuthentication no`` was configured, as (mtime, path). Pure.

    ``files`` are (path, mtime, text) for sshd_config and sshd_config.d/*.conf.
    The earliest mtime among files with an active ``PasswordAuthentication no``
    line is used: a later edit of that file only makes the cutoff later, never
    earlier, so a login after the setting took effect is never excused by an
    old timestamp. File mtime is a proxy for "when it was set" (#87 follow-up).
    """
    best: tuple[float, str] | None = None
    for path, mtime, text in files:
        for ln in text.splitlines():
            parts = ln.split("#", 1)[0].split()
            if len(parts) >= 2 and parts[0].lower() == "passwordauthentication" \
                    and parts[1].lower() == "no":
                if best is None or mtime < best[0]:
                    best = (mtime, path)
                break
    return best


def accepted_password_logins(
    lines, locked: set[str], password_auth_disabled: bool | None,
    off_since: float | None = None, now=None,
) -> list[tuple[str, str, str, int, str, bool]]:
    """Password logins that should be impossible on this host (#87). Pure.

    Flags ``Accepted password`` when sshd has ``PasswordAuthentication no``
    or the account's password is locked, and ``Accepted keyboard-interactive/pam``
    only for a locked account (PAM may legitimately run OTP there). Such a line
    means authentication succeeded by a path that should not exist, the shape
    of auth-bypass bugs like SSHole (CVE-2026-123158).

    ``off_since`` (epoch seconds, see ``password_off_since``): a password
    login logged *before* PasswordAuthentication was turned off is not a
    bypass, e.g. a host's initial setup (www2, 2026-10-25). Such lines are
    returned with ``before=True``; locked-account logins are never excused,
    and a line whose time cannot be read counts as after.

    Returns ``(user, source ip, method, count, last line, before)`` per
    user/source/method/before.
    """
    from datetime import datetime

    from .integrations.logwatch import parse_log_time
    now = now or datetime.now().astimezone()
    seen: dict[tuple[str, str, str, bool], list] = {}
    for line in lines:
        m = _ACCEPTED_PW.search(line)
        if not m:
            continue
        method, user, ip = m.group(1), m.group(2), m.group(3)
        bad = user in locked or (method == "password" and password_auth_disabled is True)
        if not bad:
            continue
        before = False
        if off_since is not None and user not in locked:
            ts = parse_log_time(line, now)
            before = ts is not None and ts.timestamp() < off_since
        key = (user, ip, method, before)
        if key in seen:
            seen[key][0] += 1
            seen[key][1] = line.strip()
        else:
            seen[key] = [1, line.strip()]
    return [(u, ip, meth, n, last, before)
            for (u, ip, meth, before), (n, last) in seen.items()]


def _sshd_config_files() -> list[tuple[str, float, str]]:
    out: list[tuple[str, float, str]] = []
    for path in ["/etc/ssh/sshd_config", *sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf"))]:
        try:
            st = os.stat(path)
            with open(path, errors="replace") as fh:
                out.append((path, st.st_mtime, fh.read()))
        except OSError:
            continue
    return out


def _check_accepted_password(log_glob: str = "/var/log/auth.log*") -> list[Finding]:
    """HIGH for each password login the host's own settings rule out (#87)."""
    from .integrations.conditions import _read_sshd_t
    from .integrations.logwatch import _iter_lines
    try:
        with open("/etc/shadow", errors="replace") as fh:
            locked = locked_accounts(fh.read())
    except OSError:
        locked = set()  # not root: rely on sshd -T alone
    pa = _read_sshd_t().get("passwordauthentication")
    disabled = None if pa is None else pa == "no"
    if not locked and disabled is not True:
        return []  # nothing could rule a password login out
    since = password_off_since(_sshd_config_files()) if disabled else None
    out: list[Finding] = []
    for user, ip, method, n, last, before in accepted_password_logins(
            _iter_lines(log_glob), locked, disabled,
            off_since=since[0] if since else None):
        if before and since:
            from datetime import datetime
            when = datetime.fromtimestamp(since[0]).astimezone()
            out.append(_f(Severity.INFO,
                          f"ssh {method} login for {user} from {ip} before password "
                          f"logins were turned off ({n}x)",
                          detail=f"last: {last[:200]} — PasswordAuthentication no is set in "
                                 f"{since[1]} (file changed {when:%Y-%m-%d %H:%M %Z}); "
                                 "these logins predate it, e.g. initial setup. "
                                 "Confirm the source address is yours."))
            continue
        why = ("its password is locked" if user in locked
               else "sshd has PasswordAuthentication no")
        out.append(_f(Severity.HIGH,
                      f"ssh {method} login accepted for {user} from {ip}, but {why} "
                      f"({n}x)",
                      detail=f"last: {last[:200]} — possible authentication bypass; "
                             "investigate this session and the sshd build"))
    return out


def classify_sudoers_line(line: str) -> str | None:
    """Flag a passwordless-to-everything sudoers grant. Kept narrow (only
    ``NOPASSWD: ALL``) so ordinary ``user ALL=(ALL) ALL`` does not fire."""
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("Defaults"):
        return None
    if _SUDO_NOPASSWD_ALL.search(s):
        return "passwordless sudo to ALL (NOPASSWD: ALL)"
    return None


def classify_suid(path: str) -> str | None:
    """Why a setuid/setgid file looks suspicious, or None. The caller has
    already confirmed the suid/sgid bit; this decides *where/what* is wrong.

    Legitimate system suid binaries (``sudo``, ``passwd``, ``mount``, …) are not
    shells and live in standard paths, so they do not match."""
    if _SUSPECT_EXE_DIR.match(path) or "/." in path:
        return "setuid/setgid file in a temp or hidden path"
    base = os.path.basename(path)
    stem = re.sub(r"[0-9.]+$", "", base)  # python3.11 -> python
    if base in _SUID_INTERP or stem in _SUID_INTERP:
        return "setuid/setgid shell or interpreter"
    return None


def classify_rc_line(line: str) -> str | None:
    """Flag a shell-rc credential hijack (distinct from a reverse shell): a
    function or redirecting alias wrapping ``sudo``/``ssh``/``su``/``passwd``,
    or ``PROMPT_COMMAND``/``BASH_ENV`` wired to run something. A plain
    convenience alias is deliberately not flagged."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    m = re.match(rf"(?:function\s+)?{_RC_CRED}\s*\(\s*\)", s)
    if m:
        return f"shell function overrides '{m.group(1)}'"
    am = re.match(rf"alias\s+{_RC_CRED}\s*=\s*(.+)$", s)
    if am:
        val = am.group(2)
        if re.search(r">>?\s*\S|;|\|\||&&|\$\(|`|/dev/|/tmp/", val):
            return f"alias '{am.group(1)}' redirects or chains a command"
        return None
    if re.match(r"(?:export\s+)?PROMPT_COMMAND\s*=", s) and (
        is_suspicious_cmdline(s) or _TEMP_PATH.search(s)
    ):
        return "PROMPT_COMMAND runs a suspicious command"
    if re.match(r"(?:export\s+)?BASH_ENV\s*=", s):
        return "BASH_ENV set (runs a script for non-interactive bash)"
    return None


def _check_accounts() -> list[Finding]:
    out: list[Finding] = []
    login_accounts: dict[str, str] = {}
    try:
        with open("/etc/passwd", errors="replace") as fh:
            for ln in fh:
                reason = classify_passwd_line(ln)
                if reason:
                    name = ln.split(":", 1)[0]
                    out.append(_f(Severity.HIGH, f"{reason}: {name}",
                                  detail=ln.strip()[:200]))
                parts = ln.rstrip("\n").split(":")
                if len(parts) >= 7 and parts[6] not in _NOLOGIN_SHELLS:
                    login_accounts[parts[0]] = parts[6]
    except OSError:
        pass
    try:
        with open("/etc/shadow", errors="replace") as fh:
            for ln in fh:
                name = classify_shadow_line(ln)
                if name and name in login_accounts:
                    out.append(_f(Severity.HIGH,
                                  f"login account with an empty password: {name}",
                                  detail="set a password or lock the account"))
    except OSError:
        pass  # not root / no shadow readable
    sfiles = ["/etc/sudoers"]
    try:
        sfiles += [os.path.join("/etc/sudoers.d", n)
                   for n in os.listdir("/etc/sudoers.d")]
    except OSError:
        pass
    for sf in sfiles:
        try:
            st = os.stat(sf)
        except OSError:
            continue
        if st.st_mode & 0o022:
            out.append(_f(Severity.HIGH,
                          f"sudoers file is group/world-writable: {sf}",
                          detail=f"mode {oct(st.st_mode & 0o777)}"))
        try:
            with open(sf, errors="replace") as fh:
                for ln in fh:
                    reason = classify_sudoers_line(ln)
                    if reason:
                        out.append(_f(Severity.MEDIUM, f"{reason} in {sf}",
                                      detail=ln.strip()[:200]))
        except OSError:
            continue
    return out


_SUID_SCAN_DIRS = [
    "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin",
    "/usr/local/sbin", "/opt", "/tmp", "/var/tmp", "/dev/shm",
]


def _check_suid(max_report: int = 40, max_files: int = 60000) -> list[Finding]:
    out: list[Finding] = []
    seen = 0
    for d in _SUID_SCAN_DIRS + _home_dirs():
        for root, _dirs, files in os.walk(d, onerror=lambda e: None):
            for fn in files:
                seen += 1
                if seen > max_files:
                    return out
                p = os.path.join(root, fn)
                if os.path.islink(p):
                    continue
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not st.st_mode & 0o6000:  # no setuid/setgid bit
                    continue
                reason = classify_suid(p)
                if reason:
                    out.append(_f(Severity.HIGH, f"{reason}: {p}",
                                  detail=f"mode {oct(st.st_mode & 0o7777)} "
                                         f"uid {st.st_uid}"))
                    if len(out) >= max_report:
                        return out
    return out


# --------------------------------------------------------------------------- #
# Dangerous file capabilities (#38): privilege without the setuid bit.
# --------------------------------------------------------------------------- #

#: Capabilities that amount to root (or to reading/writing any file) when an
#: attacker can run the binary. Network ones like cap_net_raw (ping) or
#: cap_net_bind_service are deliberately not here.
DANGEROUS_CAPS = frozenset({
    "cap_setuid", "cap_setgid", "cap_setfcap", "cap_setpcap",
    "cap_dac_override", "cap_dac_read_search", "cap_chown", "cap_fowner",
    "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_sys_rawio",
    "cap_bpf", "cap_mknod",
})

# libcap >= 2.4x: "/usr/bin/ping cap_net_raw=ep"; older: "/usr/bin/ping = cap_net_raw+ep".
_GETCAP_OLD = re.compile(r"^(?P<path>/.+?)\s+=\s+(?P<caps>\S.*)$")
_GETCAP_NEW = re.compile(r"^(?P<path>/.+?)\s+(?P<caps>(?:[a-z_,]*[=+-][eip]*\s*)+)$", re.I)


def parse_getcap_line(line: str) -> tuple[str, set[str], bool] | None:
    """One ``getcap -r`` line -> (path, effective/permitted caps, all caps).

    Handles ``/usr/bin/ping cap_net_raw=ep`` (current libcap),
    ``/usr/bin/ping = cap_net_raw+ep`` (older) and multi-clause sets like
    ``cap_setuid,cap_net_raw=ep cap_chown=i``. Inheritable-only (``i``) caps
    grant nothing by themselves and are left out. ``=ep`` (every capability)
    sets the flag. Pure."""
    line = line.strip()
    m = _GETCAP_OLD.match(line) or _GETCAP_NEW.match(line)
    if not m:
        return None
    caps: set[str] = set()
    every = False
    for clause in m.group("caps").replace("+", "=").split():
        names, _, flags = clause.rpartition("=")
        if not ({"e", "p"} & set(flags.lower())):
            continue
        if not names or names.lower() == "all":
            every = True
            continue
        caps.update(n.strip().lower() for n in names.split(",") if n.strip())
    return m.group("path"), caps, every


def classify_caps(path: str, caps: set[str], every: bool = False,
                  packaged: bool | None = None) -> tuple[Severity, str] | None:
    """Is this capability set dangerous *here*? ``(severity, reason)`` or None.

    ``packaged`` says whether a package owns the file (None = unknown). Pure."""
    bad = sorted(caps & DANGEROUS_CAPS)
    if not bad and not every:
        return None
    what = "every capability" if every else ", ".join(bad)
    base = os.path.basename(path)
    stem = re.sub(r"[0-9.]+$", "", base)
    if _SUSPECT_EXE_DIR.match(path) or "/." in path:
        return Severity.HIGH, f"{what} on a file in a temp or hidden path"
    if base in _SUID_INTERP or stem in _SUID_INTERP:
        return Severity.HIGH, f"{what} on a shell or interpreter"
    if every:
        return Severity.HIGH, "every capability granted"
    if packaged is False:
        return Severity.MEDIUM, f"{what} on a file no package owns"
    return Severity.LOW, f"{what} on a packaged file (confirm it is intended)"


def _packaged(path: str) -> bool | None:
    if not have("dpkg-query"):
        return None
    return run(["dpkg-query", "-S", path], timeout=15).ok


def _check_caps(max_report: int = 40) -> list[Finding]:
    """File capabilities under the SUID scan dirs and homes (``getcap -r``)."""
    if not have("getcap"):
        return []
    dirs = [d for d in _SUID_SCAN_DIRS + _home_dirs() if os.path.isdir(d)]
    if not dirs:
        return []
    # getcap exits non-zero when some path is unreadable; read the output anyway.
    r = run(["getcap", "-r", *dirs], timeout=180)
    out: list[Finding] = []
    for line in (r.out or "").splitlines():
        parsed = parse_getcap_line(line)
        if not parsed:
            continue
        path, caps, every = parsed
        if not (caps & DANGEROUS_CAPS or every):
            continue
        res = classify_caps(path, caps, every, _packaged(path))
        if res:
            sev, reason = res
            out.append(_f(sev, f"file capability: {reason}: {path}",
                          detail=line.strip()[:200]))
            if len(out) >= max_report:
                break
    return out


# Rootkit indicators (#40): in-guest discrepancies, read-only, needs root.
# Each signal is conservative: a discrepancy between two views of the same
# kernel state, not a heuristic about names.
# --------------------------------------------------------------------------- #

#: Well-known out-of-tree drivers (DKMS / vendor) that carry O/E taint flags on
#: ordinary hosts. Prefix match on the module name.
_KNOWN_OOT_MODULES = (
    "nvidia", "vboxdrv", "vboxnet", "vboxguest", "vboxsf", "vboxvideo", "vmmon",
    "vmnet", "zfs", "spl", "v4l2loopback", "evdi", "wl", "kvdo",
)


def hidden_pids(listed_before: set[int], alive_tgids: set[int],
                listed_after: set[int]) -> list[int]:
    """Process ids that exist (``/proc/<pid>`` stat-able, thread-group leader)
    but were in neither ``/proc`` listing: hidden from readdir, the classic
    userland/LKM process-hiding trick. Checking two listings around the probe
    removes processes that simply started in between. Pure."""
    return sorted(alive_tgids - listed_before - listed_after)


def parse_proc_net_listen_ports(text: str) -> set[int]:
    """Listening ports (state ``0A``) from ``/proc/net/tcp`` or ``tcp6``. Pure."""
    ports: set[int] = set()
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) > 3 and parts[3] == "0A" and ":" in parts[1]:
            try:
                ports.add(int(parts[1].rsplit(":", 1)[1], 16))
            except ValueError:
                continue
    return ports


def parse_ss_listeners(text: str) -> list[tuple[int, bool, int | None, str]]:
    """``ss -tlnpeH`` -> [(port, has an owning process, inode, line)]. Pure."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] != "LISTEN":
            continue
        _, port = _split_hostport(parts[3])
        if port is None:
            continue
        m = re.search(r"\bino:(\d+)", line)
        out.append((port, "users:((" in line, int(m.group(1)) if m else None, line.strip()))
    return out


def classify_listeners(ss_rows: list[tuple[int, bool, int | None, str]],
                       proc_ports: set[int]) -> list[tuple[Severity, str, str]]:
    """Hidden ports from the two views. Pure.

    * HIGH: a listener netlink reports but ``/proc/net/tcp*`` does not (the
      proc seq file is what socket-hiding rootkits hook).
    * MEDIUM: a *userspace* listener (inode != 0) with no owning process while
      running as root. Kernel listeners (nfsd, lockd) have inode 0 and are
      skipped."""
    out: list[tuple[Severity, str, str]] = []
    for port, owned, ino, line in ss_rows:
        if proc_ports and port not in proc_ports:
            out.append((Severity.HIGH,
                        f"possible hidden port: listener on {port} missing from "
                        "/proc/net/tcp", line[:200]))
        elif not owned and ino:
            out.append((Severity.MEDIUM,
                        f"listener on {port} has no visible owning process", line[:200]))
    return out


def parse_proc_modules(text: str) -> dict[str, str]:
    """``/proc/modules`` -> {name: taint flags} (e.g. ``"OE"``, ``""``). Pure."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        m = re.search(r"\(([A-Z]+)\)\s*$", line)
        out[parts[0]] = m.group(1) if m else ""
    return out


def classify_modules(proc_modules: dict[str, str],
                     sys_loadable: set[str]) -> list[tuple[Severity, str, str]]:
    """Hidden and suspect kernel modules. Pure.

    ``sys_loadable`` holds the ``/sys/module/<name>`` entries that have an
    ``initstate`` file (loadable modules; built-ins have none).

    * HIGH: loaded per ``/sys/module`` but missing from ``/proc/modules`` (a
      module unlinked from the module list to hide itself).
    * LOW: out-of-tree (``O``), unsigned (``E``) or force-loaded (``F``), unless
      it is a well-known vendor/DKMS driver; the operator confirms it."""
    out: list[tuple[Severity, str, str]] = []
    if proc_modules:
        for name in sorted(sys_loadable - set(proc_modules)):
            out.append((Severity.HIGH, f"possible hidden kernel module: {name}",
                        "present in /sys/module but missing from /proc/modules"))
    for name, flags in sorted(proc_modules.items()):
        odd = "".join(f for f in flags if f in "OEF")
        if not odd or name.startswith(_KNOWN_OOT_MODULES):
            continue
        what = {"O": "out-of-tree", "E": "unsigned", "F": "force-loaded"}
        out.append((Severity.LOW,
                    f"kernel module {name} is " + ", ".join(what[f] for f in odd),
                    "confirm you installed it (DKMS/vendor driver); an unexpected "
                    "one can be a rootkit"))
    return out


def _listed_pids() -> set[int]:
    try:
        return {int(p) for p in os.listdir("/proc") if p.isdigit()}
    except OSError:
        return set()


def _tgid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status") as fh:
            for ln in fh:
                if ln.startswith("Tgid:"):
                    return int(ln.split()[1])
    except (OSError, ValueError):
        return None
    return None


def _probe_limit(listed: set[int]) -> int:
    top = max(listed, default=0)
    try:
        with open("/proc/loadavg") as fh:
            top = max(top, int(fh.read().split()[4]))
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open("/proc/sys/kernel/pid_max") as fh:
            top = min(top + 1024, int(fh.read()))
    except (OSError, ValueError):
        top += 1024
    return top


def _check_hidden_pids(budget_s: float = 20.0) -> list[Finding]:
    before = _listed_pids()
    if not before:
        return []
    alive: set[int] = set()
    deadline = time.monotonic() + budget_s
    for pid in range(1, _probe_limit(before) + 1):
        if pid in before:
            continue
        if not pid % 4096 and time.monotonic() > deadline:
            return [_f(Severity.INFO, "hidden-PID probe stopped early (time budget)",
                       detail=f"probed up to pid {pid}")]
        if os.path.exists(f"/proc/{pid}") and _tgid(pid) == pid:
            alive.add(pid)
    if not alive:
        return []
    after = _listed_pids()
    out = []
    for pid in hidden_pids(before, {p for p in alive if os.path.exists(f"/proc/{p}")}, after):
        out.append(_f(Severity.HIGH, f"possible hidden process: pid {pid}",
                      detail=f"/proc/{pid} exists but is not in the /proc listing; "
                             f"exe {_exe_of(pid) or '?'}"))
    return out


def _check_hidden_ports() -> list[Finding]:
    r = run(["ss", "-tlnpeH"], timeout=20)
    if not r.ok:
        return []
    proc_ports: set[int] = set()
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(f) as fh:
                proc_ports |= parse_proc_net_listen_ports(fh.read())
        except OSError:
            continue
    return [_f(sev, title, detail)
            for sev, title, detail in classify_listeners(parse_ss_listeners(r.out), proc_ports)]


def _check_modules() -> list[Finding]:
    try:
        with open("/proc/modules") as fh:
            mods = parse_proc_modules(fh.read())
    except OSError:
        return []
    try:
        loadable = {m for m in os.listdir("/sys/module")
                    if os.path.exists(f"/sys/module/{m}/initstate")}
    except OSError:
        loadable = set()
    return [_f(sev, title, detail) for sev, title, detail in classify_modules(mods, loadable)]


def _check_rootkit() -> list[Finding]:
    """Rootkit indicators (#40). Root only: without it other users' processes
    and socket owners are invisible, which would read as 'hidden'."""
    if not is_root():
        return []
    return _check_hidden_pids() + _check_hidden_ports() + _check_modules()


_RC_HIJACK_FILES = (".bashrc", ".bash_profile", ".bash_login", ".profile",
                    ".zshrc", ".zprofile")


def _check_rc_hijack() -> list[Finding]:
    out: list[Finding] = []
    files = ["/etc/bash.bashrc", "/etc/profile", "/etc/zsh/zshrc"]
    try:
        files += [os.path.join("/etc/profile.d", n)
                  for n in os.listdir("/etc/profile.d")]
    except OSError:
        pass
    for home in ["/root", *_home_dirs()]:
        files += [os.path.join(home, rc) for rc in _RC_HIJACK_FILES]
    for f in files:
        try:
            st = os.stat(f)
        except OSError:
            continue
        if st.st_mode & 0o022:
            out.append(_f(Severity.MEDIUM,
                          f"shell rc file is group/world-writable: {f}",
                          detail=f"mode {oct(st.st_mode & 0o777)}"))
        try:
            with open(f, errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue
        for ln in content.splitlines():
            reason = classify_rc_line(ln)
            if reason:
                out.append(_f(Severity.MEDIUM, f"{reason} in {f}",
                              detail=ln.strip()[:200]))
    return out


def _check_at() -> list[Finding]:
    out: list[Finding] = []
    for d in ("/var/spool/cron/atjobs", "/var/spool/at",
              "/var/spool/at/atjobs"):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            p = os.path.join(d, n)
            try:
                with open(p, errors="replace") as fh:
                    content = fh.read()
            except OSError:
                continue
            for ln in content.splitlines():
                s = ln.strip()
                if s and not s.startswith("#") and is_suspicious_cmdline(s):
                    out.append(_f(Severity.HIGH, f"suspicious at-job in {p}",
                                  detail=s[:200]))
                    break
    return out


def _check_user_units() -> list[Finding]:
    """User-level systemd service units — a persistence spot the system-unit
    scan misses. A malicious timer's payload is its paired ``.service``, caught
    here (user) or by ``_check_units`` (system)."""
    out: list[Finding] = []
    bases = ["/etc/systemd/user", "/run/systemd/user"]
    for home in ["/root", *_home_dirs()]:
        bases.append(os.path.join(home, ".config/systemd/user"))
    for base in bases:
        try:
            names = [n for n in os.listdir(base) if n.endswith(".service")]
        except OSError:
            continue
        for n in names:
            try:
                with open(os.path.join(base, n), errors="replace") as fh:
                    for ln in fh:
                        s = ln.strip()
                        if s.startswith("ExecStart"):
                            reason = is_suspicious_exec(s)
                            if reason:
                                out.append(_f(
                                    Severity.HIGH,
                                    f"suspicious user unit {n}: {reason}",
                                    detail=s[:200]))
            except OSError:
                continue
    return out


def running_comms(proc_root: str = "/proc") -> set[str] | None:
    """Names (``comm``) of the running processes, or None when /proc cannot
    be read. Read-only."""
    try:
        pids = [d for d in os.listdir(proc_root) if d.isdigit()]
    except OSError:
        return None
    names: set[str] = set()
    for pid in pids:
        try:
            with open(f"{proc_root}/{pid}/comm", errors="replace") as fh:
                names.add(fh.read().strip())
        except OSError:
            continue                      # exited meanwhile, or not ours to read
    return names


def idle_rule_processes(rules: list[OutboundRule], hits: dict[str, int],
                        running: set[str] | None) -> dict[str, bool]:
    """For each rule that matched no connection (#335): is a process of its
    name running? Rules for any process (``*``) are left out: there is nothing
    to look up. {} when ``running`` is unknown. Pure."""
    if running is None:
        return {}
    out: dict[str, bool] = {}
    for r in rules:
        if hits.get(r.text) or r.proc == "*":
            continue
        out[r.text] = any(fnmatch.fnmatchcase(name, r.proc) for name in running)
    return out


def socket_states(ss_out: str, proc_glob: str) -> dict[str, int]:
    """TCP socket states (``ss -tnap``) of processes matching ``proc_glob``,
    e.g. {"LISTEN": 1, "SYN-SENT": 2} (#393). Pure."""
    states: dict[str, int] = {}
    for line in (ss_out or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        names = re.findall(r'\("([^"]+)",pid=\d+', line)
        if any(fnmatch.fnmatchcase(n, proc_glob) for n in names):
            states[parts[0]] = states.get(parts[0], 0) + 1
    return dict(sorted(states.items()))


def oldest_uptime(ps_out: str, proc_glob: str) -> int | None:
    """Seconds the longest-running ``proc_glob`` process has run, from
    ``comm etimes`` lines (#393). Pure."""
    best = None
    for line in (ps_out or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].isdigit() \
                and fnmatch.fnmatchcase(" ".join(parts[:-1]), proc_glob):
            best = max(best or 0, int(parts[-1]))
    return best


def _proc_etimes(proc_root: str = "/proc") -> str:
    """``comm etimes`` lines like ``ps -eo comm=,etimes=``, from /proc."""
    try:
        with open(f"{proc_root}/uptime") as fh:
            up = float(fh.read().split()[0])
        hz = os.sysconf("SC_CLK_TCK")
        pids = [d for d in os.listdir(proc_root) if d.isdigit()]
    except (OSError, ValueError, IndexError):
        return ""
    lines = []
    for pid in pids:
        try:
            with open(f"{proc_root}/{pid}/stat") as fh:
                st = fh.read()
            comm = st[st.index("(") + 1:st.rindex(")")]
            start = int(st[st.rindex(")") + 2:].split()[19])
        except (OSError, ValueError, IndexError):
            continue
        lines.append(f"{comm} {max(0, int(up - start / hz))}")
    return "\n".join(lines)


def idle_rule_detail(rules: list[OutboundRule], running: dict[str, bool],
                     ss_out: str | None = None, ps_out: str | None = None) -> dict:
    """For each idle rule whose program runs: its TCP socket states and how
    long it has run (#393, from /proc), so "no connection at scan time" can be told
    apart from "it only listens" or "it keeps trying". Read-only."""
    up = {r.text: r for r in rules if running.get(r.text)}
    if not up:
        return {}
    if ss_out is None:
        r = run(["ss", "-tnap"], timeout=20)
        ss_out = r.out if r.ok else ""
    if ps_out is None:
        ps_out = _proc_etimes()
    return {text: {"states": socket_states(ss_out, rule.proc),
                   "uptime_s": oldest_uptime(ps_out, rule.proc)}
            for text, rule in sorted(up.items())}


def missing_process_findings(rules: list[OutboundRule],
                             running: dict[str, bool]) -> list[Finding]:
    """LOW for an allowlisted program that is not running at all (#335):
    something someone relied on has disappeared. Pure."""
    by_text = {r.text: r for r in rules}
    return [_f(Severity.LOW,
               f"[audit] allowed_outbound {text}: no {by_text[text].proc} process found",
               detail="the rule allows this program's outbound connections, but no "
                      "process of that name is running (stopped, renamed or removed?)")
            for text, up in sorted(running.items()) if not up and text in by_text]


def audit(allow_forced: list[str] | None = None,
          allowed_outbound: list[str] | None = None,
          notes: dict | None = None) -> list[Finding]:
    """Run every check. ``notes``, when given, receives
    ``allowed_outbound_hits`` (rule -> connections it silenced, #155)."""
    rules, errors = parse_outbound_allow(allowed_outbound)
    # Every configured rule is reported, at 0 when nothing matched (#175), so
    # "no connection at scan time" differs from "rule not configured".
    hits: dict[str, int] = {r.text: 0 for r in rules}
    bad = [_f(Severity.LOW, f"[audit] allowed_outbound: ignored entry {e}")
           for e in errors]
    forced_hits: dict[str, int] = {p: 0 for p in (allow_forced or [])}
    recognised: dict[str, int] = {}
    peers: list = []
    findings = (bad + check_reverse_ssh()
                + check_connections(allow=rules, hits=hits, recognised=recognised,
                                    peers=peers)
                + check_persistence(allow_forced, forced_hits)
                + _check_proc_origin() + _check_pkg_integrity()
                + _check_accounts() + _check_accepted_password() + _check_suid()
                + _check_caps()
                + _check_rootkit())
    # A rule with no connection: is its program running at all? (#335)
    running = idle_rule_processes(rules, hits, running_comms()) if rules else {}
    findings += missing_process_findings(rules, running)
    try:
        detail = idle_rule_detail(rules, running)
    except Exception:
        detail = {}
    findings.sort(key=lambda f: f.severity.rank, reverse=True)
    if notes is not None:
        notes["allowed_outbound_hits"] = hits
        notes["allowed_outbound_running"] = running
        notes["allowed_outbound_idle_detail"] = detail
        notes["allowed_forced_hits"] = forced_hits
        # multipass / LXD sockets recognised as their own plumbing (#252)
        notes["recognised_sockets"] = recognised
        notes["outbound_peers"] = peers           # #458: attacker reached back
    return findings


def forced_summary(hits: dict[str, int] | None) -> str:
    """``allowed forced commands: 1 key (pattern)``, or with patterns that
    matched nothing ``…: 0 (patterns: …; no key matched)`` (#224); "" when no
    pattern is configured."""
    if not hits:
        return ""
    total = sum(hits.values())
    if total == 0:
        return (f"allowed forced commands: 0 (patterns: {', '.join(sorted(hits))}; "
                "no authorized_keys entry matched)")
    matched = ", ".join(sorted(k for k, v in hits.items() if v))
    idle = sorted(k for k, v in hits.items() if not v)
    tail = f"; no match: {', '.join(idle)}" if idle else ""
    return f"allowed forced commands: {total} ({matched}{tail})"


def _tr(msg: str, **kw) -> str:
    return msg.format(**kw) if kw else msg


def _uptime_txt(s) -> str:
    if not isinstance(s, int):
        return ""
    if s >= 86400:
        return f"{s // 86400} d"
    if s >= 3600:
        return f"{s // 3600} h"
    return f"{max(1, s // 60)} min"


def _idle_rule(rule: str, running: dict[str, bool], t=_tr, detail=None) -> str:
    """``tor:9001 — tor is running, no connection at scan time`` (#335),
    with how long it has run and its TCP sockets when known (#393)."""
    if rule not in running:
        return rule
    proc = rule.split("@", 1)[0].rpartition(":")[0]
    if running[rule]:
        txt = f"{rule} — " + t("{proc} is running, no connection at scan time", proc=proc)
        d = (detail or {}).get(rule) or {}
        if d:
            st = d.get("states") or {}
            socks = (", ".join(f"{k} {v}" for k, v in st.items()) if st
                     else t("none"))
            up = _uptime_txt(d.get("uptime_s"))
            txt += " [" + (t("up {up}; ", up=up) if up else "") + t(
                "TCP sockets: {socks}", socks=socks) + "]"
        return txt
    return f"{rule} — " + t("no {proc} process found", proc=proc)


def idle_since(prev: dict | None, hits: dict[str, int], now: str) -> dict[str, str]:
    """Rule → when it was first seen idle in an unbroken run of reports
    (#390). A rule with a connection now drops out. Pure."""
    prev = prev or {}
    return {r: prev.get(r, now) for r, n in sorted(hits.items()) if not n}


def last_seen(prev: dict | None, hits: dict[str, int], now: str) -> dict[str, str]:
    """Rule → the last report in which it matched a connection (#393). Pure."""
    prev = prev or {}
    return {r: (now if n else prev[r]) for r, n in sorted(hits.items())
            if n or r in prev}


def expected_idle_findings(expect: list[str], since: dict[str, str], now: str,
                           min_hours: float = 20.0,
                           seen: dict[str, str] | None = None) -> list[Finding]:
    """LOW for a rule expected every day that has been idle in every report
    for about a day or more (#390). Pure."""
    from datetime import datetime

    def _t(s):
        try:
            return datetime.fromisoformat(str(s))
        except ValueError:
            return None

    out = []
    n = _t(now)
    for rule in sorted(set(expect or [])):
        s0 = _t(since.get(rule)) if rule in since else None
        if n is None or s0 is None:
            continue
        hours = (n - s0).total_seconds() / 3600
        if hours < min_hours:
            continue
        days = max(1, round(hours / 24))
        last = (seen or {}).get(rule)
        out.append(_f(Severity.LOW,
                      f"expected outbound {rule} not seen for {days} day"
                      f"{'s' if days != 1 else ''}"
                      + (f" (last seen {str(last)[:16].replace('T', ' ')} UTC)" if last
                         else " (not seen since tracking began)"),
                      detail=(f"[audit] expect_outbound_daily lists {rule}, but no report "
                              f"since {since[rule]} saw such a connection. The program "
                              "may be running yet not connecting (blocked, misconfigured, "
                              "or replaced): check it and its logs.")))
    return out


def allowed_summary(hits: dict[str, int] | None,
                    running: dict[str, bool] | None = None, t=_tr,
                    detail: dict | None = None) -> str:
    """``allowed outbound: 2 (tor:9001)``; with rules but no match (#175)
    ``allowed outbound: 0 (rules: tor:9001; no matching connection at scan
    time)``; "" when no rule is configured. With ``running`` (#335), each rule
    that matched nothing says whether its program is running:
    ``allowed outbound: 0 (tor:9001 — tor is running, no connection at scan
    time)``."""
    if not hits:
        return ""
    running = running or {}
    total = sum(hits.values())
    idle = sorted(k for k, v in hits.items() if not v)
    if total == 0:
        if any(k in running for k in idle):
            return "allowed outbound: 0 (" + "; ".join(
                _idle_rule(k, running, t, detail) for k in idle) + ")"
        return ("allowed outbound: 0 (" + t("rules: {rules}; no matching connection at "
                                            "scan time", rules=", ".join(sorted(hits))) + ")")
    matched = {k: v for k, v in hits.items() if v}
    rules = ", ".join(f"{k} ×{v}" if v > 1 and len(matched) > 1 else k
                      for k, v in sorted(matched.items()))
    tail = ("; " + t("no match: {rules}", rules=", ".join(_idle_rule(k, running, t, detail)
                                                       for k in idle)) if idle else "")
    return f"allowed outbound: {total} ({rules}{tail})"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        print("  ok — no compromise indicators found")
        return
    for f in findings:
        sev = f.severity.value if hasattr(f.severity, "value") else f.severity
        print(f"  - {sev.upper():7} {f.title}")
        if f.detail:
            print(f"            {f.detail}")


def run_cli(use_json: bool, allow_forced: list[str] | None = None,
            allowed_outbound: list[str] | None = None) -> int:
    notes: dict = {}
    findings = audit(allow_forced, allowed_outbound, notes)
    if use_json:
        import json

        from .jsonout import findings_doc
        print(json.dumps(findings_doc(
            findings, allowed_outbound_hits=notes.get("allowed_outbound_hits") or {},
            allowed_outbound_running=notes.get("allowed_outbound_running") or {},
            allowed_forced_hits=notes.get("allowed_forced_hits") or {}),
            indent=2, ensure_ascii=False))
    else:
        _print_findings(findings)
        line = allowed_summary(notes.get("allowed_outbound_hits"),
                               notes.get("allowed_outbound_running"),
                               detail=notes.get("allowed_outbound_idle_detail"))
        if line:
            print(f"  ({line} — [audit] allowed_outbound)")
        for what, n in sorted((notes.get("recognised_sockets") or {}).items()):
            print(f"  ({what}: {n} socket(s) recognised as its own VM plumbing)")
        if not is_root():
            print("note: run with sudo for full visibility into other users' "
                  "processes, sockets and files.")
    # Read-only: exit 0 regardless. The findings themselves are the signal.
    return 0
