# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Where ssh-gate operations come from (#283, #285).

- A **known** source is one the host already trusts: fail2ban's ``ignoreip``,
  kevward's firewall allowlist, or ``[ssh_gate] known_sources``.
- A **new** source is one whose first operation in the change log is recent
  and which is not known. The report shows it at medium for 2 days, so an
  update / apply / config change from somewhere unusual is not lost among the
  info lines.
- ``gate.capabilities`` tells the console whether its current address is
  exempt, so it can warn before a few failed key logins ban it on every host.

Read-only. The change log is append-only, so "seen before" needs no state of
its own, and the first report after an upgrade does not turn old sources
into new ones.
"""

from __future__ import annotations

import configparser
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .model import Finding, FindingKind, Severity

F2B_DIR = Path("/etc/fail2ban")
# #467: one-off acknowledgements of an unknown source (`kevward ssh-gate ack`).
# Host-only like known_sources: no gate operation writes this file.
ACKS_FILE = Path("/var/lib/kevward/ssh-gate-acks.json")
NEW_SOURCE_DAYS = 2
NOTICE_DAYS = 7                      # the change log's notice window (#185)
# Operations that change the host, kept at medium from an unknown source (#379).
SENSITIVE = {"reboot.schedule", "reboot.cancel", "apply.start", "apply.finish",
             "client.exempt", "client.exempt_clear", "policy.apply", "self.update",
             "config.set", "pqc.install", "pqc.uninstall", "schedule.install",
             "jails.apply", "jails.enable"}
# Change-log kinds that are not operations from a console.
_NOT_REMOTE = {"setup"}


def _networks(tokens) -> list:
    nets = []
    for t in tokens or []:
        t = str(t).strip()
        if not t or "%(" in t:
            continue
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            continue  # host names: fail2ban resolves them, we do not
    return nets


def matches(address: str, tokens) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in _networks(tokens))


# --- fail2ban ---------------------------------------------------------------------

def _f2b_files(f2b: Path) -> list[Path]:
    jd = f2b / "jail.d"
    out = [f2b / "jail.conf", *sorted(jd.glob("*.conf")), f2b / "jail.local",
           *sorted(jd.glob("*.local"))]
    return [p for p in out if p.is_file()]


def fail2ban_ignoreip(f2b: Path = F2B_DIR, exclude: tuple[str, ...] = ()) -> list[str] | None:
    """The ``ignoreip`` tokens that apply to the sshd jail ([DEFAULT] and
    [sshd], files in fail2ban's order, later wins per section), or None when
    fail2ban is not configured here. Interpolations are dropped. Files named
    in ``exclude`` are skipped (the console's own exemption slot, #283)."""
    files = [p for p in _f2b_files(f2b) if p.name not in exclude]
    if not files:
        return None
    default = sshd = None
    for path in files:
        cp = configparser.RawConfigParser(strict=False, interpolation=None,
                                          inline_comment_prefixes=("#", ";"))
        try:
            cp.read_string(path.read_text(encoding="utf-8", errors="replace"))
        except (configparser.Error, OSError):
            continue
        if cp.defaults().get("ignoreip") is not None:
            default = cp.defaults()["ignoreip"]
        if cp.has_section("sshd") and "ignoreip" in cp._sections["sshd"]:  # noqa: SLF001
            sshd = cp._sections["sshd"]["ignoreip"]  # noqa: SLF001
    tokens = re.split(r"[\s,]+", " ".join(v for v in (default, sshd) if v))
    return [t for t in tokens if t and "%(" not in t]


# --- kevward firewall ---------------------------------------------------------------

def _persisted_allow(text: str) -> list[str]:
    out = []
    for m in re.finditer(r"set allow[46]\s*\{(.*?)\n\s*\}", text, re.S):
        e = re.search(r"elements\s*=\s*\{([^}]*)\}", m.group(1), re.S)
        if e:
            out += [x.strip() for x in e.group(1).replace("\n", " ").split(",") if x.strip()]
    return out


def firewall_allow(cfg, *, in_use=None, persisted: str | None = None) -> list[str] | None:
    """kevward's firewall allowlist when the blocklist is in use, else None:
    the built-in floor, ``[firewall] allow`` and the accept sets of the saved
    ruleset (which hold the console addresses ``setup`` passed)."""
    from . import firewall as fw

    used = fw.in_use() if in_use is None else in_use
    if not used:
        return None
    if persisted is None:
        try:
            persisted = Path(fw.PERSIST_FILE).read_text(encoding="utf-8")
        except OSError:
            persisted = ""
    return [*fw._DEFAULT_ALLOW, *(cfg.firewall.allow or []),  # noqa: SLF001
            *_persisted_allow(persisted)]


# --- the address of a caller ---------------------------------------------------------

_READ = object()


def address_status(address: str, cfg, *, f2b=_READ, fw_allow=_READ, seen=None) -> dict:
    """For ``gate.capabilities`` (#285). ``f2b`` / ``fw_allow``: token lists,
    or None when not in use; by default read from the host. ``null`` in the
    result means "not in use / cannot tell"."""
    f2b = fail2ban_ignoreip() if f2b is _READ else f2b
    fw_allow = firewall_allow(cfg) if fw_allow is _READ else fw_allow
    configured = matches(address, cfg.ssh_gate.known_sources)
    st = {
        "address": address or None,
        "fail2ban_ignored": None if f2b is None else matches(address, f2b),
        "firewall_allowed": None if fw_allow is None else matches(address, fw_allow),
        "configured": configured,
        "seen_before": bool(seen and address in seen),
    }
    st["known_source"] = bool(configured or st["fail2ban_ignored"]
                              or st["firewall_allowed"] or st["seen_before"])
    return st


# --- new sources in the change log (#283) -----------------------------------------------

def all_changes(path: Path) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for ln in lines:
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("time"):
            out.append(rec)
    return out


def _t(rec: dict) -> datetime | None:
    try:
        t = datetime.fromisoformat(rec["time"])
    except (KeyError, ValueError, TypeError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def seen_sources(records: list[dict]) -> set[str]:
    return {r["client"] for r in records
            if r.get("client") and r.get("kind") not in _NOT_REMOTE}


def _self_exempted(recs: list[dict], client: str) -> bool:
    """Did this source set the console's fail2ban exemption to itself?"""
    return any(r.get("kind") == "client.exempt" and r.get("address")
               and matches(client, [r["address"]]) for r in recs)


# --- what a source is (#393) ---------------------------------------------------------

def reverse_name(address: str, timeout: float = 2.0) -> str | None:
    """PTR of ``address`` (the host's own resolver), or None. Bounded; never
    raises."""
    import concurrent.futures as cf
    import socket

    try:
        ipaddress.ip_address(address)
    except ValueError:
        return None
    ex = cf.ThreadPoolExecutor(max_workers=1)
    try:
        name = ex.submit(socket.gethostbyaddr, address).result(timeout=timeout)[0]
    except Exception:
        return None
    finally:
        ex.shutdown(wait=False)
    name = str(name).rstrip(".")
    return name if re.fullmatch(r"[A-Za-z0-9._-]{1,253}", name) else None


def asn_name(address: str, timeout: float = 3.0) -> str | None:
    """``AS9605 DOCOMO …`` from Team Cymru's whois (TCP 43), or None. Only
    called when ``[ssh_gate] lookup_asn`` is on: it sends the address to a
    third party. Never raises."""
    import socket

    try:
        ipaddress.ip_address(address)
        with socket.create_connection(("whois.cymru.com", 43), timeout=timeout) as c:
            c.settimeout(timeout)
            c.sendall(f" -v {address}\r\n".encode())
            buf = b""
            while len(buf) < 8192:
                chunk = c.recv(4096)
                if not chunk:
                    break
                buf += chunk
    except Exception:
        return None
    for line in reversed(buf.decode("utf-8", "replace").splitlines()):
        cols = [x.strip() for x in line.split("|")]
        if len(cols) >= 7 and cols[0].isdigit():
            name = re.sub(r"[^\w .,&()-]", "", cols[6])[:60].strip()
            return f"AS{cols[0]}" + (f" {name}" if name else "")
    return None


def describe_source(address: str, *, asn: bool = False, ptr=reverse_name,
                    whois=asn_name) -> str:
    """`` (name; AS…)`` after an address, or ''. Never raises."""
    bits = []
    try:
        n = ptr(address)
        if n:
            bits.append(n)
        if asn:
            a = whois(address)
            if a:
                bits.append(a)
    except Exception:
        pass
    return f" ({'; '.join(bits)})" if bits else ""


def _hm(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%m-%d %H:%M")


def _span(recs: list[dict]) -> str:
    """``12-16 22:05–22:09 UTC`` over these records' times. Pure."""
    ts = sorted(t for r in recs if (t := _t(r)) is not None)
    if not ts:
        return ""
    a, b = _hm(ts[0]), _hm(ts[-1])
    if a == b:
        return f"{a} UTC"
    if a[:5] == b[:5]:
        b = b[6:]
    return f"{a}–{b} UTC"


def _jobs(recs: list[dict]) -> str:
    jobs = list(dict.fromkeys(r["job_id"] for r in recs if r.get("job_id")))
    if not jobs:
        return ""
    more = f" +{len(jobs) - 2}" if len(jobs) > 2 else ""
    return f", job {', '.join(jobs[:2])}{more}"


NEW_SOURCE_MSG = ("NEW source: {kinds} via ssh-gate from {src}{host}{key} — "
                  "{n} operation(s) {span}{jobs}")
NEW_SOURCE_SELF_MSG = NEW_SOURCE_MSG + ", and it exempted itself from fail2ban"
UNKNOWN_SOURCE_MSG = ("{kinds} via ssh-gate from {src}{host}, a source this host does "
                      "not know{key} — {n} operation(s) {span}{jobs}")


# --- acknowledgements (#467) ------------------------------------------------------

def read_acks(path: Path | None = None) -> list[dict]:
    """[{address, acked_at, by, note}]; [] when missing or unreadable."""
    path = path or ACKS_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [a for a in data.get("acks") or [] if isinstance(a, dict) and a.get("address")]


def acked_until(address: str, acks: list[dict]) -> datetime | None:
    """The latest acknowledgement covering ``address`` (address or CIDR), or None."""
    best = None
    for a in acks:
        if not matches(address, [a["address"]]):
            continue
        t = _t({"time": a.get("acked_at")})
        if t is not None and (best is None or t > best):
            best = t
    return best


def add_ack(address: str, *, by: str | None, note: str | None, now: datetime | None = None,
            path: Path | None = None) -> dict:
    """Record a one-off acknowledgement: operations from ``address`` up to now
    are known to be yours; a later operation from it shows again. Not trust:
    known_sources (``kevward setup --known-source``) is for addresses you always use."""
    ipaddress.ip_network(address, strict=False)          # ValueError for junk
    path = path or ACKS_FILE
    now = now or datetime.now(timezone.utc)
    rec = {"address": address, "acked_at": now.isoformat(timespec="seconds"),
           "by": (by or "")[:64] or None, "note": (note or "")[:200] or None}
    acks = read_acks(path)
    acks.append(rec)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"acks": acks[-200:]}, indent=2, ensure_ascii=False),
                   encoding="utf-8")
    tmp.chmod(0o640)
    tmp.replace(path)
    return rec


UNACKED_SOURCE_MSG = ("{kinds} via ssh-gate from {src}{host}, a source this host does "
                      "not know, not acknowledged{key} — {n} operation(s) {span}{jobs}")


def new_source_findings(records: list[dict], now: datetime, is_known,
                        exemptions: list[str] | None = None,
                        describe=None, acks: list[dict] | None = None) -> list[Finding]:
    """MEDIUM per source whose first operation is less than NEW_SOURCE_DAYS
    old and which ``is_known(address)`` does not trust; HIGH when it also set
    the console's fail2ban exemption to itself, which is what a stolen key
    would do first (2026-12-05). ``exemptions``: the addresses fail2ban
    already ignores, listed in the detail. Pure."""
    first: dict[str, datetime] = {}
    ops: dict[str, list[dict]] = {}
    acked: dict[str, datetime | None] = {}
    for r in records:
        c, t = r.get("client"), _t(r)
        if not c or t is None or r.get("kind") in _NOT_REMOTE:
            continue
        if c not in acked:
            acked[c] = acked_until(c, acks or [])
        if acked[c] is not None and t <= acked[c]:
            continue                      # #467: acknowledged as yours
        if c not in first or t < first[c]:
            first[c] = t
        ops.setdefault(c, []).append(r)
    out = []
    for c, t0 in sorted(first.items(), key=lambda kv: kv[1]):
        if is_known(c):
            continue
        if now - t0 > timedelta(days=NEW_SOURCE_DAYS):
            # #379: no longer new, but still not known — its sensitive
            # operations of the notice window stay at medium
            recent = [r for r in ops[c] if (r.get("kind") or "config.set") in SENSITIVE
                      and (t := _t(r)) is not None and now - t <= timedelta(days=NOTICE_DAYS)]
            # #467: a host-changing operation stays (medium) until acknowledged,
            # however old; a source that only rebuilt reports falls away.
            unacked = not recent
            if unacked:
                recent = sorted((r for r in ops[c]
                                 if (r.get("kind") or "config.set") in SENSITIVE),
                                key=lambda r: _t(r) or t0)[-5:]
            if recent:
                kinds = list(dict.fromkeys(r.get("kind") or "config.set" for r in recent))
                keys = sorted({r["key"] for r in recent if r.get("key")})
                args = {"kinds": ", ".join(kinds), "src": c,
                        "host": describe(c) if describe else "",
                        "key": f" (key {', '.join(keys)})" if keys else "",
                        "n": str(len(recent)), "span": _span(recent), "jobs": _jobs(recent)}
                msg = UNACKED_SOURCE_MSG if unacked else UNKNOWN_SOURCE_MSG
                window = (f"host-changing operation(s) older than {NOTICE_DAYS} days, the "
                          f"last {len(recent)} shown," if unacked else
                          f"{len(recent)} operation(s) in the last {NOTICE_DAYS} days")
                out.append(Finding(
                    service="kevward", kind=FindingKind.CONFIG, severity=Severity.MEDIUM,
                    title=msg.format(**args),
                    ident=f"gate-source:unknown:{c}",
                    title_msg=msg, title_args=args,
                    detail=(f"{window} from {c} (first seen "
                            f"{t0.isoformat(timespec='seconds')}), which is in "
                            "neither fail2ban's ignoreip, kevward's firewall allowlist nor "
                            "[ssh_gate] known_sources. If it was you once (a hotel or public "
                            f"Wi-Fi), run `sudo kevward ssh-gate ack {c}`: shown again only if "
                            "it operates again. If it is your console's usual address, "
                            f"`sudo kevward setup --known-source {c}`. If not you, revoke the "
                            "console's operate key.")))
            continue
        recs = ops[c]
        kinds = []
        for r in recs:
            k = r.get("kind") or "config.set"
            if k not in kinds:
                kinds.append(k)
        keys = sorted({r["key"] for r in recs if r.get("key")})
        key = f" (key {', '.join(keys)})" if keys else ""
        selfx = _self_exempted(recs, c)
        others = [a for a in (exemptions or []) if a != c and not a.startswith(("127.", "::1"))]
        msg = NEW_SOURCE_SELF_MSG if selfx else NEW_SOURCE_MSG
        args = {"kinds": ", ".join(kinds), "src": c, "host": describe(c) if describe else "",
                "key": key, "n": str(len(recs)), "span": _span(recs), "jobs": _jobs(recs)}
        out.append(Finding(
            service="kevward", kind=FindingKind.CONFIG,
            severity=Severity.HIGH if selfx else Severity.MEDIUM,
            title=msg.format(**args), title_msg=msg, title_args=args,
            ident=f"gate-source:new:{c}",
            detail=(f"First operation from {c} at {t0.isoformat(timespec='seconds')}; "
                    f"{len(recs)} operation(s) since. This address is not in fail2ban's "
                    "ignoreip (apart from the console's own exemption slot), kevward's "
                    "firewall allowlist or [ssh_gate] known_sources, and had not been "
                    "used before. "
                    + ("It set the console's fail2ban exemption to its own address, which "
                       "is also what someone with a stolen key would do first. "
                       if selfx else "")
                    + (f"fail2ban already ignores: {', '.join(others)}. " if others else "")
                    + f"If it was you once (another network), `sudo kevward ssh-gate ack {c}`; "
                    f"if it is an address you always use, `sudo kevward setup --known-source "
                    f"{c}`. Until then it stays (medium after {NEW_SOURCE_DAYS} days). If not "
                    "you, revoke the console's operate key.")))
    return out


def host_new_source_findings(cfg, changes_file: Path, now: datetime | None = None,
                             *, f2b=_READ, fw_allow=_READ) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    from .exempt import SLOT_CONF_NAME

    records = all_changes(changes_file)
    # The console's own exemption slot is not a reason to trust an address:
    # the console sets it to the caller, so a new source would whitelist
    # itself and silence this very finding (2026-12-05).
    f2b = fail2ban_ignoreip(exclude=(SLOT_CONF_NAME,)) if f2b is _READ else f2b
    fw_allow = firewall_allow(cfg) if fw_allow is _READ else fw_allow

    def known(addr: str) -> bool:
        return (matches(addr, cfg.ssh_gate.known_sources) or matches(addr, f2b or [])
                or matches(addr, fw_allow or []))
    cache: dict[str, str] = {}

    def describe(addr: str) -> str:
        if addr not in cache:
            cache[addr] = describe_source(addr, asn=bool(getattr(cfg.ssh_gate, "lookup_asn",
                                                                  False)))
        return cache[addr]
    return new_source_findings(records, now, known, exemptions=f2b, describe=describe,
                               acks=read_acks())
