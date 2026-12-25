# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Findings no single check can make on its own (#458).

1. **KEV under attack** — a service with an unfixed CISA KEV CVE (applicability
   ``applicable`` or ``possible``) that is being attacked right now: fail2ban
   has addresses banned in that service's jail (for sshd also: failed logins in
   the last 24 h). "The exact thing you have not patched is being hit." The
   attacking addresses are named; fail2ban's bans already feed `kevward
   firewall apply`.
2. **Attacker reached back** — an established outbound connection from this
   host to an address that attacked it (banned by fail2ban, in its ban
   history, or with failed SSH logins). Outbound to an attacker is what a
   foothold looks like (a reverse shell or a beacon).

Both read only data the report already gathered. Pure functions; the firewall
allowlist (kevward's own floor plus ``[firewall] allow``) always wins.
"""

from __future__ import annotations

from .model import Finding, FindingKind, Severity

#: area → (fail2ban jails, KEV vendor/product terms). The terms use
#: trends.term_matches ("vendor:product" pins both sides).
AREAS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "sshd": (("sshd",), ("openbsd:openssh", "openssh")),
    "nginx": (("nginx-botsearch", "nginx-http-auth", "nginx-limit-req", "nginx-bad-request"),
              ("f5:nginx", "nginx:nginx")),
    "apache": (("apache-auth", "apache-badbots", "apache-noscript", "apache-overflows",
                "apache-nohome", "apache-botsearch", "apache-shellshock"),
               ("apache:http server", "apache:http_server")),
    "php": (("php-url-fopen",), ("php:php",)),
    "postfix": (("postfix", "postfix-sasl", "postfix-rbl"), ("postfix:postfix",)),
    "dovecot": (("dovecot",), ("dovecot:dovecot",)),
    "exim": (("exim", "exim-spam"), ("exim:exim",)),
}
UNFIXED = ("applicable", "possible")
#: sshd failures in 24 h that count as "under attack" without a live ban.
SSH_FAILURES_24H = 20


def _f(sev, title, detail, ident, cves=None):
    return Finding(service="correlation", kind=FindingKind.CONFIG, severity=sev, title=title,
                   detail=detail, ident=ident, cves=list(cves or []))


def kev_under_attack(matches: list[dict], f2b: dict | None, logwatch: dict | None,
                     allow=None) -> list[Finding]:
    """One finding per attacked area that has unfixed KEV CVEs. Pure."""
    from .integrations.trends import term_matches

    f2b = f2b or {}
    live = f2b.get("live_by_jail") or {}
    out = []
    for area, (jails, terms) in AREAS.items():
        cves = [m for m in matches or []
                if m.get("applicability") in UNFIXED
                and any(term_matches(t, m.get("vendor", ""), m.get("product", ""))
                        for t in terms)]
        if not cves:
            continue
        ips = sorted({ip for j in jails for ip in (live.get(j) or [])
                      if not (allow and allow.allows(ip))})
        fails = 0
        if area == "sshd":
            rows = (logwatch or {}).get("ssh_failed_logins_24h") or []
            fails = sum(int(n) for ip, n in rows if not (allow and allow.allows(ip)))
            if not ips and fails >= SSH_FAILURES_24H:
                ips = [ip for ip, _ in rows[:10] if not (allow and allow.allows(ip))]
        if not ips:
            continue
        sure = [m for m in cves if m.get("applicability") == "applicable"]
        sev = Severity.HIGH if sure else Severity.MEDIUM
        ids = sorted({m.get("cve", "") for m in (sure or cves)})
        what = (f"{len(ips)} address(es) banned by fail2ban now" if live and any(
            live.get(j) for j in jails) else f"{fails} failed SSH logins in 24 h")
        out.append(_f(sev,
                      f"{area} is under attack and has unfixed CISA KEV "
                      f"{', '.join(ids[:3])}{' …' if len(ids) > 3 else ''}",
                      f"{what}: {', '.join(ips[:10])}{' …' if len(ips) > 10 else ''}. "
                      f"{'Applicable here' if sure else 'Possibly applicable here'}: "
                      f"{', '.join(ids)}. Patch it first (or apply its mitigation); "
                      "`kevward firewall apply` blocks the addresses fail2ban banned.",
                      f"correlation:kev:{area}", ids))
    return out


def attacker_ips(f2b: dict | None, logwatch: dict | None) -> dict[str, str]:
    """address → why it counts as an attacker. Pure."""
    why: dict[str, str] = {}
    for jail, ips in ((f2b or {}).get("live_by_jail") or {}).items():
        for ip in ips or []:
            why.setdefault(ip, f"banned by fail2ban ({jail}) now")
    for ip, n in (f2b or {}).get("top_offenders") or []:
        why.setdefault(ip, f"banned {n} time(s) in fail2ban's log")
    for ip, n in (logwatch or {}).get("ssh_failed_logins") or []:
        why.setdefault(ip, f"{n} failed SSH login(s)")
    return why


def attacker_outbound(peers: list[tuple], f2b: dict | None, logwatch: dict | None,
                      allow=None) -> list[Finding]:
    """HIGH for each outbound connection to an address that attacked this host.
    ``peers``: [(process, address, port)] of established outbound sockets. Pure."""
    bad = attacker_ips(f2b, logwatch)
    out, seen = [], set()
    for proc, ip, port in peers or []:
        if ip not in bad or (allow and allow.allows(ip)) or (proc, ip, port) in seen:
            continue
        seen.add((proc, ip, port))
        out.append(_f(Severity.HIGH,
                      f"outbound connection to an address that attacked this host: "
                      f"{proc or '?'} -> {ip}:{port}",
                      f"{ip} is {bad[ip]}. A connection from this host back to an attacker "
                      "is what a reverse shell or an implant's beacon looks like: check the "
                      f"process now (ss -tnp | grep {ip}; ls -l /proc/<pid>/exe).",
                      f"correlation:outbound:{ip}"))
    return out
