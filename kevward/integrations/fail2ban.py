# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Collect banned-IP telemetry from fail2ban.

Prefers `fail2ban-client` (authoritative current state); falls back to parsing
the fail2ban log for a historical view of bans over time.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from ..util import have, is_root, run

_BAN_LINE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*?\bBan\b\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)"  # noqa: E501
)


def _jails() -> list[str]:
    res = run(["fail2ban-client", "status"], timeout=20)
    if not res.ok:
        return []
    m = re.search(r"Jail list:\s*(.+)", res.out)
    if not m:
        return []
    return [j.strip() for j in m.group(1).split(",") if j.strip()]


def parse_jail_status(text: str) -> dict:
    """``fail2ban-client status <jail>`` → counters, banned IPs and where the
    filter reads from (#336). Missing numbers are None. Pure."""
    def num(label: str) -> int | None:
        m = re.search(rf"{label}:\s*(\d+)", text)
        return int(m.group(1)) if m else None

    m = re.search(r"Banned IP list:\s*(.*)", text)
    if re.search(r"Journal matches:", text):
        source = "journal"
    elif re.search(r"File list:", text):
        source = "file"
    else:
        source = None
    return {"currently_failed": num("Currently failed"), "total_failed": num("Total failed"),
            "currently_banned": num("Currently banned"), "total_banned": num("Total banned"),
            "banned": m.group(1).split() if m else [], "source": source}


def jails_status() -> dict[str, dict]:
    """{jail: parse_jail_status(...)}. Needs fail2ban-client + root."""
    out: dict[str, dict] = {}
    if not (have("fail2ban-client") and is_root()):
        return out
    for jail in _jails():
        res = run(["fail2ban-client", "status", jail], timeout=20)
        if res.ok:
            out[jail] = parse_jail_status(res.out)
    return out


def jail_settings(jail: str = "sshd") -> dict:
    """bantime / findtime / maxretry of a jail (seconds / count), {} without
    fail2ban-client + root. Shows why "banned now: 0" (a 10-minute bantime)."""
    out: dict = {}
    if not (have("fail2ban-client") and is_root()):
        return out
    for key in ("bantime", "findtime", "maxretry"):
        r = run(["fail2ban-client", "get", jail, key], timeout=10)
        v = (r.out or "").strip().splitlines()[-1:] if r.ok else []
        if v and v[0].strip().lstrip("-").isdigit():
            out[key] = int(v[0].strip())
    return out


def _client_list(text: str) -> list[str]:
    """``fail2ban-client get <jail> logpath|journalmatch`` → the listed items
    (lines like ``|- /var/log/auth.log`` / ``- _SYSTEMD_UNIT=sshd.service``)."""
    out = []
    for ln in (text or "").splitlines():
        m = re.match(r"\s*[|`]-\s*(.+?)\s*$", ln)
        if m:
            out.append(m.group(1))
    return out


def jail_sources(jail: str = "sshd") -> dict:
    """What a jail reads (#375): {"logpath": [...], "journalmatch": [...]};
    {} without fail2ban-client + root."""
    if not (have("fail2ban-client") and is_root()):
        return {}
    out = {}
    for key in ("logpath", "journalmatch"):
        r = run(["fail2ban-client", "get", jail, key], timeout=10)
        if r.ok:
            out[key] = _client_list(r.out)
    return out


def started_at() -> datetime | None:
    """When fail2ban.service last started (local, aware), or None."""
    if not have("systemctl"):
        return None
    r = run(["systemctl", "show", "--timestamp=unix", "-p", "ActiveEnterTimestamp",
             "--value", "fail2ban.service"], timeout=10)
    v = (r.out or "").strip() if r.ok else ""
    if not re.fullmatch(r"@\d+", v):
        return None
    return datetime.fromtimestamp(int(v[1:])).astimezone()


def currently_banned() -> dict[str, list[str]]:
    """{jail: [ip, ...]} of IPs banned right now. Needs fail2ban-client + root."""
    return {j: s["banned"] for j, s in jails_status().items()}


def _log_lines(log_glob: str):
    import gzip
    from glob import glob

    for path in sorted(glob(log_glob)):
        p = Path(path)
        try:
            opener = gzip.open if p.suffix == ".gz" else open
            with opener(p, "rt", errors="ignore") as fh:  # type: ignore[operator]
                yield from fh
        except OSError:
            continue


def summarize_bans(lines, now: datetime) -> dict:
    """Ban events per IP over ``lines`` (fail2ban.log, local time), all of
    them and the last 24 h (#371), with the span the lines cover. Pure."""
    counts: Counter = Counter()
    counts24: Counter = Counter()
    first = last = None
    d1 = now - timedelta(days=1)
    for line in lines:
        m = _BAN_LINE.search(line)
        if not m:
            continue
        ip = m.group("ip")
        counts[ip] += 1
        try:
            ts = datetime.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        first = ts if first is None or ts < first else first
        last = ts if last is None or ts > last else last
        if ts >= d1:
            counts24[ip] += 1
    return {"counts": counts, "counts_24h": counts24, "first": first, "last": last}


def historical_bans(log_glob: str = "/var/log/fail2ban.log*") -> Counter:
    """Count Ban events per IP across (possibly rotated) fail2ban logs."""
    return summarize_bans(_log_lines(log_glob), datetime.now())["counts"]


def ban_history(log_glob: str = "/var/log/fail2ban.log*") -> dict:
    return summarize_bans(_log_lines(log_glob), datetime.now())


def collect() -> dict:
    """Aggregate fail2ban telemetry for the report layer."""
    status = jails_status()
    live = {j: s["banned"] for j, s in status.items()}
    bh = ban_history()
    hist = bh["counts"]
    live_total = sum(len(v) for v in live.values())
    sshd = status.get("sshd")
    if sshd is not None:                    # #375: what it reads, since when
        st = started_at()
        sshd = {**sshd, **jail_sources("sshd"),
                "started_at": st.isoformat(timespec="seconds") if st else None}
    return {
        "available": have("fail2ban-client"),
        # The sshd jail's own counters (#336): "0 banned now" with failures
        # counted is a working jail facing slow, spread-out attempts.
        "sshd": None if sshd is None else {**{k: v for k, v in sshd.items() if k != "banned"},
                                           **jail_settings("sshd")},
        "live_by_jail": live,
        "live_total": live_total,
        "top_offenders": hist.most_common(50),
        # The last 24 h (#371): top_offenders covers every rotated fail2ban.log.
        "top_offenders_24h": bh["counts_24h"].most_common(50),
        "ban_events_24h": sum(bh["counts_24h"].values()),
        "history_start": bh["first"].isoformat(timespec="seconds") if bh["first"] else None,
        "history_end": bh["last"].isoformat(timespec="seconds") if bh["last"] else None,
        "unique_ips": len(hist),
        "total_ban_events": sum(hist.values()),
    }


#: sshd failures in 24 h that a working jail would have counted (#336). Below
#: this, a recently restarted fail2ban may simply not have seen them yet.
JAIL_SILENT_MIN_FAILURES = 20


#: below this share of sshd's failures the jail is not reading sshd's log (#375)
JAIL_COVERAGE_MIN = 0.10
#: sshd failures since fail2ban started needed before judging the share (#375)
JAIL_COVERAGE_MIN_FAILURES = 50


def _reads(sshd: dict) -> str:
    jm, lp = sshd.get("journalmatch") or [], sshd.get("logpath") or []
    if jm:
        return "the systemd journal (" + "; ".join(jm) + ")"
    if lp:
        return "log file(s) " + ", ".join(lp)
    return {"journal": "the systemd journal", "file": "a log file"}.get(
        sshd.get("source") or "", "its configured source")


def _unit_hint(sshd: dict, unit_exists=None) -> str:
    """Ubuntu/Debian name the unit ssh.service: a journalmatch on sshd.service
    then matches nothing."""
    exists = unit_exists or (lambda u: Path("/lib/systemd/system", u).exists()
                             or Path("/usr/lib/systemd/system", u).exists())
    jm = " ".join(sshd.get("journalmatch") or [])
    if "sshd.service" in jm and exists("ssh.service") and not exists("sshd.service"):
        return (" Its journalmatch names sshd.service, but this host's unit is "
                "ssh.service (Ubuntu/Debian): set the jail's journalmatch to "
                "_SYSTEMD_UNIT=ssh.service + _COMM=sshd, or backend = auto with "
                "logpath = %(sshd_log)s.")
    return ""


def jail_findings(sshd: dict | None, ssh_attempts_24h: int | None,
                  since_start: int | None = None, unit_exists=None) -> list:
    """fail2ban's sshd jail is not reading sshd's log. Pure.

    #375: since fail2ban started, the jail's 'Total failed' is under 10 % of the
    sshd failures kevward counted in the same window → MEDIUM. Without that
    window (#336): the jail counts nothing although sshd failed ≥ 20 times in
    24 h → LOW. "0 currently banned" on its own is normal and gives nothing."""
    from ..model import Finding, FindingKind, Severity

    if not sshd or sshd.get("total_failed") is None:
        return []
    got = int(sshd["total_failed"])
    if since_start is not None and sshd.get("started_at"):
        if since_start < JAIL_COVERAGE_MIN_FAILURES or got >= JAIL_COVERAGE_MIN * since_start:
            return []
        pct = 100 * got / since_start
        return [Finding(
            "fail2ban", FindingKind.CONFIG, Severity.MEDIUM,
            "fail2ban sshd jail is not matching most sshd failures",
            detail=(f"Since fail2ban started ({sshd['started_at']}), sshd logged "
                    f"{since_start} authentication failures but the jail counted {got} "
                    f"({pct:.1f}%). It reads {_reads(sshd)}. Attackers are not being "
                    "banned: check the jail's backend / logpath / journalmatch "
                    "(fail2ban-client status sshd)." + _unit_hint(sshd, unit_exists)),
        )]
    if not ssh_attempts_24h or got > 0 or ssh_attempts_24h < JAIL_SILENT_MIN_FAILURES:
        return []
    return [Finding(
        "fail2ban", FindingKind.CONFIG, Severity.LOW,
        "fail2ban sshd jail is not counting failures (backend or log path?)",
        detail=(f"{ssh_attempts_24h} sshd failures in the last 24 h, but the jail's "
                f"'Total failed' is 0; it reads {_reads(sshd)}. Check the jail's backend / "
                "logpath (fail2ban-client status sshd). Right after a fail2ban "
                "restart this can be a false alarm." + _unit_hint(sshd, unit_exists)),
    )]


#: below this ban the same sources come straight back (#387)
WEAK_BANTIME_S = 3600
#: above this many failures per findtime the jail lets a lot through (#387)
WEAK_MAXRETRY = 5


def weak_jail_findings(sshd: dict | None) -> list:
    """LOW when the sshd jail is weaker than recommended: bans under an hour,
    or more than 5 failures allowed per findtime. Pure; nothing when the
    settings could not be read."""
    from ..model import Finding, FindingKind, Severity

    if not sshd or sshd.get("bantime") is None:
        return []
    bt, mr, ft = sshd.get("bantime"), sshd.get("maxretry"), sshd.get("findtime")
    weak = []
    if 0 <= int(bt) < WEAK_BANTIME_S:
        weak.append(f"bantime {_span_txt(int(bt))}")
    if mr is not None and int(mr) > WEAK_MAXRETRY:
        weak.append(f"maxretry {mr}")
    if not weak:
        return []
    now = (f"bantime {_span_txt(int(bt))}" if int(bt) >= 0 else "bantime permanent") + \
        (f", findtime {_span_txt(int(ft))}" if ft is not None else "") + \
        (f", maxretry {mr}" if mr is not None else "")
    return [Finding(
        "fail2ban", FindingKind.CONFIG, Severity.LOW,
        f"fail2ban sshd jail weaker than recommended ({', '.join(weak)})",
        detail=(f"Now: {now}. A short ban lets the same sources come straight back and keeps "
                "\"banned now\" near 0. Recommended: bantime >= 1h, maxretry <= 5 (many "
                "use bantime = 1h, findtime = 1d, maxretry = 3, or bantime.increment = true). "
                "Set them in /etc/fail2ban/jail.local under [sshd], then "
                "`sudo systemctl reload fail2ban`."))]


def _span_txt(sec: int) -> str:
    for unit, n in (("d", 86400), ("h", 3600), ("min", 60)):
        if sec and sec % n == 0:
            return f"{sec // n} {unit}"
    return f"{sec} s"

