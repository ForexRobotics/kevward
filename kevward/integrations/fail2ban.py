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


def jail_findings(sshd: dict | None, ssh_attempts_24h: int | None) -> list:
    """LOW when fail2ban's sshd jail counts nothing although sshd keeps failing
    (#336): its filter is not reading sshd's log (backend or log path). "0
    currently banned" on its own is normal and gives nothing. Pure."""
    from ..model import Finding, FindingKind, Severity

    if not sshd or sshd.get("total_failed") is None or not ssh_attempts_24h:
        return []
    if sshd["total_failed"] > 0 or ssh_attempts_24h < JAIL_SILENT_MIN_FAILURES:
        return []
    where = {"journal": "the systemd journal", "file": "a log file"}.get(
        sshd.get("source") or "", "its configured source")
    return [Finding(
        "fail2ban", FindingKind.CONFIG, Severity.LOW,
        "fail2ban sshd jail is not counting failures (backend or log path?)",
        detail=(f"{ssh_attempts_24h} sshd failures in the last 24 h, but the jail's "
                f"'Total failed' is 0; it reads {where}. Check the jail's backend / "
                "logpath (fail2ban-client status sshd). Right after a fail2ban "
                "restart this can be a false alarm."),
    )]
