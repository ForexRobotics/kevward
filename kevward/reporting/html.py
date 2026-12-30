# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Self-contained HTML report: patch posture + attacker-IP visualization.

No external assets or JS frameworks — a single file you can scp off the box or
serve read-only. Renders in both light and dark.
"""

from __future__ import annotations

import html
import re
from dataclasses import replace
from datetime import datetime

from .. import __version__ as _KW_VERSION
from ..engine import RunResult
from ..util import format_pkgs
from .i18n import FONT_FALLBACK, Translator, normalize, translator
from .logo import LOGO_PNG_B64

_EN = translator("en")

_SEV_COLOR = {
    "critical": "#b4232a",
    "high": "#c0582b",
    "medium": "#b8860b",
    "low": "#2f6f4f",
    "info": "#50607a",
}


def _esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _ssh_window(lw: dict, t: Translator = _EN, prev: dict | None = None) -> tuple[str, str]:
    """Label the sshd failure totals with the period they cover, and add the
    last-24h / 7-day slice, so an all-time total from rotated logs is not read
    as a current attack. Returns (suffix for the totals line, recent line)."""
    start, end = lw.get("ssh_window_start"), lw.get("ssh_window_end")
    if not lw.get("ssh_total_attempts") or not start:
        return "", ""
    span = f"{_esc(str(start)[:10])} → {_esc(str(end or start)[:10])}"
    suffix = (
        f" <span style='font-size:12px'>{t('(all rotated auth logs, {span})', span=span)}</span>"
    )
    n24 = int(lw.get("ssh_attempts_24h") or 0)
    n7 = int(lw.get("ssh_attempts_7d") or 0)
    s24 = int(lw.get("ssh_sources_24h") or 0)
    before = (prev or {}).get("ssh_failed_24h")
    vs = ""
    if isinstance(before, int):
        from .data import change_pct
        pct = change_pct(n24, before)
        change = f"{pct:+d}%" if pct is not None else "—"
        at = _utc_minute((prev or {}).get("generated_at"))
        # which report is the base (#376): not always this morning's
        hours = (prev or {}).get("hours")
        odd = isinstance(hours, (int, float)) and not 23 <= hours <= 25
        vs = " " + (t("(report {h} h earlier, at {at}: {before}, {change})",
                      h=f"{hours:g}", at=at, before=f"{before:,}", change=change)
                    if at and odd else
                    t("(previous report at {at}: {before}, {change})",
                      at=at, before=f"{before:,}", change=change) if at else
                    t("(previous report: {before}, {change})", before=f"{before:,}",
                      change=change))
    # The comparison belongs to the 24 h figure, not the 7 d one (#245).
    recent = (
        "<p class='muted' style='margin-top:-6px'>"
        + t("last 24h: <b>{n24}</b> attempts from <b>{s24}</b> sources{vs} · "
            "last 7d: <b>{n7}</b>", n24=f"{n24:,}", s24=s24, n7=f"{n7:,}", vs=vs)
        + "</p>"
    )
    return suffix, recent


def _utc_minute(v) -> str:
    """'2026-12-07 22:06 UTC' from an ISO time, '' when it is not one."""
    from datetime import datetime, timezone

    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return ""
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _bar(label: str, value: int, maximum: int, color: str) -> str:
    pct = 0 if maximum == 0 else round(100 * value / maximum)
    return (
        f'<div class="row"><span class="lbl" title="{_esc(label)}">{_esc(label)}</span>'
        f'<span class="track"><span class="fill" style="width:{pct}%;'
        f'background:{color}"></span></span>'
        f'<span class="val">{value}</span></div>'
    )



def _fw_window(since, generated_at: str, t: Translator = _EN) -> str:
    """'since 2026-11-11 22:00 UTC, 9.3 h' for the drop counters' window, so
    hosts can be compared; falls back to the old wording when unknown."""
    import datetime as _dt
    try:
        start = _dt.datetime.fromtimestamp(int(since), tz=_dt.timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return t("since last ruleset load")
    label = t("since {start} UTC", start=f"{start:%Y-%m-%d %H:%M}")
    try:
        now = _dt.datetime.fromisoformat(generated_at)
        hours = (now - start).total_seconds() / 3600
    except (TypeError, ValueError):
        return label
    if hours < 0:
        return label
    span = (t("{n} h", n=f"{hours:.1f}") if hours < 48
            else t("{n} days", n=f"{hours / 24:.1f}"))
    return t("{label}, {span}", label=label, span=span)

def _fw_hours(since, generated_at: str) -> float | None:
    """Hours the drop counters cover; None when unknown."""
    import datetime as _dt
    try:
        start = _dt.datetime.fromtimestamp(int(since), tz=_dt.timezone.utc)
        hours = (_dt.datetime.fromisoformat(generated_at) - start).total_seconds() / 3600
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    return hours if hours > 0 else None


_MAX_OLD = 12

# Kept byte-for-byte as before (#180): it is also the catalog key.
_AUDIT_INTRO = (
    "Read-only scan for a post-intrusion\n    foothold — reverse SSH / tunnels, "
    "reverse-shell or bind-backdoor sockets, and\n    persistence (ld.so.preload, "
    "cron, systemd units, rc, authorized_keys). These\n    flag <em>possible</em> "
    "indicators to review, not confirmed compromise; run as\n    root for full "
    "visibility."
)


def _old_packages(f, t: Translator = _EN) -> str:
    """``still old: php8.3 8.3.36-1+…`` and how many siblings are already
    upgraded, for apt findings (#174). "" when the finding has no versions."""
    vers = getattr(f, "package_versions", None) or {}
    if not vers:
        return ""
    pkgs = getattr(f, "packages", None) or list(vers)
    shown = [p for p in pkgs if p in vers] or list(vers)
    items = [f"{p} {vers[p]}" for p in shown[:_MAX_OLD]]
    if len(shown) > _MAX_OLD:
        items.append(t("+{n} more", n=len(shown) - _MAX_OLD))
    text = t("still old: {items}", items=", ".join(items))
    done = getattr(f, "updated_packages", None) or []
    if done:
        src = getattr(f, "source_package", None)
        n, plural = len(done), ("s" if len(done) != 1 else "")
        if src and f.fixed_version:
            msg = t("{n} other {src} package{s} already at {version}",
                    n=n, src=src, s=plural, version=f.fixed_version)
        elif src:
            msg = t("{n} other {src} package{s} already upgraded", n=n, src=src, s=plural)
        elif f.fixed_version:
            msg = t("{n} other package{s} already at {version}",
                    n=n, s=plural, version=f.fixed_version)
        else:
            msg = t("{n} other package{s} already upgraded", n=n, s=plural)
        text += (f" · {msg}"
                 f" ({', '.join(done[:_MAX_OLD])}{', …' if len(done) > _MAX_OLD else ''})")
    return _esc(text)


_MAX_CVES = 3


def _title(f, t: Translator = _EN) -> str:
    """A finding's title, translated when it carries a template (#393)."""
    msg = getattr(f, "title_msg", None)
    if msg:
        try:
            return t(msg, **(getattr(f, "title_args", None) or {}))
        except (KeyError, IndexError, ValueError):
            pass
    return f.title


def _finding_extra(f, t: Translator = _EN) -> str:
    """Package list for grouped apt findings and a link to the advisories
    (#143); which packages are still old and which already upgraded (#174)."""
    bits = []
    pkgs = getattr(f, "packages", None) or []
    old = _old_packages(f, t)
    if old:
        bits.append(old)
    elif len(pkgs) > 1:
        bits.append(_esc(", ".join(pkgs)))
    url = getattr(f, "url", None)
    adv = getattr(f, "advisory", None)
    if url and url.startswith("https://") and adv and adv != "none":
        # the notice itself with its CVEs (#390)
        cves = list(getattr(f, "cves", None) or [])
        label = adv + (" · " + ", ".join(cves[:_MAX_CVES]) if cves else "")
        if len(cves) > _MAX_CVES:
            label += f" (+{len(cves) - _MAX_CVES})"
        bits.append(f"<a href='{_esc(url)}' rel='noopener'>{_esc(label)}</a>")
        # how it is reached and how Ubuntu rates it (#393)
        vec = [t(v) for v in (getattr(f, "attack_vectors", None) or [])]
        if vec:
            bits.append(_esc(" / ".join(vec)))
        if getattr(f, "priority", None):
            bits.append(_esc(t("Ubuntu priority {p}", p=t(f.priority))))
    elif getattr(f, "cves", None) and not adv:
        # #462: a non-Ubuntu build (Surý): its CVEs come from the package changelog
        cves = list(f.cves)
        bits.append(_esc(t("CVEs from the package changelog: {cves}",
                           cves=", ".join(cves[:_MAX_CVES])
                           + (f" (+{len(cves) - _MAX_CVES})" if len(cves) > _MAX_CVES else ""))))
        rel = getattr(f, "related_advisory", None)
        if rel:
            bits.append(t("related Ubuntu notice (for Ubuntu's own build): {link}",
                          link=f"<a href='https://ubuntu.com/security/notices/{_esc(rel)}' "
                               f"rel='noopener'>{_esc(rel)}</a>"))
    elif adv == "none":
        # #431: Ubuntu has no notice for this version yet; say why it is high
        pocket = (getattr(f, "origin", None) or "").rsplit("/", 1)[-1] or "-security"
        bits.append(_esc(t("no USN published yet; security update from {pocket}",
                           pocket=pocket)))
        if url and url.startswith("https://"):
            bits.append(f"<a href='{_esc(url)}' rel='noopener'>{t('advisories')}</a>")
    elif url and url.startswith("https://"):
        bits.append(f"<a href='{_esc(url)}' rel='noopener'>{t('advisories')}</a>")
    if not bits:
        return ""
    return "<br><span class='muted'>" + " · ".join(bits) + "</span>"


def _change_badge(f, t: Translator = _EN) -> str:
    """What changed since the previous report (#325), after the title."""
    change = getattr(f, "change", None)
    if change == "new_check":
        text = t("new check ({version})", version=_esc(_KW_VERSION))
    elif change == "new":
        text = t("new")
    elif change == "escalated":
        was = getattr(f, "previous_kind", None)
        now = f.kind if isinstance(f.kind, str) else f.kind.value
        if was and was != now:
            text = t("escalated: {was} → {now}", was=_esc(t(was)), now=_esc(t(now)))
        else:
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            text = t("escalated: {was} → {now}",
                     was=_esc(t(getattr(f, "previous_severity", None) or "")),
                     now=_esc(t(sev)))
    else:
        return ""
    return f" <span class='chg chg-{_esc(change)}' data-change='{_esc(change)}'>{text}</span>"


def _span(sec: int, t: Translator) -> str:
    if sec % 86400 == 0:
        return t("{n} d", n=sec // 86400)
    if sec % 3600 == 0:
        return t("{n} h", n=sec // 3600)
    if sec % 60 == 0:
        return t("{n} min", n=sec // 60)
    return t("{n} s", n=sec)


def _jail_settings(sshd: dict, t: Translator = _EN) -> str:
    """'ban 10 min · 5 failures in 10 min' from bantime / findtime / maxretry."""
    bt = sshd.get("bantime")
    ban = t("ban permanent") if bt is not None and bt < 0 else \
        t("ban {span}", span=_span(int(bt), t))
    out = ban
    if sshd.get("maxretry") is not None and sshd.get("findtime") is not None:
        out += " · " + t("{n} failures in {span}", n=sshd["maxretry"],
                         span=_span(int(sshd["findtime"]), t))
    return out


def _jail_line(f2b: dict, lw: dict, t: Translator = _EN) -> str:
    """fail2ban's sshd jail counters and how spread the attempts are (#336), so
    "0 banned now" does not read as a broken fail2ban."""
    sshd = (f2b or {}).get("sshd") or {}
    if sshd.get("total_failed") is None:
        return ""
    started = (sshd.get("started_at") or "").replace("T", " ")[:16]
    if started:     # #467: the counters reset when fail2ban restarts; say when that was
        line = t("fail2ban sshd jail — total failed <b>{failed}</b> · total banned "
                 "<b>{banned}</b> (fail2ban's counters since it started {when})",
                 failed=sshd.get("total_failed", 0), banned=sshd.get("total_banned") or 0,
                 when=_esc(started))
    else:
        line = t("fail2ban sshd jail — total failed <b>{failed}</b> · total banned "
                 "<b>{banned}</b> (since fail2ban started)",
                 failed=sshd.get("total_failed", 0), banned=sshd.get("total_banned") or 0)
    if sshd.get("bantime") is not None:          # #371
        line += " · " + _jail_settings(sshd, t)
        if not (f2b or {}).get("live_total") and (sshd.get("total_banned") or 0) > 0:
            line += " — " + t("banned now is 0 because short bans have already expired")
    n24, s24 = (lw or {}).get("ssh_attempts_24h"), (lw or {}).get("ssh_sources_24h")
    if n24 and s24:
        line += t(" · last 24 h: <b>{n}</b> attempts from <b>{s}</b> sources "
                  "(≈{per} per source)", n=n24, s=s24, per=f"{n24 / s24:.1f}")
    return f"<p class='muted' style='font-size:12px'>{line}</p>"


def _changes_line(result, t: Translator = _EN) -> str:
    """Header line: counts since the previous report (#325)."""
    ch = getattr(result, "changes", None)
    if not ch:
        return ""
    line = t("since the previous report ({version}): {new_check} new check(s) · "
             "{new} new · {escalated} escalated · {resolved} resolved",
             version=_esc(ch.get("previous_kevward_version") or "?"),
             new_check=ch.get("new_check", 0), new=ch.get("new", 0),
             escalated=ch.get("escalated", 0), resolved=ch.get("resolved", 0))
    by = [it for it in ch.get("resolved_items") or [] if it.get("by")]
    if by:                  # #467: what took them away
        src = {"apt": t("apt by hand"), "unattended-upgrades": "unattended-upgrades"}
        parts = [t("{title} (installed: {source}, {when})", title=_esc(it["title"][:80]),
                   source=_esc(src.get(it["by"]["source"], "kevward")),
                   when=_esc(str(it["by"].get("at") or "?").replace("T", " ")[:16]))
                 for it in by[:3]]
        line += " · " + t("resolved by updates: {items}", items="; ".join(parts))
        if len(by) > 3:
            line += t(" (+{n})", n=len(by) - 3)
    if ch.get("rekeyed"):   # #404
        from .. import __version__

        line += " · " + t("{n} re-keyed after upgrade {old} → {new}", n=ch["rekeyed"],
                          old=_esc(ch.get("previous_kevward_version") or "?"),
                          new=_esc(__version__))
    return line


_PKG_KINDS = ("security_update", "minor_upgrade")


def _refs(f) -> list[str]:
    pkgs = getattr(f, "packages", None) or []
    return list(pkgs) if pkgs else ([f.ref] if f.ref else [])


def _pkg_keys(f) -> list[tuple]:
    """(package, new version) for each package a package-change finding covers."""
    kind = f.kind if isinstance(f.kind, str) else f.kind.value
    if kind not in _PKG_KINDS:
        return []
    return [(p, f.fixed_version) for p in _refs(f)]


def _service_pkg_keys(result: RunResult) -> set:
    """Package changes reported by a service plugin (anything but "apt"):
    (package, new version) and, #390, ("src:<source>", new version) — so an
    apt row for another binary of the same source and candidate (nginx-common
    next to the nginx plugin's nginx) counts as the same update."""
    keys = set()
    for svc in result.services:
        if not svc.present or svc.service == "apt":
            continue
        for f in svc.findings:
            pk = _pkg_keys(f)
            keys.update(pk)
            if pk and getattr(f, "source_package", None):
                keys.add((f"src:{f.source_package}", f.fixed_version))
    return keys


def _without_owned(f, owned: set):
    """An apt finding minus the packages a service plugin already lists.

    None when nothing is left. A grouped finding (#143) that loses only some
    packages keeps the rest, with its "(N packages)" count corrected."""
    keys = _pkg_keys(f)
    if not keys:
        return f
    src = getattr(f, "source_package", None)
    if src and (f"src:{src}", f.fixed_version) in owned:
        return None          # same source, same candidate: the service row has it (#390)
    left = [p for p, v in keys if (p, v) not in owned]
    if not left:
        return None
    if len(left) == len(keys) or not getattr(f, "packages", None):
        return f
    n = len(left)
    title = re.sub(r"\(\d+ packages\)", f"({n} package{'s' if n != 1 else ''})", f.title)
    return replace(f, packages=left, ref=left[0], title=title)


def _rules_note(result: RunResult, t: Translator = _EN) -> str:
    """Rules loaded for the audit exceptions (#186), so "none loaded" shows."""
    rules = getattr(result, "audit_rules", None) or {}
    if not rules:
        return ""
    return ("<p class='muted' style='font-size:12px'>"
            + t("rules loaded: allowed_outbound {o} · allowed_forced_commands {f}",
                o=rules.get("allowed_outbound", 0), f=rules.get("allowed_forced_commands", 0))
            + "</p>")


def _allowed_note(result: RunResult, t: Translator = _EN) -> str:
    """One line for outbound connections silenced by [audit] allowed_outbound."""
    from ..audit import allowed_summary
    hits = getattr(result, "audit_allowed_outbound", None)
    line = allowed_summary(hits, getattr(result, "audit_allowed_running", None), t,
                           getattr(result, "audit_allowed_idle_detail", None))
    if not line:
        return ""
    msg = ("{line} — matched <code>[audit] allowed_outbound</code>" if sum(hits.values())
           else "{line} — configured in <code>[audit] allowed_outbound</code>")
    return f"<p class='muted' style='font-size:12px'>{t(msg, line=_esc(line))}</p>"


def _forced_note(result: RunResult, t: Translator = _EN) -> str:
    """Same for forced-command keys silenced by allowed_forced_commands (#224)."""
    from ..audit import forced_summary
    hits = getattr(result, "audit_allowed_forced", None)
    line = forced_summary(hits)
    if not line:
        return ""
    msg = ("{line} — matched <code>[audit] allowed_forced_commands</code>"
           if sum(hits.values())
           else "{line} — configured in <code>[audit] allowed_forced_commands</code>")
    return f"<p class='muted' style='font-size:12px'>{t(msg, line=_esc(line))}</p>"


SEVERITIES = ("critical", "high", "medium", "low", "info")


def severity_counts(result: RunResult) -> tuple[dict[str, int], int]:
    """The header chips' numbers: findings per severity after hiding apt rows
    already listed under their service plugin, plus audit indicators. Returns
    (counts with every severity, apt rows hidden). Pure; shared with
    report.json and the count meta tags (#211) so they always agree."""
    counts = dict.fromkeys(SEVERITIES, 0)
    owned = _service_pkg_keys(result)
    hidden = 0
    for svc in result.services:
        if not svc.present:
            continue
        for f in svc.findings:
            if svc.service == "apt" and _without_owned(f, owned) is None:
                hidden += 1
                continue
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            counts[sev] = counts.get(sev, 0) + 1
    for f in (result.audit or []):
        sev = f.severity if isinstance(f.severity, str) else f.severity.value
        counts[sev] = counts.get(sev, 0) + 1
    return counts, hidden


def fw_drop_totals(fw: dict) -> dict[str, int] | None:
    """Packets dropped by the evidence blocklist and the operator CIDR sets."""
    if not fw:
        return None

    def pkts(*sets: str) -> int:
        return sum(int(fw[s][0]) for s in sets if s in fw)

    evidence = pkts("blocklist4", "blocklist6")
    cidr = pkts("blockcidr4", "blockcidr6")
    return {"evidence": evidence, "cidr": cidr, "total": evidence + cidr}


def _pqc_block(result: RunResult, t: Translator = _EN) -> str:
    """PQC Compass (#356): where this host stands and what to do next. The
    detail stays in pqc-compass's own report (ssh-gate pqc.report)."""
    pq = result.pqc
    if not pq:
        return ""
    run = pq.get("run") or {}
    lines = []
    if run.get("ok") is False:
        lines.append("<p class='muted'><b>" + t("The last PQC Compass run failed: {error}",
                                                 error=_esc(run.get("error") or "?"))
                     + "</b></p>")
    if pq.get("unsupported"):
        lines.append("<p class='muted'>" + t(
            "PQC Compass {version} writes a format this kevward does not read "
            "(schema {schema}); update kevward.",
            version=_esc(pq.get("version") or "?"), schema=_esc(pq.get("schema_version")))
            + "</p>")
    lv = pq.get("levels")
    if lv is not None:
        cells = []
        for k in ("L0", "L1", "L2", "L3"):
            n = int(lv.get(k) or 0)
            style = " style='color:var(--bad);font-weight:700'" if k == "L0" and n else ""
            cells.append(f"<span{style}>{k}: <b>{n}</b></span>")
        lines.append("<p>" + " · ".join(cells) + "<span class='muted'> — "
                     + t("PQC Compass {version}, {generated}",
                         version=_esc(pq.get("version") or "?"),
                         generated=_esc((pq.get("generated") or "")[:16].replace("T", " ")))
                     + "</span></p>")
        if lv.get("L0"):
            lines.append("<p class='muted' style='font-size:12px'>" + t(
                "L0: broken by a quantum computer and urgent (exposed long-lived keys)")
                + "</p>")
    for d in pq.get("deadlines") or []:
        extra = (" (" + t("earliest {when}", when=_esc(str(d["earliest"])[:10])) + ")"
                 if d.get("earliest") else "")
        lines.append(f"<p><b>⏰ {_esc(d.get('title') or d.get('id'))}</b>{extra}</p>")
    acts = pq.get("top_actions") or []
    if acts:
        lines.append("<p class='muted'>" + t("Next steps:") + "</p><ol>"
                     + "".join(f"<li>{_esc(a.get('title') or a.get('id'))}</li>" for a in acts)
                     + "</ol>")
    prog = pq.get("progress")
    if prog:
        lines.append("<p class='muted'>" + t(
            "since the previous run: {resolved} resolved · {new} new · {improved} improved",
            resolved=prog.get("resolved", 0), new=prog.get("new", 0),
            improved=prog.get("improved", 0)) + "</p>")
    return f"""
  <section class="card own" data-section="pqc">
    <h2>{t("Post-quantum cryptography (PQC Compass)")}</h2>
    {''.join(lines)}
  </section>"""


def render(result: RunResult, lang: str | None = None) -> str:
    """The report page. ``lang`` (#180) translates the frame (headings,
    labels, summary lines); finding text stays as the plugins wrote it."""
    lang = normalize(lang)
    t = translator(lang)
    att = result.attackers or {}
    f2b = att.get("fail2ban", {})
    lw = att.get("logwatch", {})
    trends = att.get("trends", {})

    # --- findings table ---
    sev_counts, _hidden = severity_counts(result)
    rows = []
    owned = _service_pkg_keys(result)
    hidden_dupes = 0
    for svc in result.services:
        if not svc.present:
            continue
        for f in svc.findings:
            if svc.service == "apt":
                # Same package change already listed under its service plugin
                # (e.g. apache2 under "apache"): show and count it once. A
                # grouped row keeps the packages no service plugin owns.
                trimmed = _without_owned(f, owned)
                if trimmed is None:
                    hidden_dupes += 1
                    continue
                f = trimmed
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            kind = f.kind if isinstance(f.kind, str) else f.kind.value
            rows.append(
                # data-* carry the untranslated keys (#216): scripts read these
                # (or report.json), never the displayed words.
                f"<tr data-severity='{_esc(sev)}' data-service='{_esc(f.service)}' "
                f"data-kind='{_esc(kind)}'>"
                f"<td><span class='pill' style='background:{_SEV_COLOR.get(sev,'#777')}'>"
                f"{_esc(t(sev))}</span></td><td>{_esc(f.service)}</td>"
                f"<td class='kind' title='{_esc(kind)}'>{_esc(t(kind))}"
                # the untranslated key next to the translated word, for grep and
                # for comparing with the English report (#387)
                + (f" <span class='muted' style='font-size:11px'>{_esc(kind)}</span>"
                   if t(kind) != kind else "") + "</td>"
                f"<td>{_esc(_title(f, t))}{_change_badge(f, t)}{_finding_extra(f, t)}</td>"
                f"<td class='cve'>{_esc(f.cve or '')}</td></tr>"
            )

    # --- audit (host compromise indicators) ---
    audit_rows = ""
    for f in (result.audit or []):
        sev = f.severity if isinstance(f.severity, str) else f.severity.value
        audit_rows += (
            f"<tr data-severity='{_esc(sev)}' data-kind='audit'>"
            f"<td><span class='pill' style='background:{_SEV_COLOR.get(sev,'#777')}'>"
            f"{_esc(t(sev))}</span></td><td>{_esc(_title(f, t))}{_change_badge(f, t)}</td>"
            f"<td class='muted'>{_esc(f.detail)}</td></tr>"
        )
    audit_block = ""
    # Shown only when `report --audit` ran: None means audit was not requested.
    if result.audit is not None:
        audit_block = f"""
  <div class="cat cat-ctx">{t("Signs of intrusion")}</div>
  <section class="card ctx">
    <h2>{t("Host compromise indicators (audit)")}</h2>
    <p class="muted" style="font-size:12px">{t(_AUDIT_INTRO)}</p>
    <table><thead><tr><th>{t("Sev")}</th><th>{t("Indicator")}</th><th>{t("Detail")}</th></tr></thead>
    <tbody>{audit_rows or f"<tr><td colspan=3 class='muted'>{t('No compromise indicators found.')}</td></tr>"}</tbody></table>{_allowed_note(result, t)}{_forced_note(result, t)}{_rules_note(result, t)}
  </section>"""

    # Audit indicators are counted in the chips too; say so, or a header of
    # "low: 1" next to an empty Findings table reads as a contradiction.
    n_audit = len(result.audit or [])
    audit_note = (
        "<p class='muted' style='font-size:12px;margin:6px 0 0'>"
        + t("counts include {n} audit indicator{s} (see Host compromise indicators)",
            n=n_audit, s="s" if n_audit != 1 else "")
        + "</p>" if n_audit else ""
    )
    dupe_note = (
        "<p class='muted' style='font-size:12px;margin:0 0 6px'>"
        + t("{n} apt row{s} not repeated: the same package update is listed under its "
            "service (counted once)", n=hidden_dupes, s="s" if hidden_dupes != 1 else "")
        + "</p>" if hidden_dupes else ""
    )
    no_findings = t("No package or config findings (audit indicators are listed "
                    "below)." if n_audit else "No findings.")

    # Summary (#180): the one line to read first, as in the stille-hunter
    # weekly report. Critical/high findings and KEV matches that apply here.
    urgent = sev_counts.get("critical", 0) + sev_counts.get("high", 0)
    kev_here = int((att.get("trends") or {}).get("applicable_count") or 0)
    # Machine-readable copies of the chips (#211): consoles read these instead
    # of scraping the chips' markup.
    count_meta = "\n".join(
        f'<meta name="kevward-count-{k}" content="{v}">'
        for k, v in [*((sev, sev_counts.get(sev, 0)) for sev in SEVERITIES),
                     ("act-now", urgent), ("kev-applicable", kev_here)])
    if urgent or kev_here:
        status_cls = "bad"
        parts = []
        if urgent:
            parts.append(t("{n} critical/high finding{s} to act on",
                           n=urgent, s="s" if urgent != 1 else ""))
        if kev_here:
            parts.append(t("actively-exploited CVEs (CISA KEV) that apply to this host: {n}",
                           n=kev_here))
        status_line = t("; ").join(parts) + t(".")
    else:
        status_cls = "ok"
        status_line = t("No critical or high findings, and no actively-exploited CVE "
                        "applies to this host.")
    kpi_chip = (
        f"<span class='chip act {status_cls}'>"
        + t("to act on (critical/high): <b>{n}</b>", n=urgent)
        + "</span>"
    )

    def chip(sev: str) -> str:
        return (
            f"<span class='chip' style='border-color:{_SEV_COLOR[sev]};"
            f"color:{_SEV_COLOR[sev]}'>{t(sev)}: "
            f"<b>{sev_counts.get(sev,0)}</b></span>"
        )

    # --- attacker bars ---
    offenders = f2b.get("top_offenders") or []
    ssh = lw.get("ssh_failed_logins") or []

    def _bars(rows, color: str, empty: str) -> str:
        top = max((c for _, c in rows), default=0)
        return "".join(_bar(ip, c, top, color) for ip, c in rows[:20]) or \
            f"<p class='muted'>{empty}</p>"

    def _all_time(rows, color: str, start, end, empty: str) -> str:
        """The all-logs list, folded: it spans weeks and barely changes (#371)."""
        if not rows:
            return ""
        span = (f"{_esc(str(start)[:10])} → {_esc(str(end or start)[:10])}"
                if start else "")
        return ("<details><summary class='muted' style='font-size:12px'>"
                + t("all rotated logs{span}: top sources", span=f" ({span})" if span else "")
                + "</summary>" + _bars(rows, color, empty) + "</details>")

    if "top_offenders_24h" in f2b:          # 24 h first, all logs folded (#371)
        ban_bars = (
            "<p class='muted' style='font-size:12px'>"
            + t("last 24 h: <b>{n}</b> ban events from <b>{s}</b> IPs",
                n=f2b.get("ban_events_24h", 0), s=len(f2b["top_offenders_24h"])) + "</p>"
            + _bars(f2b["top_offenders_24h"], "#c0582b", t("No bans in the last 24 h."))
            + _all_time(offenders, "#c0582b", f2b.get("history_start"),
                        f2b.get("history_end"), t("No fail2ban history found.")))
    else:
        ban_bars = _bars(offenders, "#c0582b", t("No fail2ban history found."))
    if "ssh_failed_logins_24h" in lw:
        ssh_bars = (_bars(lw["ssh_failed_logins_24h"], "#50607a",
                          t("No sshd auth failures in the last 24 h."))
                    + _all_time(ssh, "#50607a", lw.get("ssh_window_start"),
                                lw.get("ssh_window_end"), t("No sshd auth failures found.")))
    else:
        ssh_bars = _bars(ssh, "#50607a", t("No sshd auth failures found."))

    ssh_window, ssh_recent = _ssh_window(lw, t, att.get("previous"))

    # --- firewall drops (issue #42 follow-up): packets dropped per kevward set.
    fw = att.get("firewall") or {}

    sizes = att.get("firewall_sizes") or {}

    def _fw_size(*sets: str) -> str:
        """' (51 entries)' when the set sizes are known, else ''."""
        if not any(s in sizes for s in sets):
            return ""
        n = sum(int(sizes.get(s, 0)) for s in sets)
        msg = "({n} entry)" if n == 1 else "({n} entries)"
        return f" <span style='font-size:12px'>{t(msg, n=f'{n:,}')}</span>"

    def _fw_rate(total: int, hours: float | None, t) -> str:
        """#462: a rate survives a reboot's counter reset; compare it day to day."""
        if not hours or hours < 1:
            return ""
        return t(" · about <b>{n}</b> per 24 h", n=f"{round(total * 24 / hours):,}")

    fw_line = ""
    if fw:
        _tot = fw_drop_totals(fw)
        evidence, cidr, total = _tot["evidence"], _tot["cidr"], _tot["total"]
        fw_line = (
            "<p class='muted' style='margin-top:0'>"
            + t("firewall drops <span style='font-size:12px'>({window})</span>: evidence "
                "blocklist <b>{evidence}</b> packets{evidence_size} · operator CIDR blocks "
                "<b>{cidr}</b> packets{cidr_size} · total <b>{total}</b> packets",
                window=_fw_window(att.get("firewall_since"), result.generated_at, t),
                evidence=f"{evidence:,}", evidence_size=_fw_size("blocklist4", "blocklist6"),
                cidr=f"{cidr:,}", cidr_size=_fw_size("blockcidr4", "blockcidr6"),
                total=f"{total:,}")
            + _fw_rate(total, _fw_hours(att.get("firewall_since"), result.generated_at), t)
            + "</p>"
        )

    # Blocklist meant to be on (boot unit enabled, or applied before: #243)
    # but the table is gone.
    fw_state = att.get("firewall_state") or {}
    if fw_state.get("table") is False and (fw_state.get("unit") == "enabled"
                                           or fw_state.get("in_use")):
        if not fw_line:  # always show the drops line (#244)
            fw_line = ("<p class='muted' style='margin-top:0'>"
                       + t("firewall drops: <b>not loaded</b>") + "</p>")
        fw_line += (
            "<p style='margin-top:0;color:#b4232a'>"
            + t("<b>⚠ kevward firewall not loaded</b> — the blocklist is in use on this host "
                "but table <code>inet kevward</code> is absent, so no IPs are being blocked. "
                "Run <code>sudo kevward firewall apply --yes</code> (after a reinstall: "
                "<code>sudo kevward setup --restore</code>).")
            + "</p>"
        )

    # --- trend matches ---
    _va = bool(trends.get("version_aware"))
    _badge = {
        "applicable": ("applicable", "#c0582b"),
        "fixed": ("fixed", "#2f6f4f"),
        "possible": ("possible", "#50607a"),
        "unchecked": ("unchecked", "#b8860b"),
        "not_applicable": ("n/a (config)", "#2f6f4f"),
        "na_release": ("n/a (release)", "#2f6f4f"),
    }
    def _na_note(m: dict) -> str:
        r = m.get("applicability_reason")
        if not r:
            return ""
        lead = t("n/a on this host" if m.get("applicability") in ("not_applicable", "na_release")
                 else "why")
        return f"<br><small>{lead}: {_esc(r)}</small>"

    def _published(m: dict) -> str:
        """Published mitigation text (#419): display only, escaped, never run."""
        if m.get("applicability") not in ("applicable", "possible", "unchecked", None):
            return ""
        names = {"ubuntu": "Ubuntu", "cisa_kev": "CISA KEV"}
        return "".join(
            f"<br><small>{t('published mitigation ({src}, as published)', src=names.get(p.get('source'), _esc(p.get('source'))))}: {_esc(p.get('text'))}</small>"  # noqa: E501
            for p in (m.get("published_mitigations") or []) if p.get("text"))

    def _trend_row(m: dict) -> str:
        rw = " \U0001F512" if m.get("ransomware") else ""
        status_cell = ""
        if _va:
            label, color = _badge.get(m.get("applicability", "possible"), _badge["possible"])
            status_cell = f"<td><span class='pill' style='background:{color}'>{t(label)}</span></td>"
        return (
            f"<tr><td class='cve'>{_esc(m.get('cve'))}{rw}</td>"
            f"{status_cell}"
            f"<td>{_esc(m.get('vendor'))}/{_esc(m.get('product'))}</td>"
            f"<td>{_esc(m.get('name'))}{_na_note(m)}{_published(m)}</td>"
            f"<td>{_esc(m.get('date_added'))}</td></tr>"
        )

    # Every match is listed: the table used to stop at 30 rows without saying
    # so, hiding e.g. 21 of 51 matches on a 22.04 host. Rows Ubuntu's release
    # data rules out (#74) are still listed, but in a collapsed table below so
    # decade-old kernel CVEs do not bury the rows that need a look.
    _all = trends.get("matches") or []
    trend_rows = "".join(
        _trend_row(m) for m in _all if m.get("applicability") != "na_release"
    )
    _na_rel = [m for m in _all if m.get("applicability") == "na_release"]
    trend_block = ""
    if trends:
        _status_th = f"<th>{t('Status')}</th>" if _va else ""
        _ncols = 5 if _va else 4
        if _va:
            applic_line = (
                t(" · <b>{n}</b> applicable here", n=trends.get("applicable_count", 0))
                + t(" · {n} possible", n=trends.get("possible_count", 0))     # #452
                + t(" · {n} already fixed", n=trends.get("fixed_count", 0))
            )
            if trends.get("not_applicable_count"):
                applic_line += t(" · {n} n/a by host config",
                                 n=trends["not_applicable_count"])
            if trends.get("na_release_count"):
                applic_line += t(" · {n} n/a for this release", n=trends["na_release_count"])
            if trends.get("unchecked_count"):
                applic_line += t(" · <b style='color:#b8860b'>{n}</b> not checked",
                                 n=trends["unchecked_count"])
            else:            # always shown: 0 means every lookup completed (#387)
                applic_line += t(" · {n} not checked", n=0)
            _cc = trends.get("cve_cache") or {}
            if _cc and not _cc.get("writable", True):
                applic_line += t(
                    "<br><b style='color:#b8860b'>CVE cache not writable ({dir})</b> — run "
                    "as root or set XDG_CACHE_HOME; 'not checked' CVEs will not resolve",
                    dir=_esc(_cc.get("dir", "")))
            note = t(
                "Name-matched against software on this host, then cross-checked "
                "against installed versions via Ubuntu security data: "
                "<b>applicable</b> = affected and not yet patched on this host, "
                "<b>fixed</b> = already at/after the fixed version, "
                "<b>possible</b> = looked up, but no installed package for this "
                "release to judge (treat as name-level only), "
                "<b>unchecked</b> = the lookup did not complete this run "
                "(network or time budget) — re-run to resolve, "
                "<b>n/a (config)</b> = exploitable only under a configuration "
                "this host does not have (reason shown), "
                "<b>n/a (release)</b> = Ubuntu's data shows it cannot affect "
                "this release, e.g. fixed upstream before this kernel series "
                "(reason shown; listed separately below)."
            )
        else:
            applic_line = ""
            note = t(
                "Matched by product name against software detected on this host. "
                "This flags <em>possible</em> exposure — confirm version-level "
                "applicability for each CVE before acting."
            )
        _na_release_block = ""
        if _na_rel:
            _na_release_block = (
                f"<details style='margin-top:10px'><summary class='muted'>"
                f"{t('{n} n/a for this release (Ubuntu data)', n=len(_na_rel))}</summary>"
                f"<table><tbody>{''.join(_trend_row(m) for m in _na_rel)}"
                "</tbody></table></details>"
            )
        _catalog_line = t(
            "Catalog: {size} CVEs · matches: <b>{matches}</b> · ransomware-linked: "
            "<b>{ransomware}</b>", size=trends.get("catalog_size", "?"),
            matches=trends.get("match_count", 0), ransomware=trends.get("ransomware_linked", 0))
        trend_block = f"""
        <section class="card own">
          <h2>{t("Actively-exploited (CISA KEV) relevant to this host")}</h2>
          <p class="muted">{_catalog_line}{applic_line}
          {t('· (cached snapshot)') if not trends.get('cache_fresh') else ''}</p>
          <p class="muted" style="font-size:12px">{note}</p>
          <table><thead><tr><th>{t("CVE")}</th>{_status_th}<th>{t("Vendor/Product")}</th>
          <th>{t("Name")}</th><th>{t("Added")}</th></tr></thead>
          <tbody>{trend_rows or f"<tr><td colspan={_ncols} class='muted'>{t('No matches.')}</td></tr>"}</tbody></table>
          {_na_release_block}
        </section>"""

    generated = _esc(result.generated_at)
    if getattr(result, "config_error", None):
        config_cell = ("<b style='color:#c0392b'>"
                       + t("config: {source} (UNREADABLE — using defaults)",
                           source=_esc(result.config_source)) + "</b>")
    elif getattr(result, "config_source", None):
        config_cell = t("config: {source}", source=_esc(result.config_source))
        n_warn = len(getattr(result, "config_warnings", None) or [])
        if n_warn:
            config_cell += (" <b style='color:#b8860b'>"
                            + t("({n} ignored setting{s} — see findings)",
                                n=n_warn, s="s" if n_warn != 1 else "")
                            + "</b>")
    else:
        config_cell = t("config: defaults")
    reboot = t({"now": "YES", "after-updates": "after pending updates",
                "after-excluded-updates":
                    "only after updates this host's settings leave out of apply"}.get(
        result.reboot_status, "no"
    ))
    if result.reboot_status in ("after-updates", "after-excluded-updates") \
            and result.reboot_after_packages:
        reboot += f" ({_esc(format_pkgs(result.reboot_after_packages))})"
    if result.reboot_status == "now" and result.reboot_packages:
        reboot += f" ({_esc(format_pkgs(result.reboot_packages))})"
    from ..scheduler import describe as _describe_schedule
    sched = getattr(result, "reboot_schedule", None) or {"state": "unknown"}
    when = _describe_schedule(sched)
    sched_cell = t("reboot scheduled: <b>{when}</b>",
                   when=_esc(t(when) if when in ("none", "unknown") else when))

    # apt lists freshness (#179)
    from ..engine import APT_LISTS_STALE_H, lists_age_hours
    refresh = getattr(result, "apt_refresh", None) or {}
    age = lists_age_hours(refresh)
    if refresh.get("state") == "failed":
        apt_cell = t("apt lists: <b>refresh FAILED</b>")
    elif age is None:
        apt_cell = ""
    else:
        upd = _esc(str(refresh.get("lists_updated_at", ""))[:16].replace("T", " "))
        apt_cell = t("apt lists: <b>{when} UTC ({hours} h ago)</b>" if age > APT_LISTS_STALE_H
                     else "apt lists: {when} UTC ({hours} h ago)",
                     when=upd, hours=f"{age:.0f}")
    if apt_cell:
        sched_cell += " · " + apt_cell

    return f"""<!doctype html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="kevward-generated-at" content="{_esc(result.generated_at)}">
<meta name="kevward-version" content="{_esc(_KW_VERSION)}">
<meta name="kevward-host" content="{_esc(result.host)}">
{count_meta}
<title>{t("kevward report — {host}", host=_esc(result.host))}</title>
<style>
  :root {{
    --bg:#f6f7f9; --card:#fff; --fg:#1c2330; --muted:#657086; --line:#e2e6ec;
    --ok:#2f6f4f; --bad:#b4232a; --own:#a07a12; --atk:#b0179f;
  }}
  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme=light]) {{
      --bg:#0f141b; --card:#161d27; --fg:#e7ecf3; --muted:#8c99ac; --line:#273040;
      --ok:#5fb58a; --bad:#ff6b6b; --own:#e0b44c; --atk:#f06ee6;
    }}
    :root:not([data-theme=light]) a {{ color:#7fb0ff; }}
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--fg);
    font:15px/1.5 system-ui,-apple-system,"Segoe UI",{FONT_FALLBACK.get(lang, "")}sans-serif; }}
  .wrap {{ max-width:960px; margin:0 auto; padding:24px 16px 64px; }}
  header {{ display:flex; gap:16px; align-items:center; }}
  header h1 {{ margin:0 0 4px; font-size:24px; }}
  header p {{ margin:0; }}
  .logo {{ width:56px; height:63px; flex:none; }}
  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme=light]) .logo {{ filter:invert(1); }}
  }}
  .muted {{ color:var(--muted); }}
  section {{ background:var(--card); border:1px solid var(--line);
    border-radius:12px; padding:18px 20px; margin:0 0 16px; overflow-x:auto; }}
  h2 {{ font-size:18px; text-transform:uppercase; letter-spacing:.04em;
    color:var(--muted); margin:0 0 14px; }}
  .chips {{ display:flex; gap:8px; flex-wrap:wrap; margin:14px 0 6px; }}
  .chip {{ border:1.5px solid; border-radius:999px; padding:2px 12px; font-size:13px; }}
  .chip.act.ok {{ background:var(--ok); border-color:var(--ok); color:#fff; }}
  .chip.act.bad {{ background:var(--bad); border-color:var(--bad); color:#fff; }}
  .cat {{ font-size:17px; font-weight:700; letter-spacing:.03em; margin:28px 0 12px;
    padding-left:10px; border-left:4px solid var(--muted); }}
  .cat-own {{ border-color:var(--own); color:var(--own); }}
  .cat-atk {{ border-color:var(--atk); color:var(--atk); }}
  .cat-ctx {{ border-color:var(--bad); color:var(--bad); }}
  .card.own {{ border-left:4px solid var(--own); }}
  .card.atk {{ border-left:4px solid var(--atk); }}
  .card.ctx {{ border-left:4px solid var(--bad); }}
  .card.own h2 {{ color:var(--own); }}
  .card.atk h2 {{ color:var(--atk); }}
  .card.ctx h2 {{ color:var(--bad); }}
  .status {{ font-size:18px; font-weight:600; margin:0; }}
  .status.ok {{ color:var(--ok); }} .status.bad {{ color:var(--bad); }}
  table {{ width:100%; border-collapse:collapse; font-size:13.5px; }}
  th,td {{ text-align:left; padding:7px 8px; border-bottom:1px solid var(--line);
    vertical-align:top; }}
  th {{ color:var(--muted); font-weight:600; white-space:nowrap; }}
  .chg {{ border:1px solid var(--muted); border-radius:6px; padding:0 6px;
    font-size:11.5px; white-space:nowrap; color:var(--muted); }}
  .chg-new_check {{ border-color:var(--own); color:var(--own); }}
  .chg-new, .chg-escalated {{ border-color:var(--bad); color:var(--bad); }}
  .pill {{ color:#fff; border-radius:6px; padding:1px 8px; font-size:12px;
    white-space:nowrap; }}
  .kind {{ white-space:nowrap; }}
  .cve {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12.5px; }}
  .row {{ display:flex; align-items:center; gap:10px; margin:3px 0; }}
  .lbl {{ width:150px; font-family:ui-monospace,monospace; font-size:12.5px;
    overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
  .track {{ flex:1; background:var(--line); border-radius:5px; height:12px; overflow:hidden; }}
  .fill {{ display:block; height:100%; }}
  .val {{ width:46px; text-align:right; font-variant-numeric:tabular-nums; }}
  .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:18px; }}
  @media (max-width:720px) {{ .grid {{ grid-template-columns:1fr; }} .lbl {{ width:110px; }} }}
  .kpi {{ font-size:28px; font-weight:700; }}
</style></head>
<body><div class="wrap">
  <header>
    <img class="logo" alt="kevward" src="data:image/png;base64,{LOGO_PNG_B64}">
    <div><h1>{t("kevward report — {host}", host=_esc(result.host))}</h1>
    <p class="muted">{t("{os} · generated {generated}", os=_esc(result.os), generated=generated)}</p>
    <p class="muted">{t("reboot required: <b>{reboot}</b> · {sched}", reboot=reboot, sched=sched_cell)}</p>
    <p class="muted">{t("kevward {version} · {config}", version=_KW_VERSION, config=config_cell)}</p>
    {f'<p class="muted">{_changes_line(result, t)}</p>' if _changes_line(result, t) else ''}</div>
  </header>
  <div class="chips">{kpi_chip}{chip('critical')}{chip('high')}{chip('medium')}{chip('low')}{chip('info')}</div>
  {audit_note}

  <div class="cat cat-own">{t("This host")}</div>
  <section class="card own">
    <h2>{t("Summary")}</h2>
    <p class="status {status_cls}">{status_line}</p>
  </section>

  {trend_block}

  <section class="card own">
    <h2>{t("Findings")}</h2>
    {dupe_note}
    <table><thead><tr><th>{t("Sev")}</th><th>{t("Service")}</th><th>{t("Kind")}</th><th>{t("Title")}</th><th>{t("CVE")}</th></tr></thead>
    <tbody>{''.join(rows) or f"<tr><td colspan=5 class='muted'>{no_findings}</td></tr>"}</tbody></table>
  </section>
  {_pqc_block(result, t)}

  <div class="cat cat-atk">{t("Attacks on this host")}</div>
  <section class="card atk">
    <h2>{t("Attack sources")}</h2>
    {fw_line}
    <div class="grid">
      <div>
        <p class="muted">{t('fail2ban bans — currently banned: <span class="kpi">{live}</span> · unique '
                            'offenders seen: <b>{unique}</b>', live=f2b.get('live_total', 0),
                            unique=f2b.get('unique_ips', 0))}</p>
        {_jail_line(f2b, lw, t)}
        {ban_bars}
      </div>
      <div>
        <p class="muted">{t("sshd auth failures — sources: <b>{sources}</b> · attempts: <b>{attempts}</b>",
                            sources=lw.get('ssh_unique_sources', 0),
                            attempts=lw.get('ssh_total_attempts', 0))}{ssh_window}</p>
        {ssh_recent}
        {ssh_bars}
      </div>
    </div>
  </section>
  {audit_block}

  <footer class="muted" style="text-align:center;font-size:12px;margin-top:24px">
    kevward {_KW_VERSION} · {t("defensive posture report")} ·
    &copy; {datetime.now().year} Forex Robotics Co., Ltd. · AGPL-3.0 ·
    <a href="https://github.com/ForexRobotics/kevward" style="color:inherit">{t("source")}</a>
  </footer>
</div></body></html>"""
