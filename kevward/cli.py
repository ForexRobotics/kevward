# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""kevward command-line interface.

Subcommands:
  check            Report findings (no changes). Default if none given.
  plan             Alias for check, framed as "what apply would do".
  apply            Apply security updates (and minor upgrades if policy allows).
  report           Write an HTML posture report (+ attacker IPs, + trends, + audit).
  trends           Show actively-exploited CVEs (CISA KEV) relevant to this host.
  schedule-reboot  Schedule a reboot in the maintenance window.
  schedule         Install / inspect / remove the daily report timer.
  firewall         Manage an nftables blocklist of attacker IPs (local host).
  harden           Host hardening checks + reversible interim mitigations.
  audit            Read-only scan for host compromise indicators (local host).
  list-plugins     Show discovered service plugins.

Safety: `apply` changes the system and is never implied. Everything else is
read-only. Reboots require both --reboot/`schedule-reboot` AND policy opt-in.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .config import Config
from .engine import run as run_engine
from .integrations import fail2ban, logwatch
from .model import Severity
from .plugin import detected_kev_terms, discover
from .reporting.i18n import SUPPORTED as I18N_SUPPORTED


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("-c", "--config", help="path to config.toml")
    p.add_argument("-s", "--service", action="append", dest="services",
                   help="limit to this service (repeatable)")
    p.add_argument("--json", action="store_true", help="emit JSON")


def _mkconfig(args, side_effects: bool = False) -> Config:
    """Load config. A broken file never crashes the CLI (#104): read-only
    commands warn and continue on defaults; side-effecting ones refuse, since
    defaults could change what they do (e.g. drop a firewall allowlist)."""
    cfg = Config.load(getattr(args, "config", None))
    if cfg.load_error:
        msg = f"config {cfg.source}: {cfg.load_error}"
        if side_effects:
            print(f"refused: {msg}\nfix the file before running this command.",
                  file=sys.stderr)
            raise SystemExit(2)
        print(f"warning: {msg} — running with built-in defaults", file=sys.stderr)
    for w in cfg.warnings:
        print(f"warning: config {cfg.source}: {w}", file=sys.stderr)
    if getattr(args, "services", None):
        cfg.policy.services = args.services
    return cfg


def audit_rule_counts(cfg: Config) -> dict[str, int]:
    """Rules loaded for the audit exceptions (#186): "0" means none in effect."""
    return {"allowed_outbound": len(cfg.audit.allowed_outbound),
            "allowed_forced_commands": len(cfg.audit.allowed_forced_commands)}


def _trends_kwargs(cfg: Config) -> dict:
    return {
        "version_budget_s": cfg.trends.version_budget_s,
        "max_version_checks": cfg.trends.max_version_checks,
        "fetch_workers": cfg.trends.fetch_workers,
    }


#: `trends --warm-cache`: one long pass that fills the Ubuntu CVE cache so the
#: daily report (45s budget) starts warm on a new or long-idle host (#66).
WARM_BUDGET_S = 600.0
WARM_MAX_CHECKS = 1000


def _warm_cache(cfg: Config, host_terms) -> int:
    from .integrations import trends as trends_mod
    from .util import is_root
    kw = _trends_kwargs(cfg)
    kw.update(version_budget_s=WARM_BUDGET_S, max_version_checks=WARM_MAX_CHECKS)
    print(f"warming the Ubuntu CVE cache (up to {int(WARM_BUDGET_S)}s, "
          f"{kw['fetch_workers']} at a time) ...", flush=True)
    data = trends_mod.matching_trends(host_terms, **kw)
    cc = data.get("cve_cache") or {}
    if not data.get("version_aware"):
        print("version-aware pass did not run (no Ubuntu codename or dpkg data).")
        return 1
    print(f"KEV matches: {data['match_count']}; "
          f"still unchecked: {data.get('unchecked_count', 0)}; "
          f"cache: {cc.get('dir', '?')}")
    if cc and not cc.get("writable", True):
        print("warning: cache not writable — nothing was saved; run with sudo")
        return 1
    if cc.get("fallback") and not is_root():
        print("note: per-user cache; the root daily report uses /var/cache/kevward "
              "— run `sudo kevward trends --warm-cache` to warm that one")
    return 0 if not data.get("unchecked_count") else 1


def _collect_attackers(include_trends: bool, host_terms=None, cfg: Config | None = None) -> dict:
    from . import firewall
    f2b = fail2ban.collect()
    since = None
    try:                     # count sshd failures in fail2ban's own window (#375)
        st = ((f2b.get("sshd") or {}).get("started_at"))
        from datetime import datetime as _dt
        since = _dt.fromisoformat(st) if st else None
    except (TypeError, ValueError):
        since = None
    data = {
        "fail2ban": f2b,
        "logwatch": logwatch.collect(since=since),
        "firewall": {k: list(v) for k, v in firewall.drop_counters().items()},
        "firewall_state": firewall.table_state(),
        "firewall_since": firewall.counters_since(),
        "firewall_sizes": firewall.set_sizes(),
        # when the evidence entries run out, when the ruleset was last saved
        "firewall_expiry": firewall.evidence_expiry(cfg.firewall.ttl_days if cfg else 14.0),
        "firewall_saved_at": firewall.saved_at(),
    }
    if include_trends:
        from .integrations import trends as trends_mod
        data["trends"] = trends_mod.matching_trends(
            host_terms, **_trends_kwargs(cfg or Config())
        )
    return data


def _print_findings(result, use_json: bool) -> int:
    if use_json:
        print(result.to_json())
    else:
        worst = Severity.INFO
        for svc in result.services:
            if not svc.present:
                continue
            head = f"[{svc.service}]"
            if svc.version:
                head += f" {svc.version}"
            print(head)
            if svc.error:
                print(f"  ! error: {svc.error}")
            for f in svc.findings:
                sev = f.severity if isinstance(f.severity, str) else f.severity.value
                print(f"  - {sev.upper():8} {f.title}")
                if f.severity.rank > worst.rank:
                    worst = f.severity
            if not svc.findings:
                print("  ok")
        if result.reboot_status == "now":
            why = ""
            if result.reboot_packages:
                from .util import format_pkgs
                why = f" ({format_pkgs(result.reboot_packages)})"
            print(f"\n** reboot required{why} **")
        elif result.reboot_status == "after-updates":
            print("\n** reboot needed after applying pending updates **")
        elif result.reboot_status == "after-excluded-updates":
            print("\n(reboot needed only after updates this host's apply policy leaves out: "
                  + ", ".join(result.reboot_after_packages[:5]) + ")")
    # Read-only: exit 0 whatever was found (docs/stability.md, exit codes).
    return 0


def cmd_check(args) -> int:
    cfg = _mkconfig(args)
    result = run_engine(cfg, do_apply=False, dry_run=True)
    return _print_findings(result, args.json)


def refresh_line(refresh: dict) -> tuple[str, bool]:
    """First line of an apply plan: was the apt plan computed on fresh lists?
    Returns (line, is_warning). Pure (#171)."""
    state = (refresh or {}).get("state")
    if state == "ok":
        return f"apt lists refreshed (apt-get update ok, {refresh.get('seconds', 0)}s)", False
    if state == "failed":
        return (f"WARNING: apt-get update failed ({refresh.get('error') or 'unknown error'}); "
                "the plan below may be stale"), True
    if state == "skipped":
        return ("note: not root — apt package lists were not refreshed; "
                "run with sudo for an up-to-date plan"), False
    return "", False


def _kind(f) -> str:
    return f.kind if isinstance(f.kind, str) else f.kind.value


def plan_tail(result, apply_minor: bool) -> tuple[list[str], bool]:
    """Lines after the per-service actions: an empty plan, minor upgrades left
    out, and why a reboot is mentioned. Returns (lines, a reboot is needed now
    or after this plan). Pure over a RunResult (#171)."""
    lines: list[str] = []
    planned = {p for s in result.services for a in s.actions
               for p in a.description.removeprefix("install: ").split(", ")
               if a.description.startswith("install: ")}
    if not any(s.actions for s in result.services):
        lines.append("nothing to apply (0 packages)")
    if not apply_minor:
        minor = {p for s in result.services for f in s.findings
                 if _kind(f) == "minor_upgrade" for p in f.refs} - planned
        if minor:
            n = len(minor)
            lines.append(f"{n} minor upgrade{'s' if n != 1 else ''} not included (use --minor)")
    rebooting = {p for s in result.services for f in s.findings if f.reboot_required
                 for p in f.refs if _needs_reboot(p)}
    now = sorted(rebooting & planned)
    later = sorted(rebooting - planned)
    if result.reboot_pending:
        why = ", ".join(result.reboot_packages) or "reboot-required.pkgs not available"
        lines.append(f"reboot: already required ({why})")
    elif now:
        lines.append(f"reboot: will be required after these updates ({', '.join(now)})")
    elif later:
        lines.append("reboot: will be required once pending updates not in this plan "
                     f"are installed ({', '.join(later)})")
    return lines, bool(result.reboot_pending or now)


def cmd_upgrade_check(args) -> int:
    """Read-only OS upgrade diagnosis (#449)."""
    from . import upgrade_check as uc

    cfg = _mkconfig(args)
    if args.after:
        res = uc.after(cfg)
    else:
        res = uc.diagnose(cfg, target=args.to or uc.DEFAULT_TARGET, offline=args.offline)
    if args.save:
        uc.save(res)
    if getattr(args, "json", False):
        import json

        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(uc.render_text(res))
    return 0


def cmd_remediate(args) -> int:
    """`kevward remediate [ID] [--yes] [--undo]` (#416)."""
    import json

    from . import gate_apply
    from . import remediate as rm

    if not args.id:
        print(json.dumps(rm.op_list(), indent=2, ensure_ascii=False))
        return 0
    try:
        rm.get(args.id)
    except rm.RemediateError as e:
        print(f"kevward: {e}")
        return 2
    if not args.yes:
        print(json.dumps(rm.dry_run(args.id, rm.load_host(), undo=args.undo), indent=2,
                         ensure_ascii=False, default=str))
        return 0
    if os.geteuid() != 0:
        print("kevward: remediate --yes must run as root")
        return 2
    cfg = _mkconfig(args, side_effects=True)
    return gate_apply.run_remediate_job(cfg, args.id, undo=args.undo, job_id=args.job,
                                        redirect=bool(args.job))


def _apply_job(args) -> int:
    """`apply --yes --expect-plan H [--job ID] [--reboot-at T]` (#197): install
    only if the plan still hashes to H. Started by ssh-gate `apply.start`."""
    from . import gate_apply

    if not args.yes:
        print("kevward: --expect-plan/--job need --yes (use `kevward ssh-gate` op plan "
              "for a dry run)")
        return 2
    if args.minor or args.reboot:
        print("kevward: --minor/--reboot cannot be combined with --expect-plan: the plan "
              "and the reboot come from the host's policy and --reboot-at")
        return 2
    cfg = _mkconfig(args, side_effects=True)
    return gate_apply.run_job(cfg, expect=args.expect_plan, job_id=args.job,
                              reboot_at=args.reboot_at)


def _needs_reboot(pkg: str) -> bool:
    from .plugins._apt import change_needs_reboot

    return change_needs_reboot(pkg)


def cmd_apply(args) -> int:
    if getattr(args, "job", None) or getattr(args, "expect_plan", None):
        return _apply_job(args)
    cfg = _mkconfig(args, side_effects=args.yes)
    if args.minor:
        cfg.policy.apply_minor = True
    dry = not args.yes
    if dry:
        print("DRY RUN (pass --yes to actually apply)")
    import json

    window = None
    fresh = True
    from datetime import datetime as _dt
    from datetime import timezone as _tz

    from . import apply_history as _ah

    started = _dt.now(_tz.utc)
    if not dry:
        from .updaters import (
            EXIT_REFUSED,
            is_lockdown,
            record_refusal,
            refusal_source,
            truthgate_status,
        )

        st = truthgate_status(cfg)
        if st.get("installed"):           # #247 / #300: truthgate may need a window
            from .gate_apply import compute_plan
            from .tgwindow import ApplyWindow, current_unit, minutes_for

            minutes, needed = 1, True
            if is_lockdown(st.get("mode")) and not st.get("maintenance"):
                plan, _ = compute_plan(cfg)
                minutes = minutes_for(plan.get("apply_timeout_s"))
                needed = bool(plan.get("items"))   # nothing to install: no window
                fresh = False
            window = ApplyWindow(cfg, minutes=minutes, unit=current_unit()) if needed else None
            why = window.acquire() if window is not None else None
            if why:
                record_refusal(why, refusal_source())
                _ah.record_run(started, _dt.now(_tz.utc), refusal_source(), "refused",
                               error=why)   # #410
                print(f"kevward: {why}. Nothing was installed and no reboot was scheduled.")
                return EXIT_REFUSED
            if window is not None and window.info:
                print(f"truthgate window: {json.dumps(window.info)}")
    try:
        result = run_engine(cfg, do_apply=True, dry_run=dry, fresh=fresh)
    finally:
        if window is not None and window.opened:
            print(f"truthgate window: {json.dumps(window.release())}")
    failed = False
    line, warn = refresh_line(result.apt_refresh)
    if line:
        print(line)
    if warn:
        failed = True
    print()
    for svc in result.services:
        for a in svc.actions:
            tag = "would" if a.dry_run else ("ok" if a.ok else "FAIL")
            line = f"[{svc.service}] {tag}: {a.description}"
            if not a.ok and not a.dry_run and a.output:
                # Surface why it failed (e.g. "requires root -- re-run with sudo").
                reason = a.output.strip().splitlines()[0][:200]
                line += f"  ({reason})"
                failed = True
            print(line)
    tail, reboot_now = plan_tail(result, cfg.policy.apply_minor)
    for line in tail:
        print(line)
    sched = result.reboot_schedule or {}
    if result.reboot_required:
        if sched.get("state") == "scheduled":
            print(f"reboot scheduled: {sched.get('at') or 'yes'}")
        elif cfg.policy.allow_reboot and args.reboot and not dry:
            from .scheduler import schedule_reboot
            ok, msg = schedule_reboot(cfg.policy.reboot_window_start)
            print(msg)
            if not ok:
                failed = True
        elif reboot_now:
            print("  (not scheduled; use schedule-reboot or --reboot with allow_reboot=true)")
    if not dry:   # the apply history (#410): timer or shell runs
        from .updaters import refusal_source as _src

        fails = [{"service": svc.service,
                  "packages": a.description.removeprefix("install: ").split(", "),
                  "error": ((a.output or "").strip().splitlines() or [""])[0][:200]}
                 for svc in result.services for a in svc.actions
                 if not a.ok and not a.dry_run]
        _ah.record_run(started, _dt.now(_tz.utc), _src(), "failed" if failed else "succeeded",
                       planned=_ah.planned_from_result(result), failed=fails,
                       reboot_required=bool(result.reboot_required),
                       reboot=sched if sched.get("state") == "scheduled" else None)
    return 1 if failed else 0


def _truthgate_learning_notes(cfg=None, *, status=None, run=None) -> list[dict]:
    """What to do before lockdown when truthgate is learning (#443). Never raises."""
    try:
        from .config import Config
        from .updaters import (
            LEARN_MODES,
            kevward_units_enabled,
            learning_findings,
            truthgate_status,
        )

        cfg = cfg or Config.load()
        st = status if status is not None else truthgate_status(cfg)
        if (st.get("mode") or "") not in LEARN_MODES:
            return []
        return [{"title": f.title, "detail": f.detail}
                for f in learning_findings(st, kevward_units_enabled(run))]
    except Exception:  # noqa: BLE001
        return []


def cmd_setup(args) -> int:
    from .setup import setup
    from .ssh_gate import GateError, dumps, fail, ok

    try:
        if args.restore:
            from .setup import restore
            data = restore(dry_run=args.dry_run)
        else:
            data = setup(console_user=args.console_user, read_key=args.read_key,
                         operate_key=args.operate_key, ssh_gate=args.ssh_gate,
                         timer=args.timer, fail2ban_ignore=args.fail2ban_ignore,
                         known_sources=args.known_source,
                         refresh=args.refresh, self_update=args.self_update,
                         allow_reboot=args.allow_reboot, pqc_install=args.pqc_install,
                         trusted_signers=args.trusted_signer,
                         no_trusted_signer=args.no_trusted_signer, fleet=args.fleet,
                         clear_policy=args.clear_policy,
                         key_prefix=args.key_name_prefix,
                         dry_run=args.dry_run)
            notes = _truthgate_learning_notes()
            if notes:
                data["truthgate_learning"] = notes      # #443
        resp = ok(data)
    except GateError as e:
        resp = fail(e.code, e.message)
    except Exception as e:  # never a traceback in --json mode
        resp = fail("internal", f"{type(e).__name__}: {e}")
    if args.json:
        sys.stdout.write(dumps(resp))
    elif resp["ok"]:
        d = resp["data"]
        print("DRY RUN (nothing written)" if d["dry_run"] else "kevward setup")
        for a in d["actions"]:
            verb = {"create": "would create" if d["dry_run"] else "created",
                    "update": "would update" if d["dry_run"] else "updated"}.get(
                a["action"], a["action"])
            print(f"  {verb:13} {a['kind']:16} {a['path']}")
            for ln in a.get("lines", []):
                print(f"      {ln}")
        if "signing" in d:
            sgn = d["signing"]
            print(f"  signed policies: {'accepted' if sgn['accepting'] else 'not accepted'}"
                  f" (fleet {sgn['fleet'] or '-'}, {len(sgn['trusted_signers'])} signer(s),"
                  f" host id {sgn['host_id'] or '-'})")
        for n in d.get("truthgate_learning", []):
            print(f"  note: {n['title']}\n        {n['detail']}")
        if "pqc_remote_install" in d:
            print(f"  PQC Compass install from the console: "
                  f"{'allowed' if d['pqc_remote_install'] else 'not allowed'}"
                  + (f" ({d['pqc_reason']})" if d["pqc_remote_install"] and d["pqc_reason"]
                     else ""))
    else:
        print(f"error ({resp['code']}): {resp['error']}", file=sys.stderr)
    return 0 if resp["ok"] else 2


def cmd_uninstall(args) -> int:
    from .ssh_gate import GateError, dumps, fail, ok
    from .uninstall import uninstall

    try:
        resp = ok(uninstall(yes=args.yes, purge=args.purge,
                            remove_collector_keys=args.remove_collector_keys))
    except GateError as e:
        resp = fail(e.code, e.message)
    except Exception as e:  # never a traceback in --json mode
        resp = fail("internal", f"{type(e).__name__}: {e}")
    if args.json:
        sys.stdout.write(dumps(resp))
    elif resp["ok"]:
        d = resp["data"]
        print("DRY RUN (pass --yes to remove)" if d["dry_run"] else "kevward uninstall")
        verb = "would remove" if d["dry_run"] else "removed"
        for a in d["actions"]:
            extra = f" ({a['lines']} line(s))" if "lines" in a else ""
            print(f"  {verb} {a['kind']:16} {a['target']}{extra}")
        if not d["actions"]:
            print("  nothing to remove")
        for e in d.get("errors", []):
            print(f"  error: {e}", file=sys.stderr)
        if not d["purge"] and not d["dry_run"]:
            print("kept: /etc/kevward, /var/log/kevward, /var/lib/kevward "
                  "(use --purge to delete)")
    else:
        print(f"error ({resp['code']}): {resp['error']}", file=sys.stderr)
    return 0 if resp["ok"] and not resp["data"].get("errors") else 2


def cmd_ssh_gate(args) -> int:
    if args.action == "ack":                       # #467: on the host, by an admin
        return _cmd_ssh_gate_ack(args)
    if args.action or not args.role:
        print("usage: kevward ssh-gate --role read|operate   (forced command)\n"
              "       kevward ssh-gate ack ADDRESS [--note TEXT]", file=sys.stderr)
        return 2
    from .ssh_gate import main as gate_main

    return gate_main(args.role, args.config, args.key_name)


def _cmd_ssh_gate_ack(args) -> int:
    import os

    from .gate_sources import add_ack

    if args.role or os.environ.get("SSH_ORIGINAL_COMMAND") is not None:
        print("error: ack is run on the host by an administrator, not through ssh-gate",
              file=sys.stderr)
        return 2
    if not args.address:
        print("error: kevward ssh-gate ack ADDRESS", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("error: run as root (sudo kevward ssh-gate ack ...)", file=sys.stderr)
        return 2
    try:
        rec = add_ack(args.address, by=os.environ.get("SUDO_USER") or "root", note=args.note)
    except ValueError:
        print(f"error: not an address or CIDR: {args.address}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"error: cannot write the acknowledgement: {e}", file=sys.stderr)
        return 1
    print(f"acknowledged {rec['address']} at {rec['acked_at']}: its operations so far are "
          "yours; a later one is shown again. (Not added to known_sources.)")
    return 0


def _write_last_run(report_dir: Path, record: dict) -> None:
    """Best-effort ``last-run.json`` beside the report (#106). Never raises."""
    import json

    try:
        report_dir.mkdir(parents=True, exist_ok=True)
        tmp = report_dir / ".last-run.json.tmp"
        tmp.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(report_dir / "last-run.json")
    except OSError:
        pass


def _summary_counts(data_path: Path) -> dict | None:
    """The header counts for last-run.json (#211), from the report.json just
    written; None if it is not there."""
    import json

    try:
        summ = json.loads(data_path.read_text(encoding="utf-8"))["summary"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    kev = summ.get("kev") or {}
    return {**summ.get("counts", {}), "act_now": summ.get("act_now"),
            "kev_applicable": kev.get("applicable")}


def cmd_report(args) -> int:
    """Write the HTML report, plus ``last-run.json`` recording success or the
    one-line failure, so a collector can tell a fresh report from a stale one
    left behind by a failed run (#106)."""
    import socket
    from datetime import datetime, timezone

    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    from .jsonout import SCHEMA_VERSION
    record = {"schema_version": SCHEMA_VERSION, "started_at": _now(),
              "host": socket.gethostname(), "kevward_version": __version__}
    if args.output:
        report_dir = Path(args.output).parent
    else:
        try:
            report_dir = Config.load(getattr(args, "config", None)).report_dir
        except Exception:
            report_dir = Config().report_dir
    try:
        out = _cmd_report(args)
    except BaseException as exc:
        if isinstance(exc, SystemExit) and not exc.code:
            raise
        err = f"{type(exc).__name__}: {exc}".splitlines()[0][:300]
        record.update(finished_at=_now(), ok=False, error=err, report=None)
        _write_last_run(report_dir, record)
        raise
    record.update(finished_at=_now(), ok=True, error=None, report=str(out))
    record["counts"] = _summary_counts(Path(out).with_suffix(".json"))
    _write_last_run(Path(out).parent, record)
    return 0


def _cmd_report(args) -> Path:
    cfg = _mkconfig(args)
    result = run_engine(cfg, do_apply=False, dry_run=True)
    host_terms = detected_kev_terms(cfg.policy.services or None)
    # Top up the evidence blocklist before reading its size (2026-12-05).
    fw_refresh = None
    if cfg.firewall.refresh_daily:
        from . import firewall as _fw
        fwc = cfg.firewall
        fw_refresh = _fw.top_up(ttl_days=fwc.ttl_days, min_sshd=fwc.min_sshd_failures,
                                extra_allow=list(fwc.allow), block=list(fwc.block),
                                persist=fwc.persist, allow_gateway=fwc.allow_gateway,
                                repeat_ttl_days=fwc.repeat_ttl_days,
                                repeat_min_bans=fwc.repeat_min_bans)
    result.attackers = _collect_attackers(args.trends, host_terms, cfg)
    result.attackers["firewall_refresh"] = fw_refresh
    try:
        # a jail that counts nothing while sshd keeps failing (#336)
        _lw = result.attackers.get("logwatch") or {}
        f2b_fs = fail2ban.jail_findings(
            (result.attackers.get("fail2ban") or {}).get("sshd"),
            _lw.get("ssh_attempts_24h"), _lw.get("ssh_attempts_since"))
        # a jail that bans too briefly or lets too many tries through (#387)
        f2b_fs += fail2ban.weak_jail_findings(
            (result.attackers.get("fail2ban") or {}).get("sshd"))
        if f2b_fs:
            from .model import ServiceReport
            result.services.append(ServiceReport(service="fail2ban", present=True,
                                                 findings=f2b_fs))
    except Exception:
        pass  # an extra hint must never break a report
    if cfg.update.check:
        try:
            from .integrations.update_check import update_findings
            from .model import ServiceReport

            upd = update_findings()
            if upd:
                result.services.append(ServiceReport(
                    service="kevward", present=True, version=upd[0].current_version,
                    findings=upd))
        except Exception:
            pass  # a version notice must never break a report
    _peers: list = []          # outbound sockets seen by the audit (#458)
    if args.audit:
        from . import audit as ad
        notes: dict = {}
        result.audit = ad.audit(cfg.audit.allowed_forced_commands,
                                cfg.audit.allowed_outbound, notes)
        result.audit_allowed_outbound = notes.get("allowed_outbound_hits") or {}
        result.audit_allowed_running = notes.get("allowed_outbound_running") or {}
        result.audit_allowed_idle_detail = notes.get("allowed_outbound_idle_detail") or {}
        result.audit_allowed_forced = notes.get("allowed_forced_hits") or {}
        result.audit_recognised = notes.get("recognised_sockets") or {}
        _peers = notes.get("outbound_peers") or []
        result.audit_rules = audit_rule_counts(cfg)
        try:   # an expected daily connection that stopped (#390)
            from .reporting.changes import load_previous as _lp

            _out = Path(args.output) if args.output else cfg.report_dir / "report.html"
            _prev = _lp(_out.with_suffix(".json")) or {}
            result.audit_outbound_idle_since = ad.idle_since(
                _prev.get("audit_outbound_idle_since"), result.audit_allowed_outbound,
                result.generated_at)
            result.audit_outbound_last_seen = ad.last_seen(
                _prev.get("audit_outbound_last_seen"), result.audit_allowed_outbound,
                result.generated_at)
            result.audit += ad.expected_idle_findings(
                cfg.audit.expect_outbound_daily, result.audit_outbound_idle_since,
                result.generated_at, seen=result.audit_outbound_last_seen)
        except Exception:
            pass  # never break a report
    from .reporting.html import render
    out = Path(args.output) if args.output else cfg.report_dir / "report.html"
    # Blocklist expected but not loaded (#244): a HIGH finding, counted.
    try:
        from .engine import firewall_missing_findings
        from .model import ServiceReport as _SR

        fwf = firewall_missing_findings((result.attackers or {}).get("firewall_state") or {})
        # kernel CVEs with no fix yet that undermine the firewall (#334)
        from .firewall_watch import host_findings as _fw_watch
        fwf += _fw_watch()
        # the evidence blocklist emptied or shrank (2026-12-05)
        from .firewall import evidence_drop_findings
        from .reporting.changes import load_previous
        _prev = load_previous(out.with_suffix(".json")) or {}
        _att = result.attackers or {}
        fwf += evidence_drop_findings(
            (_prev.get("attackers") or {}).get("firewall_sizes"), _att.get("firewall_sizes"),
            int((_att.get("fail2ban") or {}).get("live_total") or 0),
            bool((_att.get("firewall_state") or {}).get("in_use")))
        if fwf:
            result.services.append(_SR(service="firewall", present=True, findings=fwf))
    except Exception:
        pass
    # fail2ban jails that fit this host but are off (#472).
    try:
        from . import jails as _jl
        from .model import ServiceReport as _SR

        if _jl.can_manage():
            _jf = _jl.available_findings(_jl.host_plan(cfg))
            if _jf:
                result.services.append(_SR(service="fail2ban", present=True, findings=_jf))
    except Exception:
        pass  # never break a report
    # apt run by hand (#467): what changed outside ssh-gate / kevward / unattended-upgrades.
    try:
        from . import apply_history as _ah2
        from .model import ServiceReport

        _mf = _ah2.manual_host_findings()
        if _mf:
            result.services.append(ServiceReport(service="apt", present=True, findings=_mf))
    except Exception:
        pass  # never break a report
    # OS release support (#464): alert as the end of security updates nears.
    try:
        from . import os_support as _os
        from .model import ServiceReport
        from .upgrade_check import Env as _UEnv
        from .upgrade_check import os_info as _osinfo
        from .util import run as _run

        _oi = _osinfo(_UEnv())
        _esm = _oi.get("id") == "ubuntu" and _os.pro_esm(_run)
        result.os_support = _os.status(_oi, esm=_esm)
        _of = _os.findings(result.os_support)
        if _of:
            result.services.append(ServiceReport(service="os", present=True, findings=_of))
    except Exception:
        pass  # never break a report
    # Correlations (#458): an unfixed KEV service under attack; outbound to an attacker.
    try:
        from . import correlate as _cr
        from .firewall import Allowlist
        from .model import ServiceReport

        _att = result.attackers or {}
        _allow = Allowlist.build(cfg.firewall.allow)
        _cf = _cr.kev_under_attack(((_att.get("trends") or {}).get("matches") or []),
                                   _att.get("fail2ban"), _att.get("logwatch"), _allow)
        if args.audit:
            _cf += _cr.attacker_outbound(_peers, _att.get("fail2ban"), _att.get("logwatch"),
                                         _allow)
        if _cf:
            result.services.append(ServiceReport(service="correlation", present=True,
                                                 findings=_cf))
    except Exception:
        pass  # a correlation must never break a report
    # Unheard Bell backups (#455): stale, failed, not verified.
    try:
        from .integrations import unheardbell as _ub
        from .model import ServiceReport

        _st = _ub.status(cfg)
        if _st is not None:
            result.backup = _st
            _bf = _ub.findings(_st, cfg)
            if _bf:
                result.services.append(ServiceReport(service="backup", present=True,
                                                     findings=_bf))
    except Exception:
        pass  # backups must never break a report
    # Day-over-day (#225): the previous report.json, before it is replaced.
    try:
        from .engine import ssh_drop_findings, ssh_surge_findings
        from .model import ServiceReport
        from .reporting.data import previous_attack

        prev = previous_attack(out.with_suffix(".json"), result.generated_at)
        if prev and isinstance(result.attackers, dict):
            result.attackers["previous"] = prev
            pw = any(f.title == "Password authentication enabled"
                     for s in result.services if s.service == "sshd" for f in s.findings)
            surge = (ssh_surge_findings(result.attackers, password_auth=pw)
                     + ssh_drop_findings(result.attackers))
            if surge:
                result.services.append(ServiceReport(service="sshd", present=True,
                                                     findings=surge))
    except Exception:
        pass  # a comparison must never break a report
    # Rebooted since the previous report, and who asked for it (#376).
    try:
        from . import boot as _boot
        from .model import ServiceReport
        from .reporting.changes import load_previous
        from .ssh_gate import CHANGES_FILE

        _prev = load_previous(out.with_suffix(".json"))
        _recs = _boot._records(CHANGES_FILE)
        result.last_boot = _boot.last_boot(_prev, _boot.boot_info(), _recs,
                                           _boot.uu_auto_reboot())
        rf = _boot.reboot_findings(result.last_boot)
        # The change log only grows; and kevward's version changes leave a trace (#379).
        from . import __version__ as _ver
        from . import gate_log as _gl

        if rf:
            result.services.append(ServiceReport(service="reboot", present=True, findings=rf))
        result.gate_log = _gl.stats(CHANGES_FILE)
        gf = _gl.findings(_prev, result.gate_log, _recs, _ver)
        if gf:
            result.services.append(ServiceReport(service="kevward-log", present=True,
                                                 findings=gf))
    except Exception:
        pass  # never break a report
    # PQC Compass (#356): run it now (as root) and summarise its result.
    lang = getattr(args, "lang", None) or cfg.report.lang
    from .integrations import pqc as _pqc
    result.pqc = _pqc.for_report(cfg, lang=lang)
    _pqc_auto(cfg)
    # What changed since the previous report (#325): new checks, new findings,
    # escalations. Read before report.json is replaced; never fails the run.
    from .reporting.changes import apply_changes
    apply_changes(result, out.with_suffix(".json"))
    out.parent.mkdir(parents=True, exist_ok=True)
    lang = getattr(args, "lang", None) or cfg.report.lang
    # temp file + rename (#240): a report run stopped by `systemctl restart`
    # never leaves a half-written report.html behind.
    tmp_html = out.with_name(f".{out.name}.tmp")
    tmp_html.write_text(render(result, lang=lang), encoding="utf-8")
    os.chmod(tmp_html, 0o644)
    tmp_html.replace(out)
    # The same report in every language, for consoles that show another one
    # (ssh-gate report.get {"lang": ...}): report.en.html, report.ja.html, ...
    # A failure here never loses the main report.
    for code in I18N_SUPPORTED:
        try:
            p_lang = lang_report_path(out, code)
            tmp = p_lang.with_name(f".{p_lang.name}.tmp")
            tmp.write_text(render(result, lang=code), encoding="utf-8")
            os.chmod(tmp, 0o644)
            tmp.replace(p_lang)
        except Exception as exc:  # noqa: BLE001
            print(f"kevward: could not write the {code} report: {exc}", file=sys.stderr)
    # The same run as data, for consoles and collectors (#211). A failure here
    # must not lose the HTML report that was just written.
    try:
        from .reporting.data import write_report_data
        write_report_data(out.with_suffix(".json"), result)
    except Exception as exc:  # noqa: BLE001
        print(f"kevward: could not write {out.with_suffix('.json')}: {exc}", file=sys.stderr)
    if args.json:
        # keep stdout pure JSON so `report --json > posture.json` is valid (#113)
        print(f"wrote {out}", file=sys.stderr)
        print(result.to_json())
    else:
        print(f"wrote {out}")
    return out


def lang_report_path(out: Path, code: str) -> Path:
    """report.html -> report.<code>.html (the per-language copy)."""
    return out.with_name(f"{out.stem}.{code}{out.suffix}")


def cmd_self_update_run(args, *, window=None, install=None, unit=None) -> int:
    """Inside ``kevward-self-update-<id>.service`` (started by ssh-gate
    self.update when truthgate is installed): open truthgate's ``self_update``
    window for this unit, wait until it is bound, pip install + compileall +
    setup --refresh, close the window. One JSON line on stdout, as ssh-gate."""
    import json

    from . import ssh_gate as g
    from .tgwindow import SelfUpdateWindow, current_unit, minutes_for
    from .util import is_root

    def emit(doc: dict, rc: int) -> int:
        print(json.dumps(doc, ensure_ascii=False))
        return rc

    want = args.want
    if not isinstance(want, str) or not g._VERSION.fullmatch(want):
        return emit({"ok": False, "error": "bad version", "code": "bad_request"}, 2)
    if not is_root():
        return emit({"ok": False, "error": "must run as root", "code": "forbidden"}, 2)
    cfg = Config.load(getattr(args, "config", None))
    unit = unit if unit is not None else current_unit()
    w = (window or (lambda c, u: SelfUpdateWindow(
        c, minutes=minutes_for(g.SELF_UPDATE_WAIT_S), unit=u)))(cfg, unit)
    why = w.acquire()
    if why:
        return emit({"ok": False, "error": why, "code": "forbidden",
                     "window": w.info}, 5)
    try:
        res = (install or g.install_release)(want)
        res.pop("_out", None)
        doc, rc = {"ok": True, "data": res}, 0
    except g.GateError as e:
        doc, rc = {"ok": False, "error": e.message, "code": e.code}, 2
    finally:
        info = w.release()
    if doc.get("ok"):
        doc["data"]["window"] = info
    else:
        doc["window"] = info
    return emit(doc, rc)


def cmd_trends(args) -> int:
    cfg = _mkconfig(args)
    from .integrations import trends as trends_mod
    host_terms = detected_kev_terms(cfg.policy.services or None)
    if getattr(args, "warm_cache", False):
        return _warm_cache(cfg, host_terms)
    data = trends_mod.matching_trends(host_terms, **_trends_kwargs(cfg))
    data["kevward_version"] = __version__
    if args.json:
        import json
        import socket
        from datetime import datetime, timezone

        from .jsonout import stamp
        print(json.dumps(stamp({
            "host": socket.gethostname(),
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **data}), indent=2, ensure_ascii=False))
        return 0
    print(f"CISA KEV catalog: {data['catalog_size']} CVEs "
          f"({'fresh' if data['cache_fresh'] else 'cached'})")
    print(f"matched to detected software ({', '.join(host_terms)}): "
          f"{data['match_count']} ({data['ransomware_linked']} ransomware-linked)")
    if data.get("version_aware"):
        print(f"version-checked: {data.get('applicable_count', 0)} applicable here, "
              f"{data.get('fixed_count', 0)} already fixed, "
              f"{data.get('unchecked_count', 0)} not checked, "
              f"{data.get('not_applicable_count', 0)} n/a by host config, "
              f"{data.get('na_release_count', 0)} n/a for this release "
              f"(rest: version not confirmed)")
        cc = data.get("cve_cache") or {}
        if cc and not cc.get("writable", True):
            print(f"warning: CVE cache not writable ({cc.get('dir')}) — run as "
                  "root or set XDG_CACHE_HOME; 'not checked' CVEs will not resolve")
        elif cc.get("fallback"):
            print(f"note: using per-user CVE cache {cc.get('dir')} "
                  "(system cache is root-only)")
        print()
    else:
        print("note: name-level match — confirm version applicability per CVE.\n")
    limit = 25
    for m in data["matches"][:limit]:
        rw = " [ransomware]" if m["ransomware"] else ""
        tag = f"[{m['applicability']}] " if data.get("version_aware") else ""
        print(f"  {tag}{m['cve']:18} {m['vendor']}/{m['product']}  "
              f"(added {m['date_added']}){rw}")
        if m.get("applicability_reason"):
            lead = ("n/a on this host"
                    if m["applicability"] in ("not_applicable", "na_release") else "why")
            print(f"      {lead}: {m['applicability_reason']}")
    rest = len(data["matches"]) - limit
    if rest > 0:
        print(f"  ... and {rest} more (all matches: `kevward trends --json` "
              f"or the HTML report)")
    return 0


def cmd_schedule_reboot(args) -> int:
    from . import scheduler
    if args.status:
        # Read-only: never needs root or policy.
        st = scheduler.scheduled_reboot()
        if args.json:
            import json

            from .jsonout import stamp
            print(json.dumps(stamp(st)))
        else:
            print(f"reboot scheduled: {scheduler.describe(st)}")
        return 0
    cfg = _mkconfig(args, side_effects=True)
    if args.cancel:
        # Cancelling is never harmful, so policy.allow_reboot is not required;
        # an unreadable config still refuses (side_effects=True above).
        ok, msg = scheduler.cancel_reboot()
        print(msg)
        return 0 if ok else 1
    if not cfg.policy.allow_reboot:
        print("refused: policy.allow_reboot is false. Set it to true to permit reboots.")
        return 2
    ok, msg = scheduler.schedule_reboot(args.window or cfg.policy.reboot_window_start)
    print(msg)
    return 0 if ok else 1


def cmd_schedule(args) -> int:
    from . import schedule as sch
    if args.action == "status":
        props, warns = sch.status()
        if args.json:
            import json

            from .jsonout import stamp
            print(json.dumps(stamp({"timer": props, "warnings": warns}), indent=2))
            return 0
        if props:
            print(f"timer:        {sch.TIMER} ({props.get('UnitFileState') or '?'}, "
                  f"{props.get('ActiveState') or '?'})")
            print(f"schedule:     {sch.calendar_of(props.get('TimersCalendar', ''))}")
            print(f"random delay: {props.get('RandomizedDelayUSec') or '0'}"
                  f" (fixed per host: {props.get('FixedRandomDelay') or '?'})")
            print(f"next run:     {props.get('NextElapseUSecRealtime') or '-'}")
            print(f"last run:     {props.get('LastTriggerUSec') or '-'}"
                  f" (result: {props.get('ServiceResult') or '?'})")
            print(f"drop-in:      {props.get('dropin') or 'none'}")
        for w in warns:
            print(f"warning: {w}")
        return 0
    _mkconfig(args, side_effects=args.yes)
    if args.action == "install":
        ok, msgs = sch.install(args.at, args.jitter, dry_run=not args.yes)
    else:
        if not args.yes:
            print("DRY RUN (pass --yes to uninstall): would disable the timer if kevward "
                  "created it, and remove the 50-kevward.conf drop-in and any unit files "
                  f"listed in {sch.STATE_FILE}")
            return 0
        ok, msgs = sch.uninstall()
    for m in msgs:
        print(m)
    return 0 if ok else 1


_JAIL_STATE = {"enable": "will enable", "enabled": "enabled (kevward)", "yours": "yours",
               "distro": "distribution", "remove": "will remove", "available": "fits, off",
               "not_applicable": "not here"}


def _print_jail_plan(lines) -> None:
    from .jails import WHAT

    for p in lines:
        print(f"  {p.jail:<18} {_JAIL_STATE.get(p.state, p.state):<18} {p.why}")
        if p.state in ("available", "enable"):
            print(f"  {'':<18} {'':<18} — {WHAT.get(p.jail, '')}")


def _set_config_jails(cfg, names: list[str], on: bool, yes: bool) -> list[str] | None:
    """New [fail2ban] jails for enable/disable, written when ``yes``. None on error."""
    from .config import KNOWN_JAILS
    from .config import tomllib as _toml
    from .ssh_gate import GateError, to_toml, validate_candidate

    bad = [n for n in names if n not in KNOWN_JAILS or n == "sshd"]
    if bad:
        print(f"error: not a jail kevward manages: {', '.join(bad)} (known: "
              + ", ".join(j for j in KNOWN_JAILS if j != "sshd") + ")", file=sys.stderr)
        return None
    have = list(cfg.fail2ban.jails)
    new = (have + [n for n in names if n not in have]) if on \
        else [j for j in have if j not in names]
    if not yes or new == have:
        return new
    path = Path(cfg.source) if cfg.source else Path("/etc/kevward/config.toml")
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raw = b""
    data = _toml.loads(raw.decode("utf-8")) if raw else {}
    data.setdefault("fail2ban", {})["jails"] = new
    text = to_toml(data)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        validate_candidate(path, text)
    except GateError as e:
        print(f"error: {e.message}", file=sys.stderr)
        return None
    from .setup import _atomic

    _atomic(path, text, 0o644)
    print(f"{path}: [fail2ban] jails = {new}")
    return new


def cmd_jails(args) -> int:
    """fail2ban jails beyond sshd (#472)."""
    from . import jails as jl

    changing = args.action != "plan"
    cfg = _mkconfig(args, side_effects=changing and args.yes)
    if changing and args.yes and not jl.can_manage():
        print("refused: needs root and fail2ban-client", file=sys.stderr)
        return 2
    if args.action in ("enable", "disable"):
        if not args.names:
            print(f"error: kevward jails {args.action} JAIL [JAIL ...]", file=sys.stderr)
            return 2
        new = _set_config_jails(cfg, args.names, args.action == "enable", args.yes)
        if new is None:
            return 2
        cfg.fail2ban.jails = new
    lines = jl.host_plan(cfg)
    print(f"[fail2ban] jails = {list(cfg.fail2ban.jails)}")
    _print_jail_plan(lines)
    todo = [p for p in lines if p.state in ("enable", "remove")]
    skipped = [p for p in lines if p.wanted and p.state == "not_applicable"]
    for p in skipped:
        print(f"note: {p.jail} is in [fail2ban] jails but does not fit this host ({p.why})")
    if args.action == "plan":
        return 0
    if not todo:
        print("nothing to change.")
        return 0
    if not args.yes:
        print("\nDRY RUN (pass --yes to write kevward's jail files and reload fail2ban)")
        return 0
    res = jl.apply(lines)
    for j in res["written"]:
        print(f"wrote /etc/fail2ban/jail.d/{jl.PREFIX}{j}.local")
    for j in res["removed"]:
        print(f"removed /etc/fail2ban/jail.d/{jl.PREFIX}{j}.local")
    for e in res["errors"]:
        print(f"  ! {e}")
    if res["written"] or res["removed"]:
        print("fail2ban reloaded. Their bans feed `kevward firewall` as before.")
    return 0 if not res["errors"] else 1


def cmd_firewall(args) -> int:
    cfg = _mkconfig(args, side_effects=args.action in ("apply", "flush") and args.yes)
    from . import firewall as fw
    ttl_days = cfg.firewall.ttl_days
    if args.ttl:
        try:
            ttl_days = fw.parse_duration_days(args.ttl)
        except ValueError as e:
            print(f"error: {e}")
            return 2
    min_sshd = (args.min_sshd if args.min_sshd is not None
                else cfg.firewall.min_sshd_failures)
    extra_allow = list(cfg.firewall.allow) + (args.allow or [])
    block = list(cfg.firewall.block) + (args.block or [])
    persist = cfg.firewall.persist and not args.no_persist
    top_n = args.dnsbl_top_n if args.dnsbl_top_n is not None else cfg.firewall.dnsbl_top_n
    return fw.run_cli(
        args.action, ttl_days=ttl_days, min_sshd=min_sshd,
        extra_allow=extra_allow, yes=args.yes, use_json=args.json,
        block=block, persist=persist,
        repeat_ttl_days=cfg.firewall.repeat_ttl_days,
        repeat_min_bans=cfg.firewall.repeat_min_bans,
        check_dnsbl=args.check_dnsbl or cfg.firewall.check_dnsbl,
        require_reputation=args.require_reputation,
        dnsbl_zone=args.dnsbl_zone or cfg.firewall.dnsbl_zone,
        dnsbl_resolver=args.dnsbl_resolver or cfg.firewall.dnsbl_resolver,
        dnsbl_top_n=top_n, dnsbl_cache_days=cfg.firewall.dnsbl_cache_days,
        allow_gateway=cfg.firewall.allow_gateway,
    )


def cmd_harden(args) -> int:
    from . import harden as hd
    return hd.run_cli(
        args.action,
        mptcp_off=args.mptcp_off,
        drop_ip_options=args.drop_ip_options,
        persist=not args.no_persist,
        yes=args.yes,
        use_json=args.json,
    )


def cmd_audit(args) -> int:
    from . import audit as ad
    cfg = _mkconfig(args)
    return ad.run_cli(use_json=args.json,
                      allow_forced=cfg.audit.allowed_forced_commands,
                      allowed_outbound=cfg.audit.allowed_outbound)


def _pqc_auto(cfg) -> None:
    """The morning retry of a signed policy's pqc.auto_install (#363): start
    ``kevward pqc ensure`` in its own unit (the report itself is read-only).
    Never breaks the report."""
    try:
        from . import gate_pqc
        from .util import is_root

        if is_root() and gate_pqc.needs_ensure(cfg):
            gate_pqc.start_ensure(config_path=getattr(cfg, "source", None))
    except Exception:  # noqa: BLE001
        pass


def cmd_pqc(args) -> int:
    """``kevward pqc run`` / ``status`` (#356): PQC Compass, as the report runs it."""
    import json

    from .integrations import pqc
    from .util import is_root

    cfg = _mkconfig(args, side_effects=args.action in ("run", "ensure"))
    if args.action == "ensure":        # the signed policy's pqc.auto_install (#363)
        if not is_root():
            print("kevward pqc ensure: must run as root", file=sys.stderr)
            return 2
        from datetime import datetime, timezone

        from .gate_pqc import ensure
        from .ssh_gate import CHANGES_FILE

        rec = ensure(cfg, now=datetime.now(timezone.utc), changes_file=CHANGES_FILE)
        print(json.dumps(rec, ensure_ascii=False))
        return 0 if rec["state"] in ("off", "installed", "held", "unsupported") else 1
    if args.action == "run":
        if not is_root():
            print("kevward pqc run: must run as root", file=sys.stderr)
            return 2
        rec = pqc.run(cfg, lang=getattr(args, "lang", None) or cfg.report.lang)
        print(json.dumps(rec, ensure_ascii=False))
        return 0 if rec.get("ok") or "skipped" in rec else 1
    doc = pqc._read_json(pqc.STATE_DIR / "latest.json")
    out = {"installed": pqc.installed(), "last_run": pqc.last_run(),
           "dates": pqc.days(), "summary": pqc.summarise(doc, pqc.last_run())}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_list_plugins(args) -> int:
    for name, cls in sorted(discover().items()):
        mode = "report-only" if not cls.supports_apply else "apply-capable"
        print(f"  {name:12} {mode}  ({cls.__module__})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kevward", description=__doc__.split("\n")[0])
    p.add_argument("--version", action="version", version=f"kevward {__version__}")
    sub = p.add_subparsers(dest="cmd")

    c = sub.add_parser("check", help="report findings (no changes)")
    _add_common(c)
    c.set_defaults(func=cmd_check)

    pl = sub.add_parser("plan", help="alias of check")
    _add_common(pl)
    pl.set_defaults(func=cmd_check)

    a = sub.add_parser("apply", help="apply security updates")
    _add_common(a)
    a.add_argument("--yes", action="store_true", help="actually apply (else dry-run)")
    a.add_argument("--minor", action="store_true", help="also apply minor upgrades")
    a.add_argument("--reboot", action="store_true", help="schedule reboot if required")
    a.add_argument("--expect-plan", metavar="SHA256",
                   help="install only if the plan still has this plan_hash (ssh-gate)")
    a.add_argument("--job", metavar="ID", help=argparse.SUPPRESS)
    a.add_argument("--reboot-at", metavar="ISO8601", help=argparse.SUPPRESS)
    a.set_defaults(func=cmd_apply)

    rm = sub.add_parser("remediate", help="list or apply kevward's known fixes")
    _add_common(rm)
    rm.add_argument("id", nargs="?", help="remediation id (omit to list)")
    rm.add_argument("--yes", action="store_true", help="actually apply (else dry-run)")
    rm.add_argument("--undo", action="store_true", help="undo a fix kevward applied")
    rm.add_argument("--job", metavar="ID", help=argparse.SUPPRESS)
    rm.set_defaults(func=cmd_remediate)

    uc = sub.add_parser("upgrade-check",
                        help="before an OS release upgrade: what would change (read-only)")
    _add_common(uc)
    uc.add_argument("--to", default=None, metavar="VERSION",
                    help="target Ubuntu LTS (default 26.04, the first with OpenSSL 3.5)")
    uc.add_argument("--offline", action="store_true",
                    help="do not fetch the target release's package lists")
    uc.add_argument("--save", action="store_true",
                    help="also save the result for ssh-gate's upgrade.check")
    uc.add_argument("--after", action="store_true",
                    help="after an upgrade: compare with the diagnosis saved before it")
    uc.set_defaults(func=cmd_upgrade_check)

    r = sub.add_parser("report", help="write HTML posture report")
    _add_common(r)
    r.add_argument("-o", "--output", help="output HTML path")
    r.add_argument("--trends", action="store_true", help="include CISA KEV trends (network)")
    r.add_argument("--audit", action="store_true",
                   help="include host compromise indicators (read-only; sudo for full view)")
    r.add_argument("--lang", choices=list(I18N_SUPPORTED),
                   help="report language (default: [report] lang in config, else en)")
    r.set_defaults(func=cmd_report)

    t = sub.add_parser("trends", help="actively-exploited CVEs relevant to host")
    _add_common(t)
    t.add_argument("--warm-cache", action="store_true",
                   help="one long pass (up to 10 min) that fills the Ubuntu CVE "
                        "cache so daily reports start warm; prints a summary only")
    t.set_defaults(func=cmd_trends)

    sr = sub.add_parser("schedule-reboot", help="schedule a maintenance-window reboot")
    _add_common(sr)
    sr.add_argument("--window", help="HH:MM local time")
    srg = sr.add_mutually_exclusive_group()
    srg.add_argument("--status", action="store_true",
                     help="show whether a reboot is scheduled (read-only)")
    srg.add_argument("--cancel", action="store_true",
                     help="cancel a scheduled reboot (shutdown -c; needs root)")
    sr.set_defaults(func=cmd_schedule_reboot)

    sc = sub.add_parser("schedule", help="install / inspect / remove the daily report timer")
    _add_common(sc)
    sc.add_argument("action", choices=["install", "status", "uninstall"])
    sc.add_argument("--at", default=None,
                    help="daily time, HH:MM local (install; default: the time the "
                         "previous install used, else 07:00)")
    sc.add_argument("--jitter", default=None,
                    help="random delay, fixed per host (install; e.g. 20min, 900s; "
                         "default: as before, else 20min)")
    sc.add_argument("--yes", action="store_true",
                    help="actually write/remove units (otherwise a dry run)")
    sc.set_defaults(func=cmd_schedule)

    jl = sub.add_parser(
        "jails",
        help="fail2ban jails beyond sshd: web, PHP, mail, recidive (#472)",
    )
    jl.add_argument("action", nargs="?", default="plan",
                    choices=["plan", "apply", "enable", "disable"],
                    help="plan (dry run, default) / apply [fail2ban] jails / enable or "
                    "disable jails (updates the config, then applies)")
    jl.add_argument("names", nargs="*", help="jails for enable / disable")
    jl.add_argument("--yes", action="store_true",
                    help="actually write the config / jail files and reload fail2ban")
    jl.add_argument("-c", "--config", help="path to config.toml")
    jl.set_defaults(func=cmd_jails)

    fw = sub.add_parser(
        "firewall",
        help="manage the active-defense blocklist (nftables, local host only)",
    )
    _add_common(fw)
    fw.add_argument("action", choices=["plan", "apply", "list", "flush"],
                    help="plan (dry run) / apply / list / flush kevward's set")
    fw.add_argument("--yes", action="store_true",
                    help="actually change the firewall (apply/flush)")
    fw.add_argument("--ttl", help="element TTL, e.g. 14d, 72h (default from config)")
    fw.add_argument("--min-sshd-failures", type=int, dest="min_sshd",
                    help="sshd-failure threshold to qualify an IP")
    fw.add_argument("--allow", action="append", dest="allow",
                    help="extra allowlisted CIDR/IP, never blocked (repeatable)")
    fw.add_argument("--block", action="append", dest="block",
                    help="permanent blocked CIDR/IP, no TTL (repeatable)")
    fw.add_argument("--no-persist", action="store_true", dest="no_persist",
                    help="don't install the boot-time re-apply systemd unit")
    fw.add_argument("--check-dnsbl", action="store_true", dest="check_dnsbl",
                    help="cross-check top candidates against a DNSBL (opt-in, network)")
    fw.add_argument("--require-reputation", action="store_true",
                    dest="require_reputation",
                    help="confirm mode: block only IPs the DNSBL flags as malicious")
    fw.add_argument("--dnsbl-zone", dest="dnsbl_zone",
                    help="DNSBL zone (e.g. a Spamhaus DQS zone)")
    fw.add_argument("--dnsbl-resolver", dest="dnsbl_resolver",
                    help="resolver IP to query directly (avoids public-resolver blocks)")
    fw.add_argument("--dnsbl-top-n", type=int, dest="dnsbl_top_n",
                    help="how many top candidates to look up (default 10)")
    fw.set_defaults(func=cmd_firewall)

    hd = sub.add_parser(
        "harden",
        help="host hardening: checks + reversible interim mitigations (local host)",
    )
    _add_common(hd)
    hd.add_argument("action", choices=["check", "plan", "apply", "list", "revert"],
                    help="check (read-only) / plan / apply / list / revert")
    hd.add_argument("--yes", action="store_true", help="actually apply/revert")
    hd.add_argument("--mptcp-off", action="store_true", dest="mptcp_off",
                    help="disable MPTCP kernel-wide (sysctl drop-in)")
    hd.add_argument("--drop-ip-options", action="store_true", dest="drop_ip_options",
                    help="drop inbound IPv4 packets with IP options (nftables)")
    hd.add_argument("--no-persist", action="store_true", dest="no_persist",
                    help="don't install the boot-time re-apply systemd unit")
    hd.set_defaults(func=cmd_harden)

    au = sub.add_parser(
        "audit",
        help="read-only scan for host compromise indicators (local host only)",
    )
    _add_common(au)
    au.set_defaults(func=cmd_audit)

    sg = sub.add_parser(
        "ssh-gate",
        help="forced command for console keys: one JSON request on stdin (#185)",
    )
    sg.add_argument("action", nargs="?", choices=["ack"],
                    help="ack ADDRESS: mark an unknown source's operations so far as yours "
                    "(one-off; not known_sources) (#467)")
    sg.add_argument("address", nargs="?", help="for ack: the address or CIDR")
    sg.add_argument("--note", help="for ack: why (kept with the acknowledgement)")
    sg.add_argument("--role", choices=["read", "operate"])
    sg.add_argument("--key-name", help="name of the key this forced command is on "
                    "(written by `kevward setup`; recorded in the change log, #223)")
    sg.add_argument("-c", "--config", help="path to config.toml")
    sg.set_defaults(func=cmd_ssh_gate)

    sr2 = sub.add_parser(
        "self-update-run",
        help="(internal) the console's self.update, inside its transient unit",
    )
    sr2.add_argument("--version", dest="want", required=True)
    sr2.add_argument("-c", "--config", help="path to config.toml")
    sr2.set_defaults(func=cmd_self_update_run)

    su = sub.add_parser(
        "setup",
        help="make this host console-ready: ssh-gate keys, sudoers, timer (#191)",
    )
    su.add_argument("--console-user", help="user whose authorized_keys get the gate lines")
    su.add_argument("--read-key", help="public key line for the read role")
    su.add_argument("--operate-key", help="public key line for the operate role "
                    "(also writes /etc/sudoers.d/kevward-ssh-gate)")
    su.add_argument("--ssh-gate", action="store_true", help="set [ssh_gate] enabled = true")
    su.add_argument("--self-update", action="store_true",
                    help="set [ssh_gate] self_update = true (console may update kevward)")
    su.add_argument("--allow-reboot", action="store_true",
                    help="set [policy] allow_reboot = true (console may schedule reboots)")
    pq_allow = su.add_mutually_exclusive_group()
    pq_allow.add_argument("--allow-pqc-install", dest="pqc_install", action="store_const",
                          const=True, default=None,
                          help="set [pqc] remote_install = true (console may install PQC "
                               "Compass) and apt-install python3-venv if missing (#359)")
    pq_allow.add_argument("--no-allow-pqc-install", dest="pqc_install", action="store_const",
                          const=False, help="set [pqc] remote_install = false")
    su.add_argument("--trusted-signer", action="append", metavar="sha256:FP",
                    help="trust this console signing key for signed policies "
                         "(repeatable; #361)")
    su.add_argument("--no-trusted-signer", nargs="?", const="all", metavar="sha256:FP",
                    help="stop trusting this key (all keys without a value); the applied "
                         "policy stays")
    su.add_argument("--fleet", metavar="fr-ID",
                    help="the console's fleet id this host accepts policies for")
    su.add_argument("--clear-policy", action="store_true",
                    help="remove the applied signed policy (/etc/kevward/policy.toml)")
    su.add_argument("--key-name-prefix", default="console", metavar="NAME",
                    help="keys are named NAME-read / NAME-operate in their forced "
                         "command and the change log (default: console, #223)")
    su.add_argument("--timer", action="store_true", help="install the daily report timer")
    su.add_argument("--fail2ban-ignore", action="append", metavar="IP/CIDR",
                    help="never ban this address (repeatable; only if fail2ban exists)")
    su.add_argument("--known-source", action="append", metavar="IP/CIDR",
                    help="add to [ssh_gate] known_sources (repeatable; host-only: the "
                         "gate and signed policies cannot change this list)")
    su.add_argument("--refresh", action="store_true",
                    help="post-update steps only (used by ssh-gate self.update)")
    su.add_argument("--restore", action="store_true",
                    help="put back what `kevward uninstall` saved (keys, timer, fail2ban)")
    su.add_argument("--dry-run", action="store_true", help="list the changes, write nothing")
    su.add_argument("--json", action="store_true", help="one line of JSON (ssh-gate envelope)")
    su.set_defaults(func=cmd_setup)

    un = sub.add_parser(
        "uninstall",
        help="remove kevward from this host (dry run unless --yes, #192)",
    )
    un.add_argument("--yes", action="store_true", help="actually remove (default: dry run)")
    un.add_argument("--purge", action="store_true",
                    help="also delete /etc/kevward, /var/log/kevward, /var/lib/kevward, "
                         "/var/cache/kevward")
    un.add_argument("--remove-collector-keys", action="store_true",
                    help='also remove `command="cat /var/log/kevward/report.html"` keys')
    un.add_argument("--json", action="store_true", help="one line of JSON (ssh-gate envelope)")
    un.set_defaults(func=cmd_uninstall)

    pq = sub.add_parser("pqc", help="PQC Compass: run it now, or show its last result")
    pq.add_argument("action", choices=["run", "status", "ensure"])
    pq.add_argument("-c", "--config", help="path to config.toml")
    pq.add_argument("--lang", help="language of pqc-compass's text (default: [report] lang)")
    pq.set_defaults(func=cmd_pqc)

    lp = sub.add_parser("list-plugins", help="list discovered plugins")
    _add_common(lp)
    lp.set_defaults(func=cmd_list_plugins)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "cmd", None):
        args = parser.parse_args((argv or []) + ["check"])
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
