# kevward JSON output (schema_version 1)

Every JSON document kevward prints or writes carries `"schema_version": 1`
and `kevward_version`. The [stability policy](stability.md) says what may
change within 1.x. Keys not listed here may appear; clients ignore keys they
do not know.

## Common types

**Finding** (in `services[].findings`, `audit`, and `findings` of `audit` /
`harden check`):

| key | type | notes |
|---|---|---|
| `service` | string | plugin / area, e.g. `apt`, `nginx`, `audit`, `kevward` |
| `kind` | enum | `vulnerability`, `security_update`, `minor_upgrade`, `config` |
| `severity` | enum | `critical`, `high`, `medium`, `low`, `info` |
| `title`, `detail` | string | human-readable; wording may change |
| `current_version`, `fixed_version`, `cve`, `ref`, `url`, `origin` | string or null | |
| `priority`, `attack_vectors` | Ubuntu's highest priority over the notice's CVEs, and their CVSS attack vectors (`network`, `adjacent`, `local`, `physical`) (#393) | yes / no |
| `remediation` | id of the kevward fix for this finding (`remediate.apply`), e.g. `apt.repo.ondrej-php-to-sury` (#416) | yes |
| `ident` | stable identity used by `summary.changes` instead of the title (#404), e.g. `gate:apply.finish:<job>` | yes / no |
| `title_msg`, `title_args` | the English template of `title` and its values, for translation (#393) | yes / no |
| `advisory`, `cves` | string or null (e.g. `USN-9796-1`), list of CVE ids: the Ubuntu Security Notice a security update is (#390); `url` then opens that notice | yes / no |
| `reboot_required` | bool | |
| `packages` | list of string | |
| `change` | `new_check` / `new` / `escalated` or null | `report` only (#325): since the previous report.json. `new_check`: that plugin did not run last time and kevward's version changed; `new`: the check ran but this finding was not there; `escalated`: higher severity, or `minor_upgrade` → `security_update`. Null when unchanged or with no previous report |
| `previous_severity`, `previous_kind` | string or null | set when `change` is `escalated` |

Other keys of a finding (apt details) may be present.

## `check --json`, `report --json`, `apply` (RunResult)

| key | type | null? |
|---|---|---|
| `schema_version` | int | no |
| `kevward_version`, `host`, `generated_at` (ISO 8601 UTC), `os` | string | no |
| `reboot_required`, `reboot_pending` | bool | no |
| `reboot_packages` | list of string | no |
| `reboot_kind` | `kernel` / `userspace` / `""` | no |
| `reboot_after_updates` | `in_scope` (an update kevward's apply would install needs a reboot) / `out_of_scope` (only updates this host's apply policy leaves out, e.g. minor with `apply_minor` off) / null (#372). `reboot_required` keeps its meaning. | yes |
| `reboot_after_packages` | list of the packages behind `reboot_after_updates` (#372) | no (empty) |
| `last_boot` | {`at` (ISO UTC), `boot_id`, `previous_report_at`, `rebooted_since_previous`, `via` (`reboot.schedule` / `apply.start` / `unattended-upgrades?` / `unknown` / null), `client`, `key`, `scheduled_for`, `requested_at`} (#376) | yes |
| `gate_log` | {`records`, `bytes`, `first`} of `/var/lib/kevward/ssh-gate-changes.jsonl`, to notice it shrinking (#379) | yes |
| `reboot_scheduled` | string | yes |
| `reboot_schedule_state` | `scheduled` / `none` / `unknown` | no |
| `config_source`, `config_error` | string | yes |
| `config_warnings` | list of string | no |
| `services` | list of {`service`, `present`, `version`, `findings`, `actions`, `error`, `reboot_required`} | no |
| `attackers` | object (fail2ban, sshd, firewall state, `trends` with `--trends`) | yes |
| `attackers.firewall_refresh` | {`added`, `refreshed`, `persisted`, `errors`}: the daily blocklist top-up (#351) | yes (did not run) |
| `attackers.firewall_expiry` | {`entries`, `earliest`, `within_1d`, `within_7d`}: when evidence blocklist entries run out (#353) | yes |
| `attackers.firewall_saved_at` | ISO time `/etc/kevward/firewall.nft` was last written (#353) | yes |
| `attackers.fail2ban.sshd.bantime` / `findtime` / `maxretry` | int, seconds / seconds / count; absent when unreadable (#353) | absent |
| `attackers.fail2ban.sshd.logpath` / `journalmatch` / `started_at` | what the jail reads (`fail2ban-client get sshd …`) and when fail2ban.service started (#375) | absent / yes |
| `attackers.logwatch.ssh_attempts_since` / `ssh_since` | sshd failures since fail2ban started, and that time (#375) | yes |
| `attackers.fail2ban.top_offenders_24h` / `ban_events_24h` | ban events per IP in the last 24 h (`[[ip, n], …]`, ≤ 50) and their total; `top_offenders` covers every rotated fail2ban.log (#371) | no |
| `attackers.fail2ban.history_start` / `history_end` | local time of the first / last ban event in those logs (#371) | yes |
| `attackers.logwatch.ssh_failed_logins_24h` | sshd failures per source in the last 24 h (`[[ip, n], …]`, ≤ 50); `ssh_failed_logins` covers every rotated auth.log (#371) | no |
| `audit` | list of Finding | yes (no `--audit`) |
| `audit_allowed_outbound`, `audit_allowed_forced` | object rule → count | no |
| `audit_allowed_running` | object rule → bool (#335): for `allowed_outbound` rules that matched no connection, whether a process of that name is running; rules for any process (`*`) are left out | no |
| `audit_outbound_idle_since` | object rule → ISO time (#390): first report of each `allowed_outbound` rule's current run at 0 connections | no |
| `audit_outbound_last_seen` | object rule → ISO time of the last report that saw a connection for it (#393) | no |
| `audit_allowed_idle_detail` | object idle rule whose program runs → {`states` (TCP state → count), `uptime_s`} (#393) | no |
| `audit_recognised` | object product → sockets recognised as multipass / LXD plumbing | no |
| `audit_rules` | object | no |
| `apt_refresh` | object (`state`, `seconds`, `error`, `lists_updated_at`) | no |
| `pqc` | PQC Compass summary (#356): {`run` (last run: `time`, `ok`, `error`, `duration_s`), `version`, `schema_version`, `generated`, `levels` {`L0`…`L3`}, `top_actions` [{`id`, `title`}] (≤ 3 `fix`), `deadlines` [{`id`, `title`, `count`, `earliest`?}], `progress` {`previous_generated`, `resolved`, `new`, `improved`} or null, `errors`}; `unsupported: true` (and no counts) for a pqc-compass schema other than 1 | yes (not installed / disabled) |

## `report.json` (written next to report.html; ssh-gate `report.get` `data`)

RunResult above, plus:

| key | type | null? |
|---|---|---|
| `summary` | object: `counts`, `act_now`, `apt_rows_deduplicated`, `audit_indicators`, `kev`, `attack`, `changes` | no |
| `summary.changes` | {`previous_generated_at`, `previous_kevward_version`, `new_check`, `new`, `escalated`, `resolved`, `rekeyed` (#404)} (#325) | yes (no usable previous report) |
| `last_apply` | {`job_id`, `finished`, `state`, `installed_count`} | yes |
| `apply_history` | list, newest first, last 30 days, at most 50 (#410): {`id`, `started`, `finished` (UTC, `Z`), `source` (`job` / `systemd` / `cli` / `unattended-upgrades` / `apt`), `state` (`succeeded` / `failed` / `refused`), `items` [{`package`, `service` (`kernel` for kernel packages), `from` (null for a new install), `to`, `ok`, `kind`?, `origin`?}], `failed`?, `reboot_required`?, `reboot`?, `job_id`?, `error`?}. Versions are what apt recorded in /var/log/apt/history.log. `kind` / `origin` only for kevward's own runs | no ([] when nothing ran) |
| `running_kernel` | `uname -r` of the running kernel, e.g. `6.8.0-51-generic` (#410) | yes |
| `summary.attack.previous` | the base of the day-over-day comparison: {`generated_at`, `ssh_failed_24h`, `ssh_failed_total`, `fail2ban_bans_total`, `hours`}; a report less than 20 h old (rebuilt after an apply) is skipped for the base it carried (#393) | yes |
| `apply_refused` | {`time`, `source` (`cli` / `systemd` / `job`), `reason`}: an apply refused under truthgate's lockdown mode | yes |

## `last-run.json`

`schema_version`, `started_at`, `finished_at`, `host`, `kevward_version`,
`ok` (bool), `error` (string or null), `report` (path).

## `trends --json`

`schema_version`, `kevward_version`, `host`, `generated_at`, `catalog_size`,
`cache_fresh`, `match_count`, `ransomware_linked`, `version_aware`,
`applicable_count`, `fixed_count`, `unchecked_count`, `not_applicable_count`,
`cve_cache`, `matches` (first 100). Each match has `applicability`:
`applicable`, `fixed`, `possible`, `unchecked`, `not_applicable`,
`na_release`, with `applicability_reason` where known.

## `audit --json`, `harden check --json`

```json
{"schema_version": 1, "kevward_version": "1.0.0", "host": "www",
 "generated_at": "2026-11-25T03:00:00+00:00", "findings": [ … ]}
```

`audit --json` also has `allowed_outbound_hits` and `allowed_forced_hits`
(rule → count). Before 1.0 these commands printed a bare list.

## Other commands

`firewall plan/apply --json`, `harden list --json`, `schedule status --json`,
`schedule-reboot --status --json`: their own keys plus `schema_version` and
`kevward_version`.

`setup --json`, `uninstall --json` and `kevward ssh-gate` use the ssh-gate
envelope `{"ok": true, "data": …}` / `{"ok": false, "error", "code"}`; see
[ssh-gate-protocol.md](ssh-gate-protocol.md).
