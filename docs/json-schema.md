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
| `audit` | list of Finding | yes (no `--audit`) |
| `audit_allowed_outbound`, `audit_allowed_forced` | object rule → count | no |
| `audit_allowed_running` | object rule → bool (#335): for `allowed_outbound` rules that matched no connection, whether a process of that name is running; rules for any process (`*`) are left out | no |
| `audit_recognised` | object product → sockets recognised as multipass / LXD plumbing | no |
| `audit_rules` | object | no |
| `apt_refresh` | object (`state`, `seconds`, `error`, `lists_updated_at`) | no |
| `pqc` | PQC Compass summary (#356): {`run` (last run: `time`, `ok`, `error`, `duration_s`), `version`, `schema_version`, `generated`, `levels` {`L0`…`L3`}, `top_actions` [{`id`, `title`}] (≤ 3 `fix`), `deadlines` [{`id`, `title`, `count`, `earliest`?}], `progress` {`previous_generated`, `resolved`, `new`, `improved`} or null, `errors`}; `unsupported: true` (and no counts) for a pqc-compass schema other than 1 | yes (not installed / disabled) |

## `report.json` (written next to report.html; ssh-gate `report.get` `data`)

RunResult above, plus:

| key | type | null? |
|---|---|---|
| `summary` | object: `counts`, `act_now`, `apt_rows_deduplicated`, `audit_indicators`, `kev`, `attack`, `changes` | no |
| `summary.changes` | {`previous_generated_at`, `previous_kevward_version`, `new_check`, `new`, `escalated`, `resolved`} (#325) | yes (no usable previous report) |
| `last_apply` | {`job_id`, `finished`, `state`, `installed_count`} | yes |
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
