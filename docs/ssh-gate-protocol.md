<!-- SPDX-License-Identifier: CC0-1.0 -->

# ssh-gate protocol, version 1

This document and the test vectors in [`ssh-gate-protocol/vectors/`](ssh-gate-protocol/vectors/)
are dedicated to the public domain under
[CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). Any
implementation may copy them. kevward's own code stays AGPL-3.0-or-later.

ssh-gate is how a management console (FR Security Centre) talks to a host:
over SSH, with keys whose `authorized_keys` line forces one command. kevward
implements it in Python (`kevward ssh-gate`), and truthgate in Rust
(`truthgate ssh-gate`). On a host with kevward, kevward's gate relays
`truthgate.*` ops to truthgate's gate. Hosts with kevward, truthgate or both
look the same to the console.

## Transport

- One SSH connection carries one request: one JSON object on stdin, read for
  at most **10 s** and at most **256 KiB** (262144 bytes).
- One response: one line of JSON on stdout, terminated by `\n`. Non-ASCII
  text is written as UTF-8, not `\u` escaped.
- Exit status 0 when `ok` is true, 2 otherwise. Clients use the JSON, not the
  exit status.
- Nothing else is written to stdout. stderr carries no protocol data.

## Request and response

```json
{"op": "report.get", "args": {"format": "json"}}
```

`op` is a string. `args` is an object; missing or `null` means `{}`.

```json
{"ok": true, "data": { … }}
{"ok": false, "error": "human-readable message", "code": "forbidden"}
```

### Error codes

| code | meaning |
|---|---|
| `forbidden` | gate disabled, role may not run the op, unsafe file, … |
| `bad_request` | not JSON / not UTF-8, wrong shape, invalid argument |
| `unknown_op` | the gate does not know the op |
| `too_large` | request over 256 KiB |
| `not_found` | the thing asked for does not exist |
| `conflict` | state changed since it was read (e.g. `expect_sha256`) |
| `internal` | anything else, including a bad response from a relayed gate |
| `not_installed` | the product a relayed op is for is not installed |
| `timeout` | a relayed gate did not answer in time |
| `unavailable` | (truthgate) its agent is not running |
| `precondition_failed` | (truthgate) e.g. its self-check fails |

**A client must treat an unknown code as a generic error.** Codes are added
without a protocol bump. `auth` is not a gate code: consoles use it for their
own SSH failures.

## Roles

There are two roles, fixed by the key, never by the request:

- **read**: runs as the console's SSH user.
- **operate**: **runs as root**. On kevward hosts it is reached through
  `sudo -n` and an exact sudoers line. Devices without sudo put the operate
  key in root's `authorized_keys` with a forced command and
  `PermitRootLogin forced-commands-only`.

```text
# ~/.ssh/authorized_keys of the console user
command="/opt/kevward/bin/kevward ssh-gate --role read --key-name console-read",restrict ssh-ed25519 AAAA… read
command="sudo -n /opt/kevward/bin/kevward ssh-gate --role operate --key-name console-operate",restrict ssh-ed25519 AAAA… operate

# /etc/sudoers.d/kevward-ssh-gate: exact commands, no wildcards
Defaults!/opt/kevward/bin/kevward env_keep += "SSH_CONNECTION"
console ALL=(root) NOPASSWD: /opt/kevward/bin/kevward ssh-gate --role operate --key-name console-operate
console ALL=(root) NOPASSWD: /opt/kevward/bin/kevward ssh-gate --role operate
```

`--key-name` (`[a-z0-9._-]{1,40}`) names the key for change logs, because
sshd does not tell a forced command which key was used. `env_keep` keeps the
client address (`SSH_CONNECTION`) through sudo.

## Namespaces

- Unprefixed ops belong to kevward (`version`, `report.get`, …).
- `truthgate.` ops belong to truthgate. `gate.` ops belong to the gate itself.
- A future product uses `<product>.`.

## `gate.capabilities` (both roles)

The console's first call on every connection:

```json
{"ok":true,"data":{"protocol":1,"role":"read","gate_user":"console",
  "products":{"kevward":{"version":"0.21.0","ops":["version","report.get","…"]},
              "truthgate":{"version":"0.1.0","protocol":1}}}}
```

- `gate_user`: the user this role's gate runs as (`root` for operate).
- `truthgate_access` (0.34.1+, only when the `truthgate` group exists and the
  gate does not run as root): `{"group":"truthgate","member":false,"hint":…}`
  when the console user is not in truthgate's group, so truthgate reads
  answer `agent_error: no_access`; `kevward setup --console-user …` fixes it
  (#401).
- `products.kevward.report_langs` (0.27.0+): languages `report.get` can return
  the HTML report in, e.g. `["en","ja","de"]`. Request one with
  `{"op":"report.get","args":{"format":"html","lang":"de"}}`; the response
  carries `lang`. An unknown language, or `lang` with `format` `json` / `data`
  (language-neutral), is `bad_request`; a host that has not written a report
  since upgrading answers `not_found` except for its configured language.
- `products.kevward.schema_langs` (0.40.0+, #436): languages `config.schema`
  can return `help` in, e.g. `["en","ja","de"]`. Request one with
  `{"op":"config.schema","args":{"lang":"ja"}}`. Only `help` is translated;
  `key`, `table`, `name`, `type` and `readonly_reason` stay as they are, and a
  key without a translation keeps its English `help`. An unknown language is
  `bad_request`. Do not send `lang` to a host that does not list it.
- `client` (kevward, optional): the caller's address and whether this host
  already trusts it, so a console can warn before a few failed logins ban it:
  `{"address", "fail2ban_ignored", "firewall_allowed", "configured",
  "seen_before", "known_source", "exempt_slot"}`; `null` = not in use / cannot
  tell. `exempt_slot` is the address in the calling key's fail2ban slot.
- kevward's `client.exempt` (operate, no arguments) puts the caller's own
  address into that slot, replacing the previous one, and returns
  `{"address", "replaced", "key", "fail2ban_ignored"}`; `client.exempt_clear`
  empties it (`{"cleared", "key"}`). Unnamed keys, no fail2ban, or an unknown
  caller address: `precondition_failed`.
- `products.kevward.ops`: the ops the calling role may run.
- `products.truthgate`: the `data` of `truthgate.capabilities`, only when
  truthgate is installed and answers within 5 s. Otherwise the key is absent;
  it is never an error.
- A gate that answers `unknown_op` predates this op: assume "kevward only,
  protocol 1" and use `version`.

## `defense.status` (read; `live` needs operate) (#353)

kevward's own defences at a glance: the `inet kevward` blocklist and fail2ban.

```json
{"op":"defense.status","args":{}}
{"op":"defense.status","args":{"live":true}}
```

- Without arguments it answers from the last `report.json` (`source`
  `"report"`; `generated_at` is that report's time). No report yet: `not_found`.
- `{"live": true}` reads nft and fail2ban now, as root, so it needs the
  operate role (`forbidden` otherwise); `source` `"live"`.

```json
{"source":"report","generated_at":"2026-12-06T21:00:04+00:00",
 "firewall":{"state":{"table":true,"unit":"enabled","in_use":true},"sizes":{"blocklist4":64,"blocklist6":0,"blockcidr4":3,"blockcidr6":0,"allow4":2,"allow6":0},
   "expiry":{"entries":64,"earliest":"2026-12-07T12:03:00+00:00","within_1d":1,"within_7d":5},
   "drops":{"blocklist4":[1204,88310],"blockcidr4":[40,2400]},"drops_since":1796594403,
   "saved_at":"2026-12-06T21:00:03+00:00",
   "refresh":{"added":2,"refreshed":62,"persisted":true,"errors":[]}},
 "fail2ban":{"available":true,"banned_now":3,"banned_by_jail":{"sshd":3},
   "sshd":{"currently_failed":1,"total_failed":62,"total_banned":6,
           "currently_banned":3,"bantime":600,"findtime":600,"maxretry":5}}}
```

- `firewall.state`: `table` (`true` loaded / `false` missing / `null` cannot
  tell: no nft or not root), `unit` (`systemctl is-enabled` of the boot unit),
  `in_use` (the blocklist was applied on this host before). `table` `false`
  with `unit` `enabled` or `in_use` `true` means it should be there but is not.
- `drops`: per set `[packets, bytes]` since `drops_since` (epoch seconds; the
  counters reset when the ruleset is reloaded).
- `saved_at`: when `/etc/kevward/firewall.nft` (what the boot unit reloads)
  was last written.
- Any key may be `null` when it could not be read; `refresh` is `null` when
  the daily top-up did not run (table not in use, `refresh_daily = false`).
- `expiry`: the evidence blocklist's entries and when they run out.
- `fail2ban.sshd.bantime` / `findtime` / `maxretry`: seconds / seconds /
  count, from `fail2ban-client get sshd …`; absent when unreadable;
  `bantime` `-1` = permanent.

## Unheard Bell: `backup.*` (0.42.0+, #455)

Backups and restores are Unheard Bell's (`unheardbell`, a separate package).
kevward relays every `backup.*` request unparsed to
`<[backup] path> ssh-gate --role <read|operate>` (one JSON line on stdin,
one line back, byte for byte), exactly like `truthgate.*`. Unheard Bell
decides what each role may do, runs its own jobs (`backup.job.get`) and checks
a restore's `expect` against its preview's `plan.hash`.

- `[backup] path` (default `/usr/local/sbin/unheardbell`) is host-only and is
  checked before every call (root-owned, not writable by group/others, the
  same as truthgate's path): `not_installed` / `forbidden` otherwise.
- Environment: `UNHEARDBELL_GATE_CLIENT`, `UNHEARDBELL_GATE_ROLE`,
  `UNHEARDBELL_GATE_KEY_ID`. The read role runs as the console user, the
  operate role as root (as kevward's own gate does).
- Limits: `[backup] timeout_s` (30) per op; `timeout` when exceeded.
- `gate.capabilities` → `products.unheardbell`: the data of
  `backup.capabilities` (5 s limit), e.g. `{version, protocol, schema_version,
  role, ops}`; absent when it is not installed, unsafe or silent.
- ops (Unheard Bell 0.2.0): read `backup.capabilities`, `backup.status`,
  `backup.list {product}`; operate `backup.run {products?}`, `backup.verify`,
  `backup.restore.preview {product, snapshot?}`, `backup.restore.apply
  {product, snapshot, expect}`, `backup.job.get {id}`. See Unheard Bell's docs.
- kevward's report reads `unheardbell status`: LOW when a product has no
  successful backup for `[backup] max_age_h` (26), MEDIUM when its last run
  failed or it never succeeded, LOW when its last verify failed or is older
  than 8 days, LOW when no product is configured. `report.json` has `backup`
  (the status as read).

## fail2ban jails: `jails.*` (0.47.0+, #477)

The console can set up fail2ban jails beyond sshd (`kevward jails`, #472).

- `jails.plan` (read): `{"jails": [...], "plan": [{"jail", "state", "why",
  "logpath", "wanted", "what"}], "disable": "..."}`. `state`: `distro`
  (sshd, left to the distribution), `yours` (defined in the host's own
  fail2ban config; kevward leaves it alone), `enable` (in `[fail2ban] jails`,
  not written yet), `enabled`, `available` (fits, off), `not_applicable`
  (service not running, no recent log, ...), `remove` (kevward's file for a
  jail no longer in the list).
- `jails.apply` (operate): apply `[fail2ban] jails` as the host has it (the
  default list is `["sshd", "recidive"]`). Writes / removes only
  `jail.d/kevward-jail-<jail>.local`, runs `fail2ban-client -t`, reloads,
  checks each jail reads its log; on failure the old files are put back and
  `errors` says what fail2ban answered. Returns `written`, `removed`,
  `errors`, `jails`, `plan`.
- `jails.enable` (operate): `{"jails": ["postfix", "nginx-botsearch"]}`.
  Known jails only (not `sshd`); each must fit this host (`enable`, `enabled`
  or `yours` in the plan), otherwise `bad_request` with the reason. Adds them
  to `[fail2ban] jails` (config backed up like `config.set`), then applies.
- No `jails.disable`: turning a jail off weakens detection, so it stays on the
  host (`sudo kevward jails disable JAIL --yes`). `fail2ban.jails` is not
  writable by `config.set`.
- Both operate ops are recorded in the change log (`kind` `jails.apply` /
  `jails.enable`) and count as host-changing for ssh-gate source checks.

## OS upgrade diagnosis: `upgrade.check` (0.41.0+, #449)

Read-only: what an Ubuntu LTS release upgrade would change on this host.
kevward never runs the upgrade.

- `upgrade.check` (read): the last saved result, `{"content": {...},
  "generated", "mtime"}`; `not_found` before the first run. `{"mode":
  "after"}` (0.44.0+, #464) returns the last `--after` check instead.
- `upgrade.check.refresh` (operate): `{"target": "26.04"}` (default 26.04,
  the first LTS with OpenSSL 3.5; also `22.04`, `24.04`). Starts
  `kevward upgrade-check --save --to <target>` in a transient unit
  `kevward-upgrade-check-*.service` and returns at once (`started`, `unit`).
  A run takes about a minute (`dpkg --verify`; the target releases' Packages
  indexes are fetched from the host's own Ubuntu mirror and cached for 7 days).
  Same minimum interval as `report.refresh`; `conflict` when called too soon.
  `{"mode": "after"}` (0.44.0+) runs `--after`: after an upgrade, compare
  with the diagnosis saved before it. Items `after.version` (`upgraded`,
  `not_upgraded`), `after.services` (`services_stopped`(count) /
  `services_running`), `after.failed` (`units_failed` / `no_failed_units`),
  `after.repos` (`repos_disabled` / `no_repos_disabled`), `after.pqc`
  (`pqc_recheck`), `after.baseline` (`no_baseline`).
- `content`: `schema_version` 1, `host` {id, version, codename, name},
  `target`, `path` [{version, codename}] (one LTS per step), `overall`
  {effort, risk: none | small | medium | large, action, warn, unknown, ok},
  `items` (worst first), `note`.
- Each item: `id`, `status` (`action` must be dealt with first, `warn`,
  `ok`, `unknown`), `code` + `args` (word it in the console's language),
  `text` (English), `details` (lists: packages, files, units).

| `id` | codes |
|---|---|
| `path` | `lts_path`(steps, path), `upgrades_disabled`, `already_there`, `unknown_release`, `unsupported_os` |
| `software.<name>` (PHP, Python, PostgreSQL, MySQL, MariaDB, nginx, Apache, Postfix, Dovecot, OpenSSL, OpenSSH, Node.js, Redis, BIND) | `version_change`(name, current, target, path, kind), `data_migration` (PostgreSQL / MySQL / MariaDB major change: action), `version_same`, `index_unavailable` |
| `packages.removed` | `packages_removed`(count), `none_removed`, `index_unavailable` |
| `repo.<uri>` | `repo_missing_target`(uri, file, packages, missing), `repo_disabled_on_upgrade` |
| `app.<dir>` | `php_requirement_met` / `_unmet` / `_unknown`(project, require, php, laravel) — composer.json under /var/www, /srv, /home |
| `local.held` / `local.dkms` / `local.pip` / `local.built` | `packages_held`, `dkms_modules`, `system_pip`, `local_software` (and `none_held`, `no_dkms`, `no_pip`, `no_local_software`) |
| `conffiles` | `modified_conffiles`(count), `no_modified_conffiles` |
| `disk.root` / `disk.boot` | `disk_free`(free_gib, need_gib), `boot_free`(free_mib, need_mib), `disk_unknown` |
| `reboot` | `reboot_needed`(window), `truthgate_lockdown`(mode) |
| `backup` | `backup_recent`(products, max_age_h), `backup_stale`(products, max_age_h), `backup_no_products` (from Unheard Bell's status, 0.42.0+), else `backup_missing`, `backup_unverified` |
| `services` | `running_services`(count) — the units to check after each step |

## PQC Compass: `pqc.*` (#356)

When pqc-compass is installed at `[pqc] path` (default
`/opt/pqc-compass/bin/pqc-compass`; root-owned, not group/world-writable),
`gate.capabilities` adds:

```json
"pqc_compass": {"version": "0.6.0", "ops": ["pqc.report"], "schema_version": 1,
                "last_run": "2026-12-07T07:03:12+00:00", "last_run_ok": true,
                "enabled": true}
```

It is absent when pqc-compass is not installed or its path is not safe.

Separately, and also before pqc-compass is installed, `gate.capabilities`
has a top-level `pqc` (#359) so the console can tell whether `pqc.install`
would be accepted:

```json
"pqc": {"remote_install": false, "installable": false,
        "reason": "not allowed on this host: run `kevward setup --allow-pqc-install` (admin login)"}
```

`reason` (null when installable): not allowed, Python below 3.10,
python3-venv missing, or truthgate in lockdown. It is a hint computed without
running anything; `pqc.install` checks again before it acts.
`version` / `schema_version` come from the last saved result (or what
`pqc.install` recorded); `gate.capabilities` never runs pqc-compass.
`last_run` is `null` before the first run.

| op | role | args | result |
|---|---|---|---|
| `pqc.report` | read | `date`: `"latest"` (default) or `"YYYY-MM-DD"` | `{format:"json", date, path, sha256, mtime, content, dates, last_run, plan, generated, error}`; `content` (= `plan`) is pqc-compass's plan JSON unchanged; `dates` newest first; `error` is the last run's error when it failed (`content` is then the last good result) |
| `cve.check` | read | `ids`: 1–20 CVE ids | `{results:[{id, verdict, summary, packages:[{package, source, installed, fixed, fixed_by, origin, update_available, update_blocked?}], conditions:[{check, result, detail}], kev, fixed_at, data_age, note, remediations, published_mitigations}], checked_at}`; `published_mitigations` `[{source: ubuntu|cisa_kev, text}]` is others' text, display only (#419); `remediations` the `remediate.apply` ids that answer the CVE, and a package blocked by the frozen ondrej/php PPA carries `remediation`; `verdict`: `fixed` / `vulnerable` / `not_applicable` / `not_installed` / `unknown`, or `invalid` for an id that is not `CVE-YYYY-NNNN…`. Read-only (no apt update); ~25 s budget, then cached data only (0.37.0+, #413) |
| `remediate.list` | read | — | `{remediations:[{id, title, applies, reason, risk, restarts, reversible, needs, summary, treatment, next, cves, pqc_actions, plugin, primitive, args, applied}], primitives:[{plugin, primitive, title, treatment, reversible, restarts, args:{name:{type, enum?, pattern?}}}]}` (`primitives` 0.39.0+, #420); `treatment` `avoid` / `reduce` / `prepare` (prepare changes no exposure by itself; `next` names the op that completes it, e.g. `apply`), `cves` the CVEs it answers, `pqc_actions` the PQC Compass actions it carries out as `"<id>@<variant>"` (0.40.0+; values 0.40.1+, #439; one action may have several fixes): kevward's own fixes and whether each applies on this host now (0.38.0+, #416) |
| `remediate.apply` | operate | `id`; `dry_run` (bool); `undo` (bool) | dry run: `{id, applies, reason, reason_code, reason_args, reversible, risk, plan:{commands, files_changed, packages_in, packages_out, restarts, reboot?: {need: no|recommended|required, why_code?, why_args?, text}}}` (codes 0.39.0+, #428: translate by `reason_code` / `why_code`; `reason` / `text` stay English), nothing changed. Otherwise a job like `apply.start`: `{job_id, unit, id, undo, reversible, plan}`; follow it with `job.get` (`kind: "remediate"`, `result: {plan, done, verified, verify, reversible}`). `conflict` when it does not apply or apt/another job is busy; refused under truthgate lockdown without a window. Only ids from kevward's own list; no other argument is accepted (#416) |
| `pqc.install` | operate | `version` (`"0.6.0"`) | `{old, new, created, duration_s, pip_tail, refresh}` |
| `pqc.uninstall` | operate | `purge` (bool, default false) | `{removed, prefix, purged}` |
| `pqc.refresh` | operate | — | `{started, unit, running, previous_run}` |

- `pqc.report`: `not_installed` when pqc-compass is not there, `forbidden`
  when its path is unsafe, `not_found` before the first run / for a day
  without a result.
- `pqc.install` / `pqc.uninstall` need `[pqc] remote_install = true` in the
  host's config (`forbidden` otherwise, naming `kevward setup
  --allow-pqc-install`). The key is never writable through the gate; the
  admin path (`kevward setup --allow-pqc-install`, #359) sets it and installs
  `python3-venv`. `pqc.install` creates the venv with
  the system `python3 -m venv`, then `pip install --isolated pqc-compass==<version>`
  from PyPI, checks the version, byte-compiles, makes the tree root-owned and
  not group/world-writable, and starts a first run. Versions below
  `[pqc] min_version` (0.6.0): `forbidden`. Python below 3.10, no
  `python3-venv` (never apt-installed from here), or truthgate in lockdown:
  `precondition_failed`. Not on PyPI: `not_found`. One at a time: `conflict`.
- `pqc.refresh` starts `kevward pqc run` in a transient unit and returns at
  once; poll `pqc.report` (`mtime` / `last_run`). A run already going:
  `running: true`. Within `[ssh_gate] report_refresh_min_interval_s` of the
  previous `pqc.refresh` / `pqc.install`: `conflict`.
- The daily run happens inside `kevward report`; a failed or timed-out run
  keeps the previous result and `last_run.ok` is `false` with `error`.

## Signed policy: `policy.apply` (operate + signature) (#361)

Settings the console may change on every host with one signature; the gate
key alone still changes nothing. The signature is truthgate's composite
ML-DSA-65 + Ed25519 (see truthgate `docs/signing.md`: prefix, label, SHA-512
pre-hash, 1984-byte public key, 3373-byte signature, fingerprint `sha256:` +
hex of SHA-256 over the public key) with **ctx `kevward/v1/policy`**.
Verification needs `cryptography>=48` (`pip install "kevward[policy]"`).

**Trust anchor** (admin path, once): `kevward setup --trusted-signer sha256:… --fleet fr-<16 a-z0-9>`
writes `/etc/kevward/signing.toml` and creates kevward's host id
(`/var/lib/kevward/host-id`, 32 hex). `--trusted-signer` is repeatable (key
rotation); `--no-trusted-signer [sha256:…]` stops trusting one key (all
without a value) — the applied policy stays; `--clear-policy` removes it (the
last serial is kept, so an older policy cannot come back).

**Request**

```json
{"op": "policy.apply",
 "args": {"payload": "<base64 of the JSON bytes {\"set\": {...}}>", "dry_run": false},
 "signed": {"statement": "kevward-signed/v1\nkind: policy\n…",
            "public_key": "<base64, 1984 bytes>", "signature": "<base64, 3373 bytes>"}}
```

The statement (exact bytes signed; ASCII, LF after every line, these lines in
this order, each once):

```
kevward-signed/v1
kind: policy
fleet: fr-0123456789abcdef
host: *                                  (or one host id)
serial: 7
not_before: 2026-12-07T03:00:00Z
not_after: 2026-12-07T04:00:00Z
payload: sha256:<SHA-256 of the payload bytes>
```

**Keys a policy may set**: `reboot.allow`, `self_update.enabled`,
`pqc.remote_install`, `pqc.install_deps` (bool); `pqc.keep_days` (1-3650);
`report.lang` (`en`/`ja`/`de`); `pqc.auto_install` (`"0.6.0"`, not below
`pqc.min_version`, or `null` = off); `self_update.min_version`,
`pqc.min_version` (may only be raised).

`pqc.auto_install` (#363) is a desired state: when an applied policy sets it,
`policy.apply` starts `kevward pqc ensure` in a transient unit
(`kevward-pqc-install-*.service`; result key `pqc_ensure`), and each morning
report starts it again until the host has that version. `ensure` installs
like `pqc.install` (no `remote_install` needed: the signature is the
permission); with `pqc.install_deps: true` it apt-installs `python3-venv`
when missing. Its state is in `gate.capabilities.pqc`: `state` = `off` /
`installed` / `pending` (not yet, or the last attempt failed — retried) /
`unsupported` (Python below 3.10, or no python3-venv without
`pqc.install_deps`) / `held` (truthgate in lockdown), with `state_reason`,
`checked_at`, `auto_install`, `install_deps`. Any other key refuses the whole policy. A policy is the whole desired
state: a key the previous policy set and this one does not goes back to
config.toml's value.

**Checks, in order** (nothing is changed on any failure; `forbidden` +
`reason`, like truthgate): `signature_malformed`, `signature_key_not_trusted`,
`signature_invalid`, `signature_wrong_kind`, `signature_wrong_fleet`,
`signature_wrong_host`, `signature_not_yet_valid` / `signature_expired`
(`not_before − 300 s ≤ now ≤ not_after`; with `host_time`, `not_before`,
`not_after`, `clock_synchronized`, `hint`), `signature_replayed` (serial not
above the last accepted; `last_serial`), `signature_payload_mismatch`. Then
the payload: `bad_request` / `payload_malformed`, or `policy_rejected_keys`
(with `keys`). No `cryptography`: `precondition_failed` /
`signature_unsupported`.

**Result**: `{dry_run, serial, signer, fleet, accepted, keys: [{key, current,
new, accepted, reason, source, revert?}]}`; applied: also `applied, applied_at,
changes: [{key, old, new}], policy_file`. `dry_run: true` runs every check and
writes nothing.

An accepted policy replaces `/etc/kevward/policy.toml` (read over config.toml
for these keys only; a broken file is ignored, never the config), and is
recorded in the change log and syslog with `signed: true`, signer and serial.

**`gate.capabilities` → `policy`**: `{serial, signer, applied_at, fleet,
host_id, trusted_signers, accepting, signing_supported, clock_synchronized,
policy_error, keys: {"reboot.allow": {"value": true, "source":
"policy"|"config"|"default"}, …}}`. A key set by policy shadows `config.set`.

## Relay (kevward → truthgate)

An op starting with `truthgate.` is not parsed by kevward:

- The exact request bytes go to `<truthgate_path> ssh-gate --role <role>` on
  stdin (argv, no shell). The role is the role of the incoming key. truthgate
  decides what each role may do.
- Before it runs, the binary must be a regular file, and it and every parent
  directory (also after resolving symlinks) must be root-owned and not group-
  or world-writable. Otherwise `forbidden`. Missing: `not_installed`.
- The environment is clean apart from `PATH`, `LANG`,
  `TRUTHGATE_GATE_CLIENT` (client address), `TRUTHGATE_GATE_ROLE` and, when
  known, `TRUTHGATE_GATE_KEY_ID` (the `--key-name`).
- It runs in its own process group. On timeout (120 s by default) the group
  gets SIGTERM, then SIGKILL 5 s later, and the answer is `timeout`.
- stderr is discarded.
- The response must be one line holding a JSON object with a boolean `ok`, at
  most 4 MiB. It is returned byte for byte. Anything else is `internal`.
- kevward logs only the op name and the result status of a relayed op.

## Versioning

`protocol` (in `version` and `gate.capabilities`) changes only for
incompatible changes. New ops, new optional arguments, new response keys and
new error codes do not change it. Clients ignore keys they do not know.

## Test vectors

Each file in `ssh-gate-protocol/vectors/` is one case:

```json
{"name": "unknown-op", "role": "read", "gate_enabled": true,
 "request": "{\"op\":\"no.such.op\"}",
 "expect": {"ok": false, "code": "unknown_op"}}
```

- The request is given as `request` (text), `request_hex` (raw bytes), or
  `request_repeat` (`text` repeated `count` times).
- `gate_enabled: false` means the host has not turned the gate on.
- `expect` compares `ok` and `code`, and, for `ok: true`, the keys listed in
  `data_keys` and the values in `data`. `error` texts are free.

kevward runs every vector in its test suite (`tests/test_protocol_vectors.py`).
