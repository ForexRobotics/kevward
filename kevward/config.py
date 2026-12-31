# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Configuration loading and the safety policy.

Config is optional; sane, *safe* defaults apply when no file is present.
Format is TOML (stdlib ``tomllib`` on 3.11+, ``tomli`` backport on 3.10).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # Python 3.10: pip install tomli
    import tomli as tomllib

DEFAULT_PATHS = [
    Path("/etc/kevward/config.toml"),
    Path.home() / ".config" / "kevward" / "config.toml",
    Path("kevward.toml"),
]


@dataclass
class Policy:
    """What kevward is permitted to do. Defaults are conservative."""

    # Apply security updates when running `apply`.
    apply_security: bool = True
    # Apply non-security minor version upgrades. Off by default.
    apply_minor: bool = False
    # Allow kevward to reboot the host itself. Off by default: by default it
    # only *reports* that a reboot is required, or schedules one in a window.
    allow_reboot: bool = False
    # Maintenance window for scheduled reboots, local time "HH:MM".
    reboot_window_start: str = "04:00"
    # Services to manage. Empty = all discovered plugins.
    services: list[str] = field(default_factory=list)
    # Per-service overrides, e.g. {"nginx": {"apply_minor": true}}.
    overrides: dict[str, dict] = field(default_factory=dict)

    def for_service(self, name: str) -> Policy:
        ov = self.overrides.get(name)
        if not ov:
            return self
        merged = {**self.__dict__, **ov}
        merged.pop("overrides", None)
        return Policy(**{k: v for k, v in merged.items() if k in Policy.__annotations__})


@dataclass
class FirewallConfig:
    """Active-defense blocklist settings (see `kevward firewall`)."""

    # TTL for blocklist elements; they age out automatically.
    ttl_days: float = 14.0
    # Minimum sshd auth failures for an IP to qualify (fail2ban bans always do).
    min_sshd_failures: int = 20
    # TTL (days, 1-365) for repeat offenders: banned by fail2ban's recidive jail,
    # or with repeat_min_bans or more bans in fail2ban.log* (#470).
    repeat_ttl_days: float = 90.0
    # Ban events in fail2ban.log* that make an IP a repeat offender (#470).
    repeat_min_bans: int = 3
    # Extra CIDRs/IPs that must never be blocked (added to the built-in floor).
    allow: list[str] = field(default_factory=list)
    # Permanent operator-configured blocks (CIDR or IP, no TTL). The mirror of
    # `allow`; the allowlist still always wins over these.
    block: list[str] = field(default_factory=list)
    # Install a systemd unit so the blocklist is re-applied on boot.
    persist: bool = True
    # Top up the evidence blocklist with each daily report (new evidence added,
    # entries still backed by evidence get a fresh TTL), on hosts where
    # `firewall apply` has been used. Without it the whole list could expire
    # at once 14 days after a reboot (2026-12-05).
    refresh_daily: bool = True
    # In a multipass guest, never block the host's side of the NAT (the
    # default gateway), which `multipass shell/exec` come from (#251).
    allow_gateway: bool = True
    # Optional DNSBL cross-check (off by default -> no network call).
    check_dnsbl: bool = False
    # DNSBL zone to query (e.g. a Spamhaus DQS zone "<key>.zen.dq.spamhaus.net").
    dnsbl_zone: str = "zen.spamhaus.org"
    # Resolver to query directly (DNSBLs rate-limit per resolver; public ones are
    # blocked by Spamhaus). None = system resolver from /etc/resolv.conf.
    dnsbl_resolver: str | None = None
    # Only look up the top-N block candidates; cache results this many days.
    dnsbl_top_n: int = 10
    dnsbl_cache_days: float = 7.0


@dataclass
class AuditConfig:
    """`kevward audit` settings."""

    # Glob patterns for authorized_keys `command="..."` values that are known
    # and expected (e.g. your own report-collection key). Matching keys are not
    # reported; any other forced-command key still is.
    allowed_forced_commands: list[str] = field(default_factory=list)
    # Expected outbound connections, e.g. ["tor:9001"] (#155). Format:
    # "<process glob>:<port glob>" with an optional "@<cidr>". Matching
    # connections are not listed as "unexpected outbound" (only counted);
    # a shell-owned socket is always reported.
    allowed_outbound: list[str] = field(default_factory=list)
    # Of those, the ones that should be seen every day, e.g. ["tor:9001"]
    # (#390): idle in every report for a day or more → a LOW finding.
    expect_outbound_daily: list[str] = field(default_factory=list)


@dataclass
class UpdateConfig:
    """Newer-release notice in reports (read-only; never upgrades)."""

    # Look up the latest kevward on PyPI (cached 6h). False for air-gapped hosts.
    check: bool = True


@dataclass
class TrendsConfig:
    """CISA KEV matching (`trends`, `report --trends`)."""

    # Wall-clock budget (seconds) for the version-aware pass that looks CVEs up
    # in Ubuntu's security data. Cached CVEs cost nothing; uncached kernel CVEs
    # take ~5s each, so a cold host resolves only a handful per run at 45s.
    version_budget_s: float = 45.0
    # Upper bound on network lookups per run (cached CVEs are not counted).
    max_version_checks: int = 80
    # Lookups run this many at a time (#66). 1 restores the old sequential pass.
    fetch_workers: int = 4

    def __post_init__(self) -> None:
        # Keep a typo from hanging the daily report or disabling the pass.
        self.version_budget_s = min(max(float(self.version_budget_s), 0.0), 600.0)
        self.max_version_checks = min(max(int(self.max_version_checks), 0), 1000)
        self.fetch_workers = min(max(int(self.fetch_workers), 1), 16)


@dataclass
class AptConfig:
    """How pending apt updates are classified and installed (#169, #170)."""

    # apt origins whose updates count as security updates, as globs against
    # the origin name shown by `apt-cache policy` (e.g. "LP-PPA-ondrej-php").
    # Empty by default, so nothing is reclassified silently.
    security_origins: list[str] = field(default_factory=list)
    # Look up php.net release data (cached 12h) to tell whether a pending PHP
    # upgrade from a non-security origin (ondrej/php PPA) is a security release.
    # False for air-gapped hosts.
    php_release_check: bool = True
    # Wall-clock limit for `apt-get install` during `apply`, in seconds.
    # 0 = no limit. Clamped to 0 or 300..86400.
    install_timeout_s: int = 3600

    def __post_init__(self) -> None:
        if isinstance(self.security_origins, str):
            self.security_origins = [self.security_origins]
        self.security_origins = [str(x) for x in self.security_origins]
        t = int(self.install_timeout_s)
        self.install_timeout_s = 0 if t <= 0 else min(max(t, 300), 86400)


@dataclass
class ReportConfig:
    """HTML report options (#180)."""

    # Language of the report's frame (headings, labels, summary lines):
    # "en" (default), "ja" or "de". Finding text, JSON and CLI output stay English.
    lang: str = "en"

    def __post_init__(self) -> None:
        from .reporting.i18n import normalize

        self.lang = normalize(self.lang)  # ValueError on an unknown language


@dataclass
class SshGateConfig:
    """`kevward ssh-gate`, the forced command for console keys (#185)."""

    # Off by default. Only the host's own config can turn it on; it is never
    # writable through the gate itself.
    enabled: bool = False
    # Allow the `self.update` op (pip install kevward==X.Y.Z as root, #190).
    # A separate opt-in from `enabled`; off by default.
    self_update: bool = False
    # Lowest version self.update may install (rollback floor). Empty = the
    # first release with self.update, so a stolen key cannot roll the host
    # back to a release without the gate's safeguards.
    min_version: str = ""
    # Shortest interval between two `report.refresh` requests (#240).
    report_refresh_min_interval_s: int = 300
    # truthgate relay (#219): `truthgate.*` ops go to `<truthgate_path>
    # ssh-gate --role <role>`. A path: never writable through the gate.
    truthgate_path: str = "/usr/bin/truthgate"
    truthgate_timeout_s: int = 120
    # `gate.capabilities` asks truthgate too; the console calls it first on
    # every connection, so it has its own short limit.
    truthgate_capabilities_timeout_s: int = 5
    # Addresses / CIDRs the console may operate from without a "NEW source"
    # finding (#283), besides fail2ban's ignoreip and the firewall allowlist.
    known_sources: list[str] = field(default_factory=list)
    # "NEW source" findings name the address's network via Team Cymru's
    # whois (TCP 43, #393). Off by default: it sends the address to a third
    # party. The PTR (the host's own resolver) is always shown.
    lookup_asn: bool = False

    def __post_init__(self) -> None:
        import re

        for name, hi in (("truthgate_timeout_s", 3600),
                         ("truthgate_capabilities_timeout_s", 60)):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= hi:
                raise ValueError(f"ssh_gate.{name} must be 1-{hi}")
        if not isinstance(self.truthgate_path, str) or not self.truthgate_path.startswith("/"):
            raise ValueError("ssh_gate.truthgate_path must be an absolute path")
        import ipaddress
        if not isinstance(self.known_sources, list):
            raise ValueError("ssh_gate.known_sources must be a list of addresses / CIDRs")
        for s in self.known_sources:
            try:
                ipaddress.ip_network(str(s), strict=False)
            except ValueError:
                raise ValueError(f"ssh_gate.known_sources: not an address or CIDR: {s!r}") \
                    from None

        if not isinstance(self.enabled, bool) or not isinstance(self.self_update, bool):
            raise ValueError("ssh_gate.enabled / self_update must be true or false")
        v = self.report_refresh_min_interval_s
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 86400:
            raise ValueError("ssh_gate.report_refresh_min_interval_s must be 0-86400")
        if self.min_version and not re.fullmatch(r"\d+\.\d+\.\d+", str(self.min_version)):
            raise ValueError("ssh_gate.min_version must look like 0.17.0")


@dataclass
class PqcConfig:
    """PQC Compass (#356): kevward runs it each morning and serves its result.

    It lives in its own venv (/opt/pqc-compass); kevward only runs it and
    reads its JSON. Every key but ``keep_days`` is host-only: they change
    what is scanned or what runs as root."""

    # Run pqc-compass with each report when it is installed.
    enabled: bool = True
    # The pqc-compass to run. A path: never writable through the gate.
    path: str = "/opt/pqc-compass/bin/pqc-compass"
    # Allow ssh-gate's pqc.install / pqc.uninstall (pip as root). Off by default.
    remote_install: bool = False
    # Lowest version pqc.install may install.
    min_version: str = "0.6.0"
    # Stop a run after this many seconds (the previous result is kept).
    timeout_s: int = 600
    # Also probe these endpoints over the network (e.g. "example.com:443").
    # Empty: local configuration only.
    targets: list[str] = field(default_factory=list)
    # Keep one result per day for this many days.
    keep_days: int = 30
    # Keep this version installed (#363); "" = off. Set by a signed policy.
    auto_install: str = ""
    # May the auto install apt-install python3-venv when it is missing (#363).
    install_deps: bool = False

    def __post_init__(self) -> None:
        import re

        if not isinstance(self.enabled, bool) or not isinstance(self.remote_install, bool):
            raise ValueError("pqc.enabled / remote_install must be true or false")
        if not isinstance(self.path, str) or not self.path.startswith("/"):
            raise ValueError("pqc.path must be an absolute path")
        if not re.fullmatch(r"\d+\.\d+\.\d+", str(self.min_version)):
            raise ValueError("pqc.min_version must look like 0.6.0")
        if self.auto_install != "" and not re.fullmatch(r"\d+\.\d+\.\d+",
                                                        str(self.auto_install)):
            raise ValueError('pqc.auto_install must look like 0.6.0, or "" (off)')
        if not isinstance(self.install_deps, bool):
            raise ValueError("pqc.install_deps must be true or false")
        for name, lo, hi in (("timeout_s", 30, 7200), ("keep_days", 1, 3650)):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ValueError(f"pqc.{name} must be {lo}-{hi}")
        if not isinstance(self.targets, list):
            raise ValueError("pqc.targets must be a list of host[:port] strings")
        target = re.compile(r"(tls://|ssh://)?[A-Za-z0-9\[][A-Za-z0-9.:\[\]_-]{0,254}")
        for t in self.targets:
            # what pqc-compass takes as a target, never an option
            if not isinstance(t, str) or not target.fullmatch(t):
                raise ValueError(f"pqc.targets: not a host[:port]: {t!r}")


@dataclass
class BackupConfig:
    """Unheard Bell (#455): kevward relays ``backup.*`` to it and reads its status.
    Every key is host-only: the path runs as root, the limits decide what the
    report calls stale."""

    # The unheardbell to run. A path: never writable through the gate.
    path: str = "/usr/local/sbin/unheardbell"
    # Limit (seconds) for a relayed backup.* op; they return at once (jobs).
    timeout_s: int = 30
    # backup.capabilities runs on every gate.capabilities, so it has a short limit.
    capabilities_timeout_s: int = 5
    # The report warns when a product has no successful backup for this many hours.
    max_age_h: int = 26

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path.startswith("/"):
            raise ValueError("backup.path must be an absolute path")
        for name, lo, hi in (("timeout_s", 1, 600), ("capabilities_timeout_s", 1, 60),
                             ("max_age_h", 1, 24 * 60)):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ValueError(f"backup.{name} must be {lo}-{hi}")


#: fail2ban jails kevward knows how to enable (#472); "sshd" is the distro's own.
KNOWN_JAILS = ("sshd", "recidive", "nginx-botsearch", "nginx-http-auth", "apache-badbots",
               "apache-noscript", "apache-overflows", "php-url-fopen", "postfix",
               "postfix-sasl")


@dataclass
class Fail2banConfig:
    """Which fail2ban jails kevward enables (#472), with its own files
    jail.d/kevward-jail-<jail>.local only. A jail is written only when its service
    runs and its log file is there; a jail you define yourself is left alone."""

    # fail2ban jails to enable (#472), from the known list; see `kevward jails plan`.
    jails: list[str] = field(default_factory=lambda: ["sshd", "recidive"])

    def __post_init__(self) -> None:
        if not isinstance(self.jails, list) or not all(isinstance(j, str) for j in self.jails):
            raise ValueError("fail2ban.jails must be a list of jail names")
        bad = [j for j in self.jails if j not in KNOWN_JAILS]
        if bad:
            raise ValueError(f"fail2ban.jails: unknown jail(s) {', '.join(bad)}; known: "
                             + ", ".join(KNOWN_JAILS))


# Table name -> settings dataclass, plus top-level scalar keys (#186).
TOP_LEVEL_KEYS = ("report_dir",)


def _tables() -> dict[str, type]:
    return {
        "policy": Policy,
        "firewall": FirewallConfig,
        "audit": AuditConfig,
        "update": UpdateConfig,
        "trends": TrendsConfig,
        "apt": AptConfig,
        "report": ReportConfig,
        "ssh_gate": SshGateConfig,
        "pqc": PqcConfig,
        "backup": BackupConfig,
        "fail2ban": Fail2banConfig,
    }


def _fields(cls: type) -> list[str]:
    return [k for k in cls.__annotations__ if not k.startswith("_")]


def validate_config(data: dict) -> list[str]:
    """Warnings for keys kevward would silently ignore (#186). Pure.

    On 2026-11-22 ``allowed_outbound`` written below a new ``[report]`` table
    became ``report.allowed_outbound`` and was dropped without a word, so
    the expected tor connections showed up as "unexpected outbound". Flags
    unknown tables, unknown keys, and known keys in the wrong table (with the
    table they belong to). Loading continues: these are warnings, not errors.
    """
    tables = _tables()
    owners: dict[str, list[str]] = {}
    for tname, cls in tables.items():
        for key in _fields(cls):
            owners.setdefault(key, []).append(tname)

    def hint(key: str, here: str | None) -> str:
        homes = [f"[{t}]" for t in owners.get(key, []) if t != here]
        if key in TOP_LEVEL_KEYS and here is not None:
            homes.append("the top level (before any [table])")
        return f" — did you mean {' or '.join(homes)}?" if homes else ""

    warnings: list[str] = []
    for key, value in data.items():
        if key in tables:
            if not isinstance(value, dict):
                warnings.append(f"`{key}` should be a table ([{key}]); ignored")
                continue
            fields = _fields(tables[key])
            for sub, subval in value.items():
                if sub not in fields:
                    warnings.append(f"unknown setting `{sub}` in [{key}]; ignored"
                                    + hint(sub, key))
                elif key == "policy" and sub == "overrides" and isinstance(subval, dict):
                    pol = _fields(Policy)
                    for svc, ov in subval.items():
                        if not isinstance(ov, dict):
                            warnings.append(f"[policy.overrides.{svc}] should be a table; "
                                            "ignored")
                            continue
                        for okey in ov:
                            if okey not in pol or okey == "overrides":
                                warnings.append(f"unknown setting `{okey}` in "
                                                f"[policy.overrides.{svc}]; ignored")
        elif key in TOP_LEVEL_KEYS:
            continue
        elif key in owners:
            warnings.append(f"`{key}` is not a top-level setting; ignored" + hint(key, None))
        else:
            warnings.append(f"unknown table or setting `{key}`; ignored")
    return warnings


@dataclass
class Config:
    policy: Policy = field(default_factory=Policy)
    firewall: FirewallConfig = field(default_factory=FirewallConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    update: UpdateConfig = field(default_factory=UpdateConfig)
    trends: TrendsConfig = field(default_factory=TrendsConfig)
    apt: AptConfig = field(default_factory=AptConfig)
    report: ReportConfig = field(default_factory=ReportConfig)
    ssh_gate: SshGateConfig = field(default_factory=SshGateConfig)
    pqc: PqcConfig = field(default_factory=PqcConfig)
    backup: BackupConfig = field(default_factory=BackupConfig)
    fail2ban: Fail2banConfig = field(default_factory=Fail2banConfig)
    report_dir: Path = Path("/var/log/kevward")
    # The file actually loaded (None = built-in defaults), for display (#105).
    source: Path | None = None
    # Why that file could not be used; the config is then all defaults (#104).
    load_error: str | None = None
    # Settings in the file that were ignored (unknown / wrong table, #186).
    warnings: list[str] = field(default_factory=list)
    # Signed policy (#361): where each policy-settable key came from
    # ("policy" / "config" / "default"), and why policy.toml was not used.
    policy_source: dict = field(default_factory=dict)
    policy_error: str | None = None

    @classmethod
    def load(cls, path: str | Path | None = None) -> Config:
        """Load the first config file found, or defaults.

        Never raises on a bad file: a daily report must not silently stop
        because of a typo (#104). On any read/parse/type error the result is
        the built-in defaults with ``source`` set and ``load_error`` describing
        the problem (line/column only, never file contents). Callers decide
        what to do: read-only commands warn and continue, side-effecting
        commands refuse.
        """
        candidates = [Path(path)] if path else DEFAULT_PATHS
        for p in candidates:
            if p.is_file():
                try:
                    cfg = cls._from_file(p)
                except tomllib.TOMLDecodeError as exc:
                    cfg = cls(load_error=f"not valid TOML: {exc}")
                except (TypeError, ValueError) as exc:
                    cfg = cls(load_error=f"invalid value: {type(exc).__name__}")
                except OSError as exc:
                    cfg = cls(load_error=f"cannot read: {exc.strerror or type(exc).__name__}")
                cfg.source = p
                return cfg
        return cls()

    @classmethod
    def _from_file(cls, p: Path) -> Config:
        data = tomllib.loads(p.read_text())
        source, perr = {}, None
        from .policy import BY_CONFIG, read_policy

        for (t, k) in BY_CONFIG:
            source[f"{t}.{k}"] = "config" if k in (data.get(t) or {}) else "default"
        pol = p.parent / "policy.toml"
        if pol.is_file():          # laid over config.toml, policy keys only (#361)
            try:
                values = read_policy(pol)
                trial = {t: dict(v) if isinstance(v, dict) else v for t, v in data.items()}
                for (t, k), v in values.items():
                    trial.setdefault(t, {})[k] = v
                cls.from_dict(trial)            # a bad policy.toml never breaks config
                data = trial
                for (t, k) in values:
                    source[f"{t}.{k}"] = "policy"
            except (OSError, ValueError, TypeError) as e:
                perr = f"policy.toml ignored: {type(e).__name__}"
        cfg = cls.from_dict(data)
        cfg.policy_source, cfg.policy_error = source, perr
        return cfg

    @classmethod
    def from_dict(cls, data: dict) -> Config:
        """Build a Config from parsed TOML; ``warnings`` lists what was ignored."""
        warnings = validate_config(data)
        pol = data.get("policy", {})
        if not isinstance(pol, dict):
            pol = {}
        policy = Policy(**{k: v for k, v in pol.items() if k in Policy.__annotations__})
        cfg = cls(policy=policy, warnings=warnings)
        fw = data.get("firewall", {})
        if not isinstance(fw, dict):
            fw = {}
        cfg.firewall = FirewallConfig(
            **{k: v for k, v in fw.items() if k in FirewallConfig.__annotations__}
        )
        au = data.get("audit", {})
        if not isinstance(au, dict):
            au = {}
        cfg.audit = AuditConfig(
            **{k: v for k, v in au.items() if k in AuditConfig.__annotations__}
        )
        up = data.get("update", {})
        if not isinstance(up, dict):
            up = {}
        cfg.update = UpdateConfig(
            **{k: v for k, v in up.items() if k in UpdateConfig.__annotations__}
        )
        tr = data.get("trends", {})
        if not isinstance(tr, dict):
            tr = {}
        cfg.trends = TrendsConfig(
            **{k: v for k, v in tr.items() if k in TrendsConfig.__annotations__}
        )
        ap = data.get("apt", {})
        if not isinstance(ap, dict):
            ap = {}
        cfg.apt = AptConfig(
            **{k: v for k, v in ap.items() if k in AptConfig.__annotations__}
        )
        rp = data.get("report", {})
        if not isinstance(rp, dict):
            rp = {}
        cfg.report = ReportConfig(
            **{k: v for k, v in rp.items() if k in ReportConfig.__annotations__}
        )
        sg = data.get("ssh_gate", {})
        if not isinstance(sg, dict):
            sg = {}
        cfg.ssh_gate = SshGateConfig(
            **{k: v for k, v in sg.items() if k in SshGateConfig.__annotations__}
        )
        pq = data.get("pqc", {})
        if not isinstance(pq, dict):
            pq = {}
        cfg.pqc = PqcConfig(**{k: v for k, v in pq.items() if k in PqcConfig.__annotations__})
        bk = data.get("backup", {})
        if not isinstance(bk, dict):
            bk = {}
        cfg.backup = BackupConfig(
            **{k: v for k, v in bk.items() if k in BackupConfig.__annotations__})
        fb = data.get("fail2ban", {})
        if not isinstance(fb, dict):
            fb = {}
        cfg.fail2ban = Fail2banConfig(
            **{k: v for k, v in fb.items() if k in Fail2banConfig.__annotations__})
        if "report_dir" in data:
            cfg.report_dir = Path(data["report_dir"])
        return cfg
