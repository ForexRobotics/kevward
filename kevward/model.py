# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Shared data types used across plugins, reporting and the CLI."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class _StrEnum(str, Enum):
    """A str-valued enum that stringifies to its value.

    Equivalent to ``enum.StrEnum`` (3.11+) for our needs, but works on
    Python 3.10 too, which kevward supports (Ubuntu 22.04 ships 3.10).
    """

    def __str__(self) -> str:
        return self.value


class Severity(_StrEnum):
    """Severity of a finding, roughly aligned to CVSS buckets."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]


class FindingKind(_StrEnum):
    VULNERABILITY = "vulnerability"       # a known CVE / advisory
    SECURITY_UPDATE = "security_update"   # a pending security package update
    MINOR_UPGRADE = "minor_upgrade"       # a non-security minor version bump
    CONFIG = "config"                     # a hardening / misconfiguration issue


@dataclass
class Finding:
    """A single thing worth a human's attention for one service."""

    service: str
    kind: FindingKind
    severity: Severity
    title: str
    detail: str = ""
    current_version: str | None = None
    fixed_version: str | None = None
    cve: str | None = None
    # Set by the plugin when applying this fix would require a reboot.
    reboot_required: bool = False
    # An opaque, plugin-specific handle used by apply() to action this finding
    # (e.g. a package name). Not shown to users.
    ref: str | None = None
    # Every package this finding covers when it groups several binary packages
    # built from one source package (e.g. glibc -> libc6, libc-bin, locales).
    # Empty for single-package and non-package findings; then ``ref`` is used.
    packages: list[str] = field(default_factory=list)
    # A web page with the advisories for this finding (e.g. Ubuntu notices).
    url: str | None = None
    # Optional translatable title (#393): an English template with {fields}
    # and its values. ``title`` stays the English text; the report renders
    # t(title_msg, **title_args) when set.
    title_msg: str | None = None
    # Stable identity for "what changed since the previous report" (#404):
    # when set, the change tracker matches on it instead of on the title, so
    # rewording a title does not make the finding "new".
    ident: str | None = None
    # The kevward remediation that fixes this finding (#416), for remediate.apply.
    remediation: str | None = None
    title_args: dict[str, str] = field(default_factory=dict)
    # The Ubuntu Security Notice this update is, and its CVEs (#390).
    advisory: str | None = None
    cves: list[str] = field(default_factory=list)
    # A non-Ubuntu build (Surý): Ubuntu's own notice for the same CVEs, shown as
    # related only — it is not the update itself (#462).
    related_advisory: str | None = None
    # Of those CVEs (#393): Ubuntu's highest priority, and the CVSS attack
    # vectors ("network", "adjacent", "local", "physical"), most exposed first.
    priority: str | None = None
    attack_vectors: list[str] = field(default_factory=list)
    # apt origin of a pending package update, e.g. "Ubuntu:24.04/noble-security"
    # or "LP-PPA-ondrej-php:22.04/jammy" (#169). None for non-apt findings.
    origin: str | None = None
    # apt findings (#174): source package, installed version of each package
    # still to upgrade, and installed packages of the same source that are
    # already at the candidate version (a partial upgrade).
    source_package: str | None = None
    package_versions: dict[str, str] = field(default_factory=dict)
    updated_packages: list[str] = field(default_factory=list)
    # Since the previous report (#325): "new_check" | "new" | "escalated" | None,
    # and for "escalated" what it was before.
    change: str | None = None
    previous_severity: str | None = None
    previous_kind: str | None = None

    @property
    def refs(self) -> list[str]:
        """Packages ``apply()`` should act on for this finding."""
        if self.packages:
            return list(self.packages)
        return [self.ref] if self.ref else []

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["kind"] = self.kind.value
        d["severity"] = self.severity.value
        return d


@dataclass
class ActionResult:
    """Outcome of applying (or planning to apply) a change."""

    service: str
    description: str
    changed: bool = False
    dry_run: bool = False
    ok: bool = True
    output: str = ""
    reboot_required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ServiceReport:
    """Everything one plugin produced during a run."""

    service: str
    present: bool
    version: str | None = None
    findings: list[Finding] = field(default_factory=list)
    actions: list[ActionResult] = field(default_factory=list)
    error: str | None = None

    @property
    def reboot_required(self) -> bool:
        return any(f.reboot_required for f in self.findings) or any(
            a.reboot_required for a in self.actions
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "present": self.present,
            "version": self.version,
            "findings": [f.to_dict() for f in self.findings],
            "actions": [a.to_dict() for a in self.actions],
            "error": self.error,
            "reboot_required": self.reboot_required,
        }
