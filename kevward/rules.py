# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Mitigation rules as data (#421).

A rule picks one kevward primitive (#420) and its arguments for some CVEs:

    {"id": "mitigate.CVE-2026-145930.tls", "cves": ["CVE-2026-145930"],
     "plugin": "kernel", "primitive": "module.block", "args": {"module": "tls"},
     "applies_if": {"kernel_min": "4.20"}, "treatment": "reduce", "risk": "low",
     "source": "https://…", "summary": "…", "expires_when": "fixed_package_available"}

The shape is ``schemas/rule.schema.json``; this module enforces the same
constraints without a JSON-Schema dependency and then checks ``args`` against
the primitive's own schema. A rule that fails anything is dropped (and
reported) — it can never carry a command.

Rules are only taken from a verified bundle (#422); nothing here reads a
file, the network or the ssh-gate.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_ID = re.compile(r"^mitigate\.[A-Za-z0-9._-]{1,120}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_KVER = re.compile(r"^\d+\.\d+(\.\d+)?$")
_CODENAME = re.compile(r"^[a-z]{3,20}$")
_URL = re.compile(r"^https://\S{1,400}$")
_OS = re.compile(r"^[a-z]+-\d+(\.\d+)?$")
KEYS = {"id", "cves", "plugin", "primitive", "args", "applies_if", "treatment", "risk",
        "source", "summary", "expires_when", "tested"}
REQUIRED = KEYS - {"applies_if", "expires_when", "tested"}


class RuleError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    cves: list[str]
    plugin: str
    primitive: str
    args: dict
    treatment: str
    risk: str
    source: str
    summary: str
    applies_if: dict = field(default_factory=dict)
    expires_when: str = "fixed_package_available"
    tested: dict = field(default_factory=dict)


def _str(d, k, n=300) -> str:
    v = d.get(k)
    if not isinstance(v, str) or not v or len(v) > n:
        raise RuleError(f"{k} must be a non-empty string of at most {n} characters")
    if re.search(r"[\x00-\x1f\x7f]", v):
        raise RuleError(f"{k} contains control characters")
    return v


def validate(raw) -> Rule:
    """A checked Rule, or RuleError saying why not. Pure."""
    from .primitives import ArgError, get_primitive
    from .remediate import RemediateError

    if not isinstance(raw, dict):
        raise RuleError("a rule must be an object")
    extra = set(raw) - KEYS
    if extra:
        raise RuleError(f"unknown field(s): {', '.join(sorted(extra))}")
    missing = REQUIRED - set(raw)
    if missing:
        raise RuleError(f"missing field(s): {', '.join(sorted(missing))}")
    rid = _str(raw, "id", 130)
    if not _ID.match(rid):
        raise RuleError("id must look like mitigate.<name>")
    cves = raw["cves"]
    if not isinstance(cves, list) or not 1 <= len(cves) <= 20 or \
            not all(isinstance(c, str) and _CVE.match(c) for c in cves) or \
            len(set(cves)) != len(cves):
        raise RuleError("cves must be 1-20 distinct CVE ids")
    try:
        prim = get_primitive(_str(raw, "plugin", 31), _str(raw, "primitive", 61))
    except RemediateError as e:
        raise RuleError(str(e)) from None
    try:
        args = prim.validate(raw["args"])
    except ArgError as e:
        raise RuleError(f"args: {e}") from None
    if raw["treatment"] not in ("avoid", "reduce", "prepare"):
        raise RuleError("treatment must be avoid, reduce or prepare")
    if raw["risk"] not in ("low", "medium", "high"):
        raise RuleError("risk must be low, medium or high")
    src = _str(raw, "source", 408)
    if not _URL.match(src):
        raise RuleError("source must be an https:// URL")
    summary = _str(raw, "summary", 300)
    ai = raw.get("applies_if") or {}
    if not isinstance(ai, dict) or set(ai) - {"kernel_min", "kernel_max", "codenames"}:
        raise RuleError("applies_if may only hold kernel_min, kernel_max, codenames")
    for k in ("kernel_min", "kernel_max"):
        if k in ai and not (isinstance(ai[k], str) and _KVER.match(ai[k])):
            raise RuleError(f"applies_if.{k} must look like 4.20 or 6.8.0")
    if "codenames" in ai and not (isinstance(ai["codenames"], list) and all(
            isinstance(c, str) and _CODENAME.match(c) for c in ai["codenames"])):
        raise RuleError("applies_if.codenames must be a list of release codenames")
    exp = raw.get("expires_when", "fixed_package_available")
    if exp not in ("fixed_package_available", "never"):
        raise RuleError("expires_when must be fixed_package_available or never")
    tested = raw.get("tested") or {}
    if not isinstance(tested, dict) or set(tested) - {"bundle_ci_run", "os"}:
        raise RuleError("tested may only hold bundle_ci_run and os")
    if "bundle_ci_run" in tested:
        _str(tested, "bundle_ci_run", 200)
    if "os" in tested and not (isinstance(tested["os"], list) and all(
            isinstance(o, str) and _OS.match(o) for o in tested["os"])):
        raise RuleError("tested.os must look like ubuntu-24.04")
    return Rule(id=rid, cves=list(cves), plugin=prim.plugin, primitive=prim.name,
                args=args, treatment=raw["treatment"], risk=raw["risk"], source=src,
                summary=summary, applies_if=dict(ai), expires_when=exp, tested=dict(tested))


def load(raw_rules) -> tuple[list[Rule], list[dict]]:
    """(valid rules, dropped [{id, reason}]) from a bundle's rule list. Two
    rules with one id: both dropped (ambiguous). Pure."""
    good: dict[str, Rule] = {}
    dropped: list[dict] = []
    dup: set[str] = set()
    for raw in raw_rules if isinstance(raw_rules, list) else []:
        rid = raw.get("id") if isinstance(raw, dict) else None
        try:
            r = validate(raw)
        except RuleError as e:
            dropped.append({"id": str(rid)[:130] if rid else None, "reason": str(e)[:200]})
            continue
        if r.id in good or r.id in dup:
            dup.add(r.id)
            good.pop(r.id, None)
            continue
        good[r.id] = r
    dropped += [{"id": d, "reason": "duplicate id"} for d in sorted(dup)]
    return list(good.values()), dropped


def _kv(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def applies_here(rule: Rule, kernel: str | None, codename: str | None) -> tuple[bool, str]:
    """``applies_if`` against this host. Pure."""
    ai = rule.applies_if
    if "codenames" in ai and codename not in ai["codenames"]:
        return False, f"only for {', '.join(ai['codenames'])}"
    if ("kernel_min" in ai or "kernel_max" in ai) and not kernel:
        return False, "kernel version unknown"
    if "kernel_min" in ai and _kv(kernel) < _kv(ai["kernel_min"]):
        return False, f"kernel {kernel} is older than {ai['kernel_min']}"
    if "kernel_max" in ai and _kv(kernel) > _kv(ai["kernel_max"]):
        return False, f"kernel {kernel} is newer than {ai['kernel_max']}"
    return True, ""


def to_remediation(rule: Rule):
    """The remediate.apply view of a rule (#423 wires it in)."""
    from .remediate import Remediation

    return Remediation(id=rule.id, title=rule.summary, risk=rule.risk,
                       summary=rule.summary, plugin=rule.plugin, primitive=rule.primitive,
                       args=dict(rule.args), treatment=rule.treatment, cves=list(rule.cves),
                       source=rule.source)
