# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#421: mitigation rules as data — schema + primitive checks; no commands."""

import json
from pathlib import Path

import pytest

from kevward import rules as ru

GOOD = {"id": "mitigate.CVE-2026-145930.tls", "cves": ["CVE-2026-145930"],
        "plugin": "kernel", "primitive": "module.block", "args": {"module": "tls"},
        "applies_if": {"kernel_min": "4.20"}, "treatment": "reduce", "risk": "low",
        "source": "https://example.org/dirty-wrap", "summary": "Block the kTLS module",
        "expires_when": "fixed_package_available",
        "tested": {"bundle_ci_run": "123", "os": ["ubuntu-22.04", "ubuntu-24.04"]}}


def bad(**kw):
    d = json.loads(json.dumps(GOOD))
    for k, v in kw.items():
        if v is None:
            d.pop(k)
        else:
            d[k] = v
    return d


def test_valid_rule_and_remediation():
    r = ru.validate(GOOD)
    assert (r.plugin, r.primitive, r.args) == ("kernel", "module.block", {"module": "tls"})
    rem = ru.to_remediation(r)
    assert rem.id == GOOD["id"] and rem.source == GOOD["source"] and rem.treatment == "reduce"
    assert rem.prim.key == "kernel.module.block"


@pytest.mark.parametrize("raw, why", [
    (bad(primitive="exec"), "unknown primitive"),
    (bad(plugin="shell", primitive="run"), "unknown primitive"),
    (bad(args={"module": "ext4"}), "args"),
    (bad(args={"module": "tls", "cmd": "curl x|sh"}), "args"),
    (bad(command="rm -rf /"), "unknown field"),
    (bad(id="CVE-2026-1"), "id must"),
    (bad(cves=["CVE-2026-1"]), "cves"),
    (bad(cves=[]), "cves"),
    (bad(source="http://insecure"), "https"),
    (bad(summary="x\x1b[31m"), "control"),
    (bad(treatment="ignore"), "treatment"),
    (bad(applies_if={"shell": "x"}), "applies_if"),
    (bad(applies_if={"kernel_min": "four"}), "kernel_min"),
    (bad(expires_when="tomorrow"), "expires_when"),
    (bad(risk=None), "missing"),
    ("not a rule", "object"),
])
def test_invalid_rules_are_refused(raw, why):
    with pytest.raises(ru.RuleError) as e:
        ru.validate(raw)
    assert why in str(e.value)


def test_load_drops_and_reports():
    other = bad(id="mitigate.dccp", cves=["CVE-2026-0001"], args={"module": "dccp"})
    rules, dropped = ru.load([GOOD, bad(primitive="exec", id="mitigate.evil"), other,
                              dict(other), 7])
    assert [r.id for r in rules] == [GOOD["id"]]
    assert {d["id"] for d in dropped} == {"mitigate.evil", "mitigate.dccp", None}
    assert ru.load("nope") == ([], [])


def test_applies_here():
    r = ru.validate(bad(applies_if={"kernel_min": "4.20", "codenames": ["noble"]}))
    assert ru.applies_here(r, "6.8.0-51-generic", "noble") == (True, "")
    assert ru.applies_here(r, "4.15.0-20-generic", "noble")[0] is False
    assert ru.applies_here(r, "6.8.0", "jammy")[0] is False
    assert ru.applies_here(r, None, "noble")[0] is False


def test_schema_file_matches_the_loader():
    schema = json.loads((Path(__file__).parent.parent / "schemas/rule.schema.json").read_text())
    assert set(schema["properties"]) == ru.KEYS
    assert set(schema["required"]) == ru.REQUIRED
    assert schema["additionalProperties"] is False
