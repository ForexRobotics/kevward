# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#455: Unheard Bell — backup.* relay, report findings, upgrade-check."""

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from kevward import ssh_gate as g
from kevward import upgrade_check as uc
from kevward.config import BackupConfig, Config
from kevward.integrations import unheardbell as ub
from kevward.policy import KEYS
from kevward.util import BytesCmd

NOW = datetime(2026, 12, 26, 1, 0, 0, tzinfo=timezone.utc)
T = NOW.timestamp()
EXE = "/usr/local/sbin/unheardbell"


class FakeRunner:
    def __init__(self, out=b'{"ok":true,"data":{"job_id":"j1"}}\n', timed_out=False):
        self.out, self.timed_out, self.calls = out, timed_out, []

    def __call__(self, argv, input_, timeout, env, kill_grace=5.0):
        self.calls.append((argv, input_, timeout, env))
        return BytesCmd(124 if self.timed_out else 0, b"" if self.timed_out else self.out,
                        timed_out=self.timed_out)


@pytest.fixture
def env(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('[ssh_gate]\nenabled = true\n')
    return path, tmp_path / "changes.jsonl"


def call(env, raw, role="read", runner=None, check=lambda p, product=None: EXE):
    path, changes = env
    if isinstance(raw, dict):
        raw = json.dumps(raw).encode()
    resp = g.handle(raw, role, path=path, changes_file=changes, client="203.0.113.5",
                    now=NOW, op_opts={"ub_runner": runner, "ub_check": check})
    return resp, g.dumps(resp)


def test_relay_passes_bytes_role_and_env(env, monkeypatch):
    monkeypatch.setattr(g, "_KEY", "console-operate")
    run = FakeRunner()
    raw = (b'{"op":"backup.restore.apply","args":{"product":"hokaku-app",'
           b'"snapshot":"56e2070a","expect":"0123456789abcdef"}}')
    resp, line = call(env, raw, role="operate", runner=run)
    assert line == '{"ok":true,"data":{"job_id":"j1"}}\n'          # byte for byte
    argv, input_, timeout, e = run.calls[0]
    assert argv == [EXE, "ssh-gate", "--role", "operate"] and input_ == raw
    assert timeout == 30
    assert e["UNHEARDBELL_GATE_ROLE"] == "operate"
    assert e["UNHEARDBELL_GATE_CLIENT"] == "203.0.113.5"
    assert e["UNHEARDBELL_GATE_KEY_ID"] == "console-operate"


def test_relay_errors(env):
    def missing(p, product=None):
        raise g.GateError("not_installed", "unheardbell is not installed on this host")
    resp, _ = call(env, {"op": "backup.status"}, check=missing)
    assert resp["code"] == "not_installed"
    resp, _ = call(env, {"op": "backup.status"}, runner=FakeRunner(timed_out=True))
    assert resp["code"] == "timeout"
    resp, _ = call(env, {"op": "backup.status"}, runner=FakeRunner(b"not json\n"))
    assert resp["code"] == "internal"


def test_capability_under_products():
    cfg = Config()
    data = {"version": "0.2.0", "protocol": 1, "schema_version": 1, "role": "read",
            "ops": ["backup.status", "backup.list"]}
    run = FakeRunner(json.dumps({"ok": True, "data": data}).encode() + b"\n")
    assert ub.capability("read", cfg, client="x", key=None, runner=run,
                         check=lambda p, product=None: EXE) == data
    assert run.calls[0][2] == 5
    assert ub.capability("read", cfg, client="x", key=None, runner=FakeRunner(b"x\n"),
                         check=lambda p, product=None: EXE) is None


def prod(name="hokaku-app", age_h=2.0, result="ok", verify=None, **lb):
    p = {"product": name, "host": "hokaku3",
         "last_backup": {"at": "2026-12-26T04:00:43+09:00", "at_epoch": T - age_h * 3600,
                         "result": result, **lb}}
    if verify:
        p["last_verify"] = verify
    return p


def titles(st):
    return [(f.severity.name, f.title) for f in ub.findings(st, Config(), now=T)]


def test_findings():
    assert ub.findings(None, Config(), now=T) == []
    ok = titles({"schema_version": 1, "products": [prod()]})       # #467: say it is fine
    assert len(ok) == 1 and ok[0][0] == "INFO" and ok[0][1].startswith("backup ok")
    fs = ub.findings({"products": [prod()]}, Config(), now=T)
    assert "hokaku-app" in fs[0].detail and fs[0].ident == "backup:ok"
    assert titles({"schema_version": 1, "products": [prod(age_h=30)]}) == \
        [("LOW", "no successful backup of hokaku-app for 30 h")]
    assert titles({"products": [prod(result="fail", failed_at="x", error="store down")]})[0] \
        == ("MEDIUM", "backup of hokaku-app failed")
    never = {"products": [{"product": "system", "last_backup": {}}]}
    assert titles(never) == [("MEDIUM", "system has never been backed up")]
    assert titles({"products": []}) == [("LOW", "unheardbell is installed but backs up "
                                         "no product")]
    old = {"at": "2026-12-10T05:00:00+09:00", "result": "ok"}
    assert titles({"products": [prod(verify=old)]})[0][1].startswith(
        "hokaku-app's backups not verified for")
    bad = {"at": "2026-12-25T05:00:00+09:00", "result": "fail"}
    assert titles({"products": [prod(verify=bad)]}) == [
        ("LOW", "verify of hokaku-app's backups failed")]
    assert titles({"error": "boom"})[0] == (
        "MEDIUM", "backup status unavailable: unheardbell could not be read")


def test_status_runs_checked_binary():
    out = json.dumps({"schema_version": 1, "products": [prod()]})
    calls = []

    def runner(argv, timeout=None):
        calls.append(argv)
        return SimpleNamespace(rc=0, out=out, err="")

    st = ub.status(Config(), runner=runner, check=lambda p, product=None: EXE)
    assert calls == [[EXE, "status"]] and st["products"][0]["product"] == "hokaku-app"

    def missing(p, product=None):
        raise g.GateError("not_installed", "x")
    assert ub.status(Config(), runner=runner, check=missing) is None


def test_upgrade_check_backup_item(tmp_path, monkeypatch):
    monkeypatch.setattr(ub, "time", SimpleNamespace(time=lambda: T))   # fixed "now"
    cfg = Config()
    env = uc.Env(root=str(tmp_path))
    st = {"schema_version": 1, "products": [prod(), prod("system", age_h=1)]}
    it = uc.check_backup(env, cfg, status=lambda c: st)
    assert it["status"] == "ok" and it["code"] == "backup_recent"
    st["products"][1] = prod("system", age_h=40)
    it = uc.check_backup(env, cfg, status=lambda c: st)
    assert it["code"] == "backup_stale" and it["args"]["products"] == ["system"]


def test_config_host_only():
    assert Config().backup.path == EXE and Config().backup.max_age_h == 26
    with pytest.raises(ValueError):
        BackupConfig(path="relative")
    with pytest.raises(ValueError):
        BackupConfig(max_age_h=0)
    assert not any(k.startswith("backup.") for k in KEYS)               # not by policy
    keys = {k["key"]: k for k in g.schema()["keys"]}
    assert keys["backup.path"]["writable"] is False
    assert keys["backup.path"]["readonly_reason"].startswith("path")
    assert keys["backup.max_age_h"]["readonly_reason"].startswith("what runs as root")
