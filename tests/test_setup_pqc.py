# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#359: `kevward setup --allow-pqc-install` (admin path) and the console's
view of it (gate.capabilities ``pqc``, pqc.install's forbidden text)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from kevward import cli
from kevward import gate_pqc as gp
from kevward import setup as su
from kevward import ssh_gate as g
from kevward.config import Config
from kevward.util import Cmd

NOW = datetime(2026, 12, 7, 1, 0, tzinfo=timezone.utc)


class Runner:
    """python3 version, ensurepip import and apt-get, scripted."""

    def __init__(self, py="3.12", venv=False, apt_rc=0):
        self.py, self.venv, self.apt_rc, self.calls = py, venv, apt_rc, []

    def __call__(self, args, timeout=120, **k):
        self.calls.append(args)
        s = " ".join(args)
        if "sys.version_info" in s:
            return Cmd(0, self.py + "\n", "")
        if "import ensurepip" in s:
            return Cmd(0 if self.venv else 1, "", "")
        if args[0] == "apt-get":
            if self.apt_rc == 0:
                self.venv = True
            return Cmd(self.apt_rc, "", "" if self.apt_rc == 0 else "E: Unable to locate\n")
        return Cmd(0, "", "")


@pytest.fixture
def env(tmp_path):
    etc = tmp_path / "etc"
    (etc / "kevward").mkdir(parents=True)
    (etc / "kevward" / "config.toml").write_text(
        "[ssh_gate]\nenabled = true\n\n[report]\nlang = \"ja\"\n")

    def make(runner):
        return su.Env(etc=etc, prefix=tmp_path / "opt", changes_file=tmp_path / "ch.jsonl",
                      unit_dir=tmp_path / "units", runner=runner, now=NOW,
                      is_root=lambda: True)
    return make, etc / "kevward" / "config.toml"


def test_allow_installs_venv_and_sets_key(env):
    make, cfgp = env
    run = Runner(venv=False)
    d = su.setup(pqc_install=True, env=make(run))
    kinds = [(a["kind"], a["path"], a["action"]) for a in d["actions"]]
    assert ("pqc_deps", "python3-venv", "create") in kinds
    assert ["apt-get", "install", "-y", "--no-install-recommends", "python3-venv"] in run.calls
    c = Config.load(cfgp)
    assert c.pqc.remote_install is True
    assert c.ssh_gate.enabled is True and c.report.lang == "ja"   # other keys kept
    assert d["pqc_remote_install"] is True and d["pqc_installable"] is True
    assert d["pqc_reason"] is None
    # idempotent: nothing to install, nothing to write
    d = su.setup(pqc_install=True, env=make(Runner(venv=True)))
    assert d["changed"] is False
    assert [a["action"] for a in d["actions"]] == ["unchanged", "unchanged"]
    rec = [json.loads(ln) for ln in open(cfgp.parent.parent.parent / "ch.jsonl")]
    assert len(rec) == 1 and rec[0]["kind"] == "setup"


def test_dry_run_writes_nothing(env):
    make, cfgp = env
    run = Runner(venv=False)
    d = su.setup(pqc_install=True, dry_run=True, env=make(run))
    assert d["dry_run"] and d["pqc_remote_install"] is True
    assert {(a["kind"], a["action"]) for a in d["actions"]} == {
        ("pqc_deps", "install"), ("config", "update")}
    assert not any(c[0] == "apt-get" for c in run.calls)
    assert Config.load(cfgp).pqc.remote_install is False


def test_old_python_is_unsupported_but_allowed(env):
    make, cfgp = env
    run = Runner(py="3.8")
    d = su.setup(pqc_install=True, env=make(run))
    deps = next(a for a in d["actions"] if a["kind"] == "pqc_deps")
    assert deps["action"] == "unsupported" and "3.10+" in deps["reason"]
    assert not any(c[0] == "apt-get" for c in run.calls)
    assert d["pqc_remote_install"] is True and d["pqc_installable"] is False
    assert "3.8" in d["pqc_reason"]
    assert Config.load(cfgp).pqc.remote_install is True


def test_apt_failure_writes_no_config(env):
    make, cfgp = env
    with pytest.raises(g.GateError) as ei:
        su.setup(pqc_install=True, env=make(Runner(apt_rc=100)))
    assert ei.value.code == "internal" and "python3-venv" in ei.value.message
    assert Config.load(cfgp).pqc.remote_install is False


def test_revoke(env):
    make, cfgp = env
    su.setup(pqc_install=True, env=make(Runner(venv=True)))
    run = Runner()
    d = su.setup(pqc_install=False, env=make(run))
    assert Config.load(cfgp).pqc.remote_install is False
    assert d["pqc_remote_install"] is False and d["pqc_installable"] is False
    assert not run.calls                      # no dependency checks when revoking
    assert [(a["key"], a["action"], a["value"]) for a in d["actions"]] == [
        ("pqc.remote_install", "update", False)]


def test_cli_flags(monkeypatch, capsys):
    seen = {}

    def fake(**kw):
        seen.update(kw)
        return {"dry_run": True, "changed": False, "actions": [],
                "pqc_remote_install": kw["pqc_install"], "pqc_installable": False,
                "pqc_reason": "x"}

    monkeypatch.setattr(su, "setup", fake)
    assert cli.main(["setup", "--allow-pqc-install", "--dry-run", "--json"]) == 0
    assert seen["pqc_install"] is True
    out = json.loads(capsys.readouterr().out)
    assert out["data"]["pqc_remote_install"] is True
    cli.main(["setup", "--no-allow-pqc-install", "--dry-run"])
    assert seen["pqc_install"] is False
    assert "not allowed" in capsys.readouterr().out
    cli.main(["setup", "--self-update", "--dry-run"])
    assert seen["pqc_install"] is None
    with pytest.raises(SystemExit):
        cli.main(["setup", "--allow-pqc-install", "--no-allow-pqc-install"])


def test_install_status():
    off = Config.from_dict({})
    on = Config.from_dict({"pqc": {"remote_install": True}})
    st = gp.install_status(off, py=(3, 12), have_venv=lambda: True)
    assert st["remote_install"] is False and st["installable"] is False
    assert "--allow-pqc-install" in st["reason"]
    st = gp.install_status(on, py=(3, 12), have_venv=lambda: True)
    assert {k: st[k] for k in ("remote_install", "installable", "reason")} == {
        "remote_install": True, "installable": True, "reason": None}
    assert "3.8" in gp.install_status(on, py=(3, 8), have_venv=lambda: True)["reason"]
    assert "python3-venv" in gp.install_status(on, py=(3, 12),
                                               have_venv=lambda: False)["reason"]
    st = gp.install_status(on, truthgate_caps={"mode": "lockdown"}, py=(3, 12),
                           have_venv=lambda: True)
    assert st["installable"] is False and "lockdown" in st["reason"]


def test_capabilities_reports_pqc_status_before_install(tmp_path):
    conf = tmp_path / "config.toml"
    conf.write_text("[ssh_gate]\nenabled = true\n")

    def missing(*a, **k):
        raise g.GateError("not_installed", "not installed")
    opts = {"tg_check": missing, "client_status": lambda c: {"address": None},
            "pqc_cap": {"checker": missing, "state_dir": tmp_path},
            "pqc_status": {"py": (3, 12), "have_venv": lambda: True}}
    r = g.handle(b'{"op":"gate.capabilities"}', "operate", path=conf, op_opts=opts)
    assert "pqc_compass" not in r["data"]["products"]
    assert r["data"]["pqc"]["remote_install"] is False
    assert r["data"]["pqc"]["installable"] is False


def test_forbidden_text_names_the_setup_flag(tmp_path):
    conf = tmp_path / "config.toml"
    conf.write_text("[ssh_gate]\nenabled = true\n")
    r = g.handle(b'{"op":"pqc.install","args":{"version":"0.6.0"}}', "operate", path=conf,
                 changes_file=tmp_path / "c.jsonl", now=NOW, op_opts={"pqc": {
                     "tg_status": lambda cfg: {"installed": False}}})
    assert r["code"] == "forbidden"
    assert "kevward setup --allow-pqc-install" in r["error"]


def test_remote_install_still_not_writable_through_the_gate():
    assert "pqc.remote_install" not in g.WRITABLE
    assert "host" in g._readonly_reason("pqc.remote_install")
