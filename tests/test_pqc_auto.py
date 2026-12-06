# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#363: pqc.auto_install / pqc.install_deps from a signed policy."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from kevward import gate_pqc as gp
from kevward import policy as pol
from kevward.config import Config
from kevward.util import Cmd

NOW = datetime(2026, 12, 7, 7, 0, tzinfo=timezone.utc)
EXE = "/opt/pqc-compass/bin/pqc-compass"


def cfg(**pq):
    return Config.from_dict({"pqc": pq})


class Runner:
    def __init__(self, py="3.12", venv=True, apt_rc=0, pip_rc=0, got="0.6.0"):
        self.py, self.venv, self.apt_rc, self.pip_rc, self.got = py, venv, apt_rc, pip_rc, got
        self.calls = []

    def __call__(self, argv, timeout=120, env=None, clean_env=False, **k):
        self.calls.append(argv)
        s = " ".join(argv)
        if "sys.version_info" in s:
            return Cmd(0, self.py + "\n", "")
        if "import ensurepip" in s:
            return Cmd(0 if self.venv else 1, "", "")
        if argv[0] == "apt-get":
            self.venv = self.venv or self.apt_rc == 0
            return Cmd(self.apt_rc, "", "E: boom" if self.apt_rc else "")
        if "-m venv" in s:
            Path(argv[-1], "bin").mkdir(parents=True, exist_ok=True)
            Path(argv[-1], "bin", "python").write_text("")
            return Cmd(0, "", "")
        if "-m pip install" in s:
            return Cmd(self.pip_rc, "ok", "" if self.pip_rc == 0 else "ERROR: boom")
        if "pqc_compass.__version__" in s:
            return Cmd(0, self.got + "\n", "")
        return Cmd(0, "", "")


def ensure(tmp_path, c, runner, **kw):
    opts = {"now": NOW, "changes_file": tmp_path / "ch.jsonl", "runner": runner,
            "prefix": tmp_path / "opt", "state_dir": tmp_path / "pqc",
            "tg_status": lambda cfg: {"installed": False}, "harden": lambda p: None,
            "checker": lambda p: EXE, "run_after": lambda: {"ok": True}}
    opts.update(kw)
    return gp.ensure(c, **opts)


def test_off_and_install(tmp_path):
    assert ensure(tmp_path, cfg(), Runner())["state"] == "off"
    r = Runner()
    rec = ensure(tmp_path, cfg(auto_install="0.6.0"), r)
    assert rec["state"] == "installed" and rec["version"] == "0.6.0" and rec["first_run_ok"]
    assert any("pqc-compass==0.6.0" in c for c in r.calls)
    assert json.loads((tmp_path / "pqc" / "install.json").read_text())["client"] == "policy"
    log = json.loads((tmp_path / "ch.jsonl").read_text().splitlines()[-1])
    assert log["kind"] == "pqc.auto_install" and log["new"] == "0.6.0"
    # already there: nothing runs
    r2 = Runner()
    assert ensure(tmp_path, cfg(auto_install="0.6.0"), r2)["state"] == "installed"
    assert r2.calls == []
    assert not gp.needs_ensure(cfg(auto_install="0.6.0"), tmp_path / "pqc")
    assert gp.needs_ensure(cfg(auto_install="0.7.0"), tmp_path / "pqc")


@pytest.mark.parametrize("c,runner,state,words", [
    (cfg(auto_install="0.6.0"), Runner(py="3.8"), "unsupported", "3.10+"),
    (cfg(auto_install="0.6.0"), Runner(venv=False), "unsupported", "pqc.install_deps"),
    (cfg(auto_install="0.6.0", install_deps=True), Runner(venv=False, apt_rc=100), "pending",
     "apt-get"),
    (cfg(auto_install="0.6.0"), Runner(pip_rc=1), "pending", "pip failed"),
])
def test_states(tmp_path, c, runner, state, words):
    rec = ensure(tmp_path, c, runner)
    assert rec["state"] == state and words in rec["reason"], rec
    assert gp.auto_state(tmp_path / "pqc")["state"] == state


def test_install_deps_installs_venv(tmp_path):
    r = Runner(venv=False)
    rec = ensure(tmp_path, cfg(auto_install="0.6.0", install_deps=True), r)
    assert rec["state"] == "installed"
    assert ["apt-get", "install", "-y", "--no-install-recommends", "python3-venv"] in r.calls


def test_held_in_lockdown(tmp_path):
    r = Runner()
    rec = ensure(tmp_path, cfg(auto_install="0.6.0"), r, tg_status=lambda c: {
        "installed": True, "readable": True, "mode": "lockdown"})
    assert rec["state"] == "held" and "lockdown" in rec["reason"] and r.calls == []


def test_capability_state(tmp_path):
    st = tmp_path / "pqc"
    s = gp.install_status(cfg(), py=(3, 12), have_venv=lambda: True, state_dir=st)
    assert s["auto_install"] is None and s["state"] == "off"
    c = cfg(auto_install="0.6.0", remote_install=True)
    s = gp.install_status(c, py=(3, 12), have_venv=lambda: True, state_dir=st)
    assert s["state"] == "pending" and s["installable"] is True
    ensure(tmp_path, cfg(auto_install="0.6.0"), Runner(py="3.8"))
    s = gp.install_status(c, py=(3, 12), have_venv=lambda: True, state_dir=st)
    assert s["state"] == "unsupported" and "3.10+" in s["state_reason"]
    assert s["checked_at"] == "2026-12-07T07:00:00+00:00"


def test_start_ensure_unit():
    calls = []
    res = gp.start_ensure(runner=lambda a, timeout=30: calls.append(a) or Cmd(0, "", ""),
                          config_path=Path("/etc/kevward/config.toml"))
    assert res["started"] and res["unit"].startswith("kevward-pqc-install-")
    assert calls[0][-4:] == ["pqc", "ensure", "-c", "/etc/kevward/config.toml"]
    assert "--no-block" in calls[0]


def test_policy_values():
    c = Config.from_dict({})
    assert pol.check_value("pqc.auto_install", "0.6.0", "") is None
    assert pol.check_value("pqc.auto_install", None, "") is None
    assert pol.check_value("pqc.auto_install", "latest", "") is not None
    rows = {r["key"]: r for r in pol.evaluate(c, pol.normalise(
        {"pqc.auto_install": "0.5.0", "pqc.install_deps": True}))}
    assert rows["pqc.auto_install"]["accepted"] is False
    assert "min_version" in rows["pqc.auto_install"]["reason"]
    assert rows["pqc.install_deps"]["accepted"] is True
    rows = {r["key"]: r for r in pol.evaluate(c, pol.normalise({"pqc.auto_install": None}))}
    assert rows["pqc.auto_install"]["new"] == "" and rows["pqc.auto_install"]["accepted"]
    with pytest.raises(ValueError):
        Config.from_dict({"pqc": {"auto_install": "x"}})
