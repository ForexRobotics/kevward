# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#190: ssh-gate self.update, with a fake pip runner (no network, no root)."""

from __future__ import annotations

import fcntl
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from kevward import __version__, engine
from kevward import ssh_gate as g
from kevward.config import Config
from kevward.util import Cmd

NOW = datetime(2026, 11, 22, 5, 0, 0, tzinfo=timezone.utc)
VENV = Path(sys.prefix)          # the test venv stands in for /opt/kevward
IN_VENV = sys.prefix != getattr(sys, "base_prefix", sys.prefix)


def cfg(self_update=True, min_version=""):
    return Config.from_dict({"ssh_gate": {"enabled": True, "self_update": self_update,
                                          "min_version": min_version}})


PIP_OK = Cmd(0, "Successfully installed kevward-9.9.9\n", "")


class FakeRunner:
    def __init__(self, pip=PIP_OK, version=None):
        self.pip, self.version, self.calls = pip, version, []

    refresh = Cmd(0, '{"ok":true,"data":{"dry_run":false,"changed":true,"actions":'
                     '[{"kind":"refresh","path":"/x","action":"update",'
                     '"messages":["updated /x"]}]}}', "")

    def __call__(self, args, timeout=120, env=None, clean_env=False):
        self.calls.append((args, timeout, env, clean_env))
        if args[1:4] == ["-I", "-m", "pip"]:
            return self.pip
        if args[1:6] == ["-I", "-m", "kevward.cli", "setup", "--refresh"]:
            return self.refresh
        want = args and self.calls[0][0][-1].split("==")[1]
        return self.version or Cmd(0, f"kevward {want}\n", "")


def run(tmp_path, args, c=None, runner=None, prefix=VENV):
    runner = runner or FakeRunner()
    data = g.op_self_update(c or cfg(), args, changes_file=tmp_path / "ch.jsonl",
                            client="203.0.113.5", now=NOW, runner=runner, prefix=prefix,
                            lock_path=tmp_path / "lock")
    return data, runner


needs_venv = pytest.mark.skipif(not IN_VENV, reason="tests run outside a venv")


@needs_venv
def test_update_happy_path_and_record(tmp_path):
    data, r = run(tmp_path, {"version": "99.0.0"})
    assert data["old"] == __version__ and data["new"] == "99.0.0"
    assert data["downgrade"] is False and "Successfully installed" in data["pip_tail"]
    args, timeout, env, clean = r.calls[0]
    assert args[0] == str(VENV / "bin" / "python")
    assert args[-1] == "kevward==99.0.0" and "--isolated" in args
    assert "--index-url" in args and "https://pypi.org/simple" in args
    assert timeout == g.UPDATE_TIMEOUT_S and clean is True
    assert env["PIP_CONFIG_FILE"] == "/dev/null" and not any(
        k.startswith("PIP_") and k != "PIP_CONFIG_FILE" for k in env)
    # never bin/kevward: truthgate's self_update window does not let the unit
    # run files it has just written (12/6)
    assert r.calls[1][0] == [str(VENV / "bin" / "python"), "-I", "-m", "kevward.cli", "--version"]
    assert not any(c[0][0].endswith("/bin/kevward") for c in r.calls)
    rec = json.loads((tmp_path / "ch.jsonl").read_text())
    assert rec["kind"] == "self.update" and rec["new"] == "99.0.0"
    [f] = engine.gate_change_findings([rec])
    assert f"kevward updated {__version__} → 99.0.0 via ssh-gate" in f.title
    assert "203.0.113.5" in f.title


@needs_venv
def test_downgrade_flag_and_floor(tmp_path):
    c = cfg(min_version="0.17.0")
    data, _ = run(tmp_path, {"version": "0.17.0"}, c=c)
    assert data["downgrade"] is (g._vtuple("0.17.0") < g._vtuple(__version__))
    with pytest.raises(g.GateError) as e:
        run(tmp_path, {"version": "0.16.0"}, c=c)
    assert e.value.code == "forbidden" and "minimum 0.17.0" in e.value.message
    with pytest.raises(g.GateError) as e:   # default floor: the first release with the op
        run(tmp_path, {"version": "0.15.0"})
    assert e.value.code == "forbidden"


@pytest.mark.parametrize("v", ["latest", "1.0", "1.0.0rc1", "1.0.0 ; rm", "", None, 1,
                               "../1.0.0", "1.0.0\n"])
def test_bad_versions(tmp_path, v):
    with pytest.raises(g.GateError) as e:
        run(tmp_path, {"version": v})
    assert e.value.code == "bad_request"


def test_opt_in_and_venv_required(tmp_path):
    with pytest.raises(g.GateError) as e:
        run(tmp_path, {"version": "99.0.0"}, c=cfg(self_update=False))
    assert e.value.code == "forbidden" and "self_update" in e.value.message
    with pytest.raises(g.GateError) as e:
        run(tmp_path, {"version": "99.0.0"}, prefix=tmp_path / "opt-kevward")
    assert e.value.code == "forbidden" and "not a venv install" in e.value.message


@needs_venv
def test_pip_failures_and_version_check(tmp_path):
    nf = Cmd(1, "", "ERROR: No matching distribution found for kevward==99.0.0\n")
    with pytest.raises(g.GateError) as e:
        run(tmp_path, {"version": "99.0.0"}, runner=FakeRunner(pip=nf))
    assert e.value.code == "not_found"
    with pytest.raises(g.GateError) as e:
        run(tmp_path, {"version": "99.0.0"}, runner=FakeRunner(pip=Cmd(1, "", "boom\n")))
    assert e.value.code == "internal" and "boom" in e.value.message
    with pytest.raises(g.GateError) as e:
        run(tmp_path, {"version": "99.0.0"}, runner=FakeRunner(pip=Cmd(124, "", "")))
    assert e.value.code == "internal" and "timed out" in e.value.message
    with pytest.raises(g.GateError) as e:
        run(tmp_path, {"version": "99.0.0"},
            runner=FakeRunner(version=Cmd(0, "kevward 0.16.0\n", "")))
    assert e.value.code == "internal" and "not 99.0.0" in e.value.message
    assert not (tmp_path / "ch.jsonl").exists()


@needs_venv
def test_lock_conflict_and_unchanged(tmp_path):
    with open(tmp_path / "lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(g.GateError) as e:
            run(tmp_path, {"version": "99.0.0"})
        assert e.value.code == "conflict"
    data, r = run(tmp_path, {"version": __version__}, c=cfg(min_version="0.1.0"))
    assert data["unchanged"] is True
    assert [c[0][4:] for c in r.calls] == [["setup", "--refresh", "--json"]]   # #235
    assert data["post"] == {"refresh": "ok", "messages": ["updated /x"]}


@needs_venv
def test_update_runs_new_versions_refresh(tmp_path):
    data, r = run(tmp_path, {"version": "99.0.0"})
    last = r.calls[-1]
    assert last[0] == g.kevward_cmd(VENV, "setup", "--refresh", "--json")
    assert last[3] is True and data["post"]["refresh"] == "ok"


@needs_venv
def test_refresh_failure_is_reported_not_fatal(tmp_path):
    fr = FakeRunner()
    fr.refresh = Cmd(2, '{"ok":false,"error":"refresh: needs root","code":"internal"}', "")
    data, _ = run(tmp_path, {"version": "99.0.0"}, runner=fr)
    assert data["new"] == "99.0.0"
    assert data["post"] == {"refresh": "failed", "error": "refresh: needs root"}
    fr.refresh = Cmd(1, "", "Traceback …")
    data, _ = run(tmp_path, {"version": "99.0.0"}, runner=fr)
    assert data["post"]["refresh"] == "failed" and "Traceback" in data["post"]["error"]


def test_through_handle_roles_and_version_op(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text("[ssh_gate]\nenabled = true\n")
    req = json.dumps({"op": "self.update", "args": {"version": "99.0.0"}}).encode()
    r = g.handle(req, "read", path=p, changes_file=tmp_path / "c")
    assert r["code"] == "forbidden" and "operate" in r["error"]
    r = g.handle(req, "operate", path=p, changes_file=tmp_path / "c")
    assert r["code"] == "forbidden" and "self_update" in r["error"]
    v = g.handle(b'{"op":"version"}', "operate", path=p)["data"]
    assert "self.update" in v["ops"] and v["self_update"] is False
    assert v["min_version"] == g.SELF_UPDATE_SINCE and v["install"]["method"] in ("venv",
                                                                                  "other")


def test_config_validation(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('[ssh_gate]\nmin_version = "latest"\n')
    assert Config.load(p).load_error
    p.write_text('[ssh_gate]\nself_update = "yes"\n')
    assert Config.load(p).load_error
    p.write_text('[ssh_gate]\nself_update = true\nmin_version = "0.17.0"\n')
    c = Config.load(p)
    assert c.load_error is None and c.ssh_gate.self_update is True


# --- #228: no .pyc written at run time ---------------------------------------------

def test_package_never_writes_bytecode():
    import sys

    import kevward  # noqa: F401
    assert sys.dont_write_bytecode is True


@needs_venv
def test_update_byte_compiles_inside_the_update(tmp_path):
    _data, r = run(tmp_path, {"version": "99.0.0"})
    cmds = [c[0] for c in r.calls]
    comp = [c for c in cmds if c[1:4] == ["-I", "-m", "compileall"]]
    assert comp and cmds.index(comp[0]) < cmds.index(
        [str(VENV / "bin" / "python"), "-I", "-m", "kevward.cli", "setup", "--refresh", "--json"])


# --- in a transient unit when truthgate is installed (12/5) ------------------------------

class UnitRunner:
    def __init__(self, out, rc=0):
        self.out, self.rc, self.calls = out, rc, []

    def __call__(self, args, timeout=120, env=None, clean_env=False):
        self.calls.append(args)
        return Cmd(self.rc, self.out, "")


@needs_venv
def test_update_runs_in_its_own_unit(tmp_path):
    win = {"opened_by": "kevward", "unit": "u", "closed": {"selfcheck_ok": True}}
    r = UnitRunner("pip noise\n" + json.dumps(
        {"ok": True, "data": {"duration_s": 12.5, "pip_tail": "ok", "post": {"ok": True},
                              "window": win}}) + "\n")
    data = g.op_self_update(cfg(), {"version": "9.9.9"}, changes_file=tmp_path / "ch.jsonl",
                            client="203.0.113.5", now=NOW, runner=r, prefix=VENV,
                            lock_path=tmp_path / "lock", config_path=Path("/etc/k.toml"),
                            in_unit=True)
    argv = r.calls[0]
    assert argv[0] == "systemd-run" and "--wait" in argv and "--pipe" in argv
    assert any(a.startswith("--unit=kevward-self-update-") and a.endswith(".service")
               for a in argv)
    assert argv[-5:] == ["self-update-run", "--version", "9.9.9", "-c", "/etc/k.toml"]
    assert data["new"] == "9.9.9" and data["window"] == win
    assert data["unit"].startswith("kevward-self-update-")
    rec = json.loads((tmp_path / "ch.jsonl").read_text().splitlines()[-1])
    assert rec["kind"] == "self.update" and rec["new"] == "9.9.9"


@needs_venv
@pytest.mark.parametrize("out,rc,code", [
    (json.dumps({"ok": False, "error": "truthgate is in lockdown and …", "code": "forbidden"}),
     5, "forbidden"),
    (json.dumps({"ok": False, "error": "kevward 9.9.9 is not on PyPI", "code": "not_found"}),
     2, "not_found"),
    ("Failed to start transient service unit", 1, "internal"),
])
def test_unit_errors(tmp_path, out, rc, code):
    with pytest.raises(g.GateError) as e:
        g.op_self_update(cfg(), {"version": "9.9.9"}, changes_file=tmp_path / "ch.jsonl",
                         client="x", now=NOW, runner=UnitRunner(out, rc), prefix=VENV,
                         lock_path=tmp_path / "lock", in_unit=True)
    assert e.value.code == code
    assert not (tmp_path / "ch.jsonl").exists()           # nothing recorded on failure


class _Win:
    def __init__(self, why=None):
        self.why, self.released, self.info = why, False, None

    def acquire(self):
        return self.why

    def release(self):
        self.released = True
        self.info = {"opened_by": "kevward", "closed": {"selfcheck_ok": True}}
        return self.info


def _run_cli(monkeypatch, capsys, win, install):
    from kevward import cli
    monkeypatch.setattr("kevward.util.is_root", lambda: True)
    args = cli.build_parser().parse_args(["self-update-run", "--version", "9.9.9"])
    rc = cli.cmd_self_update_run(args, window=lambda c, u: win, install=install,
                                 unit="kevward-self-update-x.service")
    return rc, json.loads(capsys.readouterr().out.strip().splitlines()[-1])


def test_self_update_run_inside_the_window(monkeypatch, capsys):
    order = []
    win = _Win()
    rc, doc = _run_cli(monkeypatch, capsys, win,
                       lambda want: order.append(want) or {"duration_s": 1.0, "post": {},
                                                           "pip_tail": "", "_out": "x"})
    assert rc == 0 and doc["ok"] and order == ["9.9.9"] and win.released
    assert doc["data"]["window"]["closed"]["selfcheck_ok"] is True and "_out" not in doc["data"]


def test_self_update_run_refused_installs_nothing(monkeypatch, capsys):
    done = []
    rc, doc = _run_cli(monkeypatch, capsys, _Win("truthgate is in lockdown and …"),
                       lambda want: done.append(want))
    assert rc == 5 and doc["code"] == "forbidden" and not done


def test_self_update_run_closes_window_after_failure(monkeypatch, capsys):
    win = _Win()

    def boom(want):
        raise g.GateError("internal", "pip failed: x")
    rc, doc = _run_cli(monkeypatch, capsys, win, boom)
    assert rc == 2 and doc["code"] == "internal" and win.released and doc["window"]



def test_kevward_cmd_runs_the_new_code_without_bin_kevward(tmp_path):
    """`python -I -m kevward.cli --version` prints what `kevward --version` does."""
    import subprocess

    assert g.kevward_cmd(Path("/opt/kevward"), "--version") == [
        "/opt/kevward/bin/python", "-I", "-m", "kevward.cli", "--version"]
    out = subprocess.run([sys.executable, "-I", "-m", "kevward.cli", "--version"],
                         capture_output=True, text=True, cwd=tmp_path, check=True).stdout
    assert out.strip() == f"kevward {__version__}"
