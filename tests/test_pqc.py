# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""PQC Compass integration (#356): run, save, summarise, ssh-gate pqc.* ops."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from kevward import gate_pqc as gp
from kevward import ssh_gate as g
from kevward.config import Config
from kevward.engine import RunResult
from kevward.integrations import pqc
from kevward.reporting.html import render
from kevward.util import BytesCmd, Cmd

NOW = datetime(2026, 12, 7, 7, 3, tzinfo=timezone.utc)
EXE = "/opt/pqc-compass/bin/pqc-compass"


def plan_doc(**over):
    doc = {
        "schema_version": 1, "kind": "plan",
        "tool": {"name": "pqc-compass", "version": "0.6.0"},
        "generated": "2026-12-07T07:03:12+00:00",
        "summary": {"L0": 1, "L1": 2, "INFO": 4},
        "posture": {},
        "actions": [
            {"id": "replace-p256-ca-chain", "kind": "fix", "title": "Switch CA (Chrome)",
             "findings": [{"target": "file:/etc/ssl/a.pem"}]},
            {"id": "renew-certificate", "kind": "fix", "title": "Renew the certificate",
             "findings": [{"target": "x"}, {"target": "y"}]},
            {"id": "watch-openssl", "kind": "watch", "title": "Watch OpenSSL"},
            {"id": "enable-hybrid-kex", "kind": "fix", "title": "Enable hybrid key exchange"},
            {"id": "fourth", "kind": "fix", "title": "Fourth"},
        ],
        "progress": {"previous_generated": "2026-12-06T07:00:00+00:00",
                     "resolved": [{}, {}], "new": [{}], "improved": []},
        "findings": [
            {"category": "validity", "algorithm": "expires 2026-12-20", "level": "INFO",
             "detail": {"not_after": "2026-12-20T00:00:00+00:00"}},
            {"category": "validity", "algorithm": "expired 2026-11-30", "level": "INFO",
             "detail": {"not_after": "2026-11-30T00:00:00+00:00"}},
            {"category": "certificate", "algorithm": "ECDSA-secp256r1", "level": "L0",
             "role": "chain", "detail": {}},
        ],
        "errors": [],
    }
    doc.update(over)
    return doc


def cfg_with(**pq):
    return Config.from_dict({"pqc": pq} if pq else {})


def ok_check(path):
    return EXE


class FakeRunner:
    """Stands in for run_bytes: writes ``doc`` to the -o path."""

    def __init__(self, doc=None, rc=0, timed_out=False, raw=None):
        self.doc, self.rc, self.timed_out, self.raw = doc, rc, timed_out, raw
        self.calls = []

    def __call__(self, argv, input_, timeout, env, kill_grace=5.0):
        self.calls.append({"argv": argv, "timeout": timeout, "env": env})
        if self.timed_out:
            return BytesCmd(124, b"", timed_out=True)
        out = Path(argv[argv.index("-o") + 1])
        if self.raw is not None:
            out.write_text(self.raw)
        elif self.doc is not None and self.rc == 0:
            out.write_text(json.dumps(self.doc))
        return BytesCmd(self.rc, b"")


# --- run / save / prune ------------------------------------------------------

def test_run_saves_dated_and_latest(tmp_path):
    r = FakeRunner(plan_doc())
    rec = pqc.run(cfg_with(), lang="ja", state_dir=tmp_path, runner=r, checker=ok_check,
                  now=NOW)
    assert rec["ok"] and rec["date"] == "2026-12-07" and rec["version"] == "0.6.0"
    argv = r.calls[0]["argv"]
    assert argv[:9] == [EXE, "plan", "--local", "-f", "json", "-q", "--lang", "ja", "-o"]
    assert "--previous" not in argv and "--" not in argv
    assert r.calls[0]["env"] == {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
                                 "HOME": str(tmp_path)}
    assert r.calls[0]["timeout"] == 600.0
    assert json.loads((tmp_path / "2026-12-07.json").read_text())["tool"]["version"] == "0.6.0"
    assert (tmp_path / "latest.json").read_bytes() == (tmp_path / "2026-12-07.json").read_bytes()
    assert pqc.last_run(tmp_path)["ok"] is True
    assert not list(tmp_path.glob(".*.run"))


def test_previous_is_the_last_earlier_day_and_targets_follow_double_dash(tmp_path):
    for d in ("2026-12-05", "2026-12-06", "2026-12-07"):
        (tmp_path / f"{d}.json").write_text("{}")
    r = FakeRunner(plan_doc())
    pqc.run(cfg_with(targets=["example.com:443"]), state_dir=tmp_path, runner=r,
            checker=ok_check, now=NOW)
    argv = r.calls[0]["argv"]
    assert argv[argv.index("--previous") + 1] == str(tmp_path / "2026-12-06.json")
    assert argv[-2:] == ["--", "example.com:443"]


@pytest.mark.parametrize("runner,err", [
    (FakeRunner(rc=3), "exited with 3"),
    (FakeRunner(timed_out=True), "timed out after 600s"),
    (FakeRunner(raw="not json"), "no valid JSON"),
])
def test_failure_keeps_previous_result(tmp_path, runner, err):
    (tmp_path / "latest.json").write_text(json.dumps(plan_doc(generated="old")))
    rec = pqc.run(cfg_with(), state_dir=tmp_path, runner=runner, checker=ok_check, now=NOW)
    assert rec["ok"] is False and err in rec["error"]
    assert json.loads((tmp_path / "latest.json").read_text())["generated"] == "old"
    assert not (tmp_path / "2026-12-07.json").exists()
    s = pqc.summarise(json.loads((tmp_path / "latest.json").read_text()), rec)
    assert s["run"]["ok"] is False and s["levels"]["L0"] == 1


def test_not_installed_disabled_and_unsafe(tmp_path):
    def missing(p):
        raise g.GateError("not_installed", "pqc-compass is not installed on this host")

    def unsafe(p):
        raise g.GateError("forbidden", "pqc-compass: directory /opt is group/world-writable")

    assert pqc.run(cfg_with(), state_dir=tmp_path, checker=missing) == {
        "skipped": "not_installed"}
    assert pqc.run(cfg_with(enabled=False), state_dir=tmp_path, checker=ok_check) == {
        "skipped": "disabled"}
    r = FakeRunner(plan_doc())
    rec = pqc.run(cfg_with(), state_dir=tmp_path, runner=r, checker=unsafe, now=NOW)
    assert rec["ok"] is False and "world-writable" in rec["error"] and not r.calls


def test_prune_keeps_keep_days(tmp_path):
    for d in ("2026-10-01", "2026-11-06", "2026-11-07", "2026-12-07"):
        (tmp_path / f"{d}.json").write_text("{}")
    (tmp_path / "latest.json").write_text("{}")
    gone = pqc.prune(30, tmp_path, NOW.date())
    assert gone == ["2026-11-06", "2026-10-01"]
    assert pqc.days(tmp_path) == ["2026-12-07", "2026-11-07"]
    assert (tmp_path / "latest.json").exists()


def test_real_subprocess_and_timeout(tmp_path):
    """run_bytes with a real (fake) pqc-compass: its own process group, killed
    on timeout."""
    exe = tmp_path / "fake-pqc"
    exe.write_text("#!/bin/sh\n"
                   "out=''\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\n"
                   "[ -n \"$SLEEP\" ] && sleep 30\n"
                   "printf '{\"schema_version\":1,\"tool\":{\"version\":\"0.6.0\"}}' > \"$out\"\n")
    exe.chmod(0o755)
    state = tmp_path / "state"
    cfg = cfg_with()
    rec = pqc.run(cfg, state_dir=state, checker=lambda p: str(exe), now=NOW)
    assert rec["ok"], rec
    cfg.pqc.timeout_s = 1        # below the config minimum, for the test only
    slow = tmp_path / "slow"
    slow.write_text(exe.read_text().replace('[ -n "$SLEEP" ] && ', ""))
    slow.chmod(0o755)
    rec = pqc.run(cfg, state_dir=state, checker=lambda p: str(slow), now=NOW)
    assert rec["ok"] is False and "timed out" in rec["error"]


# --- summary and report --------------------------------------------------------

def test_summarise():
    s = pqc.summarise(plan_doc(), {"ok": True})
    assert s["levels"] == {"L0": 1, "L1": 2, "L2": 0, "L3": 0}
    assert [a["id"] for a in s["top_actions"]] == [
        "replace-p256-ca-chain", "renew-certificate", "enable-hybrid-kex"]
    dl = {d["id"]: d for d in s["deadlines"]}
    assert dl["renew-certificate"]["count"] == 2
    assert dl["renew-certificate"]["earliest"].startswith("2026-11-30")
    assert dl["replace-p256-ca-chain"]["count"] == 1
    assert s["progress"] == {"previous_generated": "2026-12-06T07:00:00+00:00",
                             "resolved": 2, "new": 1, "improved": 0}
    assert s["version"] == "0.6.0" and s["errors"] == 0


def test_summarise_unknown_schema_and_nothing():
    s = pqc.summarise(plan_doc(schema_version=2), None)
    assert s["unsupported"] is True and "levels" not in s
    assert pqc.summarise(None, None) is None
    assert pqc.summarise(None, {"ok": False, "error": "boom"})["run"]["error"] == "boom"


@pytest.mark.host_state          # the real for_report, not conftest's stub
def test_for_report_as_root(tmp_path, monkeypatch):
    monkeypatch.setattr("kevward.util.is_root", lambda: True)
    r = FakeRunner(plan_doc())
    s = pqc.for_report(cfg_with(), lang="de", state_dir=tmp_path, runner=r, checker=ok_check)
    assert s["levels"]["L0"] == 1 and r.calls[0]["argv"][7] == "de"

    def missing(p):
        raise g.GateError("not_installed", "x")
    assert pqc.for_report(cfg_with(), lang="en", state_dir=tmp_path, checker=missing) is None
    monkeypatch.setattr("kevward.util.is_root", lambda: False)   # a manual report
    s = pqc.for_report(cfg_with(), lang="en", state_dir=tmp_path, checker=ok_check)
    assert s["levels"]["L0"] == 1 and len(r.calls) == 1


def test_report_section_rendered_and_hidden():
    res = RunResult(host="h", generated_at="2026-12-07T07:05:00+00:00", os="Ubuntu")
    assert 'data-section="pqc"' not in render(res)
    res.pqc = pqc.summarise(plan_doc(), {"ok": True})
    html = render(res, lang="ja")
    assert "ポスト量子暗号（PQC Compass）" in html
    assert "Switch CA (Chrome)" in html and "Enable hybrid key exchange" in html
    assert "Fourth" not in html and "解決 2 件" in html
    assert "color:var(--bad)" in html            # L0 highlighted
    res.pqc = {"run": {"ok": False, "error": "timed out after 600s"}}
    assert "timed out after 600s" in render(res)
    assert res.to_dict()["pqc"]["run"]["ok"] is False


# --- ssh-gate -------------------------------------------------------------------

def _gate(tmp_path, body, role="read", pqc_opts=None, extra=""):
    conf = tmp_path / "config.toml"
    conf.write_text(f'report_dir = "{tmp_path}/rep"\n[ssh_gate]\nenabled = true\n{extra}')
    raw = json.dumps(body).encode()
    return g.handle(raw, role, path=conf, changes_file=tmp_path / "changes.jsonl", now=NOW,
                    op_opts={"pqc": pqc_opts or {}})


def test_pqc_report(tmp_path):
    st = tmp_path / "pqc"
    st.mkdir()
    (st / "latest.json").write_text(json.dumps(plan_doc()))
    (st / "2026-12-06.json").write_text(json.dumps(plan_doc(generated="d6")))
    (st / "2026-12-07.json").write_text(json.dumps(plan_doc()))
    opts = {"state_dir": st, "checker": ok_check}
    r = _gate(tmp_path, {"op": "pqc.report", "args": {}}, pqc_opts=opts)
    assert r["ok"], r
    d = r["data"]
    assert d["format"] == "json" and d["date"] == "latest" and len(d["sha256"]) == 64
    assert d["content"]["tool"]["version"] == "0.6.0"
    assert d["dates"] == ["2026-12-07", "2026-12-06"]
    assert d["plan"] == d["content"] and d["generated"] == "2026-12-07T07:03:12+00:00"
    assert d["error"] is None
    (st / "last-run.json").write_text(json.dumps({"ok": False, "error": "timed out"}))
    r = _gate(tmp_path, {"op": "pqc.report", "args": {}}, pqc_opts=opts)
    assert r["data"]["error"] == "timed out" and r["data"]["plan"]["tool"]
    r = _gate(tmp_path, {"op": "pqc.report", "args": {"date": "2026-12-06"}}, pqc_opts=opts)
    assert r["data"]["content"]["generated"] == "d6"
    r = _gate(tmp_path, {"op": "pqc.report", "args": {"date": "2026-12-01"}}, pqc_opts=opts)
    assert r["code"] == "not_found"
    r = _gate(tmp_path, {"op": "pqc.report", "args": {"date": "../x"}}, pqc_opts=opts)
    assert r["code"] == "bad_request"

    def missing(p):
        raise g.GateError("not_installed", "pqc-compass is not installed on this host")
    r = _gate(tmp_path, {"op": "pqc.report"}, pqc_opts={"state_dir": st, "checker": missing})
    assert r["code"] == "not_installed"


@pytest.mark.parametrize("op", ["pqc.install", "pqc.uninstall", "pqc.refresh"])
def test_operate_ops_need_operate(tmp_path, op):
    r = _gate(tmp_path, {"op": op, "args": {"version": "0.6.0"}})
    assert r["code"] == "forbidden" and "operate" in r["error"]


class InstallRunner:
    def __init__(self, py="3.12", venv_ok=True, pip_rc=0, got="0.6.0", pip_out=""):
        self.py, self.venv_ok, self.pip_rc, self.got, self.pip_out = (
            py, venv_ok, pip_rc, got, pip_out)
        self.calls = []

    def __call__(self, argv, timeout=120, env=None, clean_env=False, **k):
        self.calls.append(argv)
        s = " ".join(argv)
        if "sys.version_info" in s:
            return Cmd(0, self.py + "\n", "")
        if "import ensurepip" in s:
            return Cmd(0 if self.venv_ok else 1, "", "No module named ensurepip")
        if "-m venv" in s:
            Path(argv[-1], "bin").mkdir(parents=True)
            Path(argv[-1], "bin", "python").write_text("")
            return Cmd(0, "", "")
        if "-m pip install" in s:
            return Cmd(self.pip_rc, self.pip_out or "Successfully installed pqc-compass-0.6.0",
                       "")
        if "pqc_compass.__version__" in s:
            return Cmd(0, self.got + "\n", "")
        return Cmd(0, "", "")


def _install_opts(tmp_path, runner, **over):
    opts = {"runner": runner, "prefix": tmp_path / "opt-pqc", "state_dir": tmp_path / "pqc",
            "tg_status": lambda cfg: {"installed": False}, "harden": lambda p: None,
            "checker": ok_check, "start": lambda cfg, **k: {"started": True, "unit": "u"}}
    opts.update(over)
    return opts


def test_install_refusals(tmp_path):
    body = {"op": "pqc.install", "args": {"version": "0.6.0"}}
    r = _gate(tmp_path, body, "operate", _install_opts(tmp_path, InstallRunner()))
    assert r["code"] == "forbidden" and "remote_install" in r["error"]
    on = "[pqc]\nremote_install = true\n"
    r = _gate(tmp_path, {"op": "pqc.install", "args": {"version": "0.5.9"}}, "operate",
              _install_opts(tmp_path, InstallRunner()), on)
    assert r["code"] == "forbidden" and "min_version" in r["error"]
    r = _gate(tmp_path, {"op": "pqc.install", "args": {"version": "latest"}}, "operate",
              _install_opts(tmp_path, InstallRunner()), on)
    assert r["code"] == "bad_request"
    lock = _install_opts(tmp_path, InstallRunner(), tg_status=lambda cfg: {
        "installed": True, "readable": True, "mode": "lockdown"})
    assert _gate(tmp_path, body, "operate", lock, on)["code"] == "precondition_failed"
    r = _gate(tmp_path, body, "operate", _install_opts(tmp_path, InstallRunner(py="3.8")), on)
    assert r["code"] == "precondition_failed" and "3.10+" in r["error"]
    r = _gate(tmp_path, body, "operate",
              _install_opts(tmp_path, InstallRunner(venv_ok=False)), on)
    assert r["code"] == "precondition_failed" and "python3-venv" in r["error"]
    r = _gate(tmp_path, body, "operate", _install_opts(tmp_path, InstallRunner(
        pip_rc=1, pip_out="ERROR: No matching distribution found for pqc-compass==0.6.0")), on)
    assert r["code"] == "not_found"
    r = _gate(tmp_path, body, "operate", _install_opts(tmp_path, InstallRunner(got="0.5.0")),
              on)
    assert r["code"] == "internal" and "0.5.0" in r["error"]


def test_install_success(tmp_path):
    run = InstallRunner()
    on = "[pqc]\nremote_install = true\n"
    r = _gate(tmp_path, {"op": "pqc.install", "args": {"version": "0.6.0"}}, "operate",
              _install_opts(tmp_path, run), on)
    assert r["ok"], r
    d = r["data"]
    assert d["new"] == "0.6.0" and d["old"] is None and d["created"] is True
    assert d["refresh"] == {"started": True, "unit": "u"}
    pip = next(c for c in run.calls if "pip" in c)
    assert pip[0] == str(tmp_path / "opt-pqc" / "bin" / "python")
    assert pip[-1] == "pqc-compass==0.6.0" and "--isolated" in pip
    assert "https://pypi.org/simple" in pip
    assert json.loads((tmp_path / "pqc" / "install.json").read_text())["version"] == "0.6.0"
    rec = json.loads((tmp_path / "changes.jsonl").read_text().splitlines()[-1])
    assert rec["kind"] == "pqc.install" and rec["new"] == "0.6.0"


def test_harden_tree(tmp_path):
    if os.geteuid() != 0:
        pytest.skip("needs root to chown")
    p = tmp_path / "v"
    (p / "bin").mkdir(parents=True)
    (p / "bin" / "x").write_text("")
    os.chmod(p / "bin", 0o777)
    os.chmod(p / "bin" / "x", 0o666)
    gp.harden_tree(p)
    assert os.stat(p / "bin").st_mode & 0o022 == 0
    assert os.stat(p / "bin" / "x").st_mode & 0o022 == 0


def test_uninstall(tmp_path):
    on = "[pqc]\nremote_install = true\n"
    prefix = tmp_path / "opt-pqc"
    (prefix / "bin").mkdir(parents=True)
    st = tmp_path / "pqc"
    st.mkdir()
    for n in ("latest.json", "2026-12-07.json", "install.json", "last-run.json"):
        (st / n).write_text("{}")
    opts = {"prefix": prefix, "state_dir": st, "owner": os.geteuid(),
            "tg_status": lambda cfg: {"installed": False}}
    r = _gate(tmp_path, {"op": "pqc.uninstall", "args": {}}, "operate", opts, on)
    assert r["ok"] and r["data"]["removed"] and not prefix.exists()
    assert (st / "latest.json").exists() and not (st / "install.json").exists()
    r = _gate(tmp_path, {"op": "pqc.uninstall", "args": {"purge": True}}, "operate", opts, on)
    assert r["ok"] and r["data"]["purged"] == 3 and not list(st.glob("*.json"))
    r = _gate(tmp_path, {"op": "pqc.uninstall", "args": {"purge": "yes"}}, "operate", opts, on)
    assert r["code"] == "bad_request"


def test_refresh_rate_limited(tmp_path):
    started = []
    opts = {"state_dir": tmp_path / "pqc", "checker": ok_check,
            "start": lambda cfg, **k: started.append(k) or {"started": True, "unit": "u1"}}
    (tmp_path / "pqc").mkdir()
    r = _gate(tmp_path, {"op": "pqc.refresh"}, "operate", opts)
    assert r["ok"] and r["data"]["started"] and started[0]["config_path"].name == "config.toml"
    r = _gate(tmp_path, {"op": "pqc.refresh"}, "operate", opts)
    assert r["code"] == "conflict"
    r = _gate(tmp_path, {"op": "pqc.refresh"}, "operate", opts, "[pqc]\nenabled = false\n")
    assert r["code"] == "precondition_failed"


def test_start_refresh_unit_is_sandboxed():
    calls = []
    res = gp.start_refresh(cfg_with(), runner=lambda argv, timeout=30: calls.append(argv)
                           or Cmd(0, "", ""), config_path=Path("/etc/kevward/config.toml"))
    argv = calls[0]
    assert res["started"] and argv[0] == "systemd-run" and "--no-block" in argv
    assert "ProtectSystem=strict" in argv and "ReadWritePaths=/var/lib/kevward" in argv
    assert argv[-4:] == ["pqc", "run", "-c", "/etc/kevward/config.toml"]


def test_capabilities_product(tmp_path):
    st = tmp_path / "pqc"
    st.mkdir()
    (st / "latest.json").write_text(json.dumps(plan_doc()))
    (st / "last-run.json").write_text(json.dumps({"time": "2026-12-07T07:03:12+00:00",
                                                  "ok": True}))
    conf = tmp_path / "config.toml"
    conf.write_text("[ssh_gate]\nenabled = true\n")

    def tg_missing(*a, **k):
        raise g.GateError("not_installed", "truthgate is not installed on this host")
    opts = {"tg_check": tg_missing, "client_status": lambda c: {"address": None},
            "pqc_cap": {"state_dir": st, "checker": ok_check}}
    r = g.handle(b'{"op":"gate.capabilities"}', "read", path=conf, op_opts=opts)
    pq = r["data"]["products"]["pqc_compass"]
    assert pq == {"version": "0.6.0", "ops": ["pqc.report"], "schema_version": 1,
                  "last_run": "2026-12-07T07:03:12+00:00", "last_run_ok": True,
                  "enabled": True}
    assert "pqc.report" in r["data"]["products"]["kevward"]["ops"]
    r = g.handle(b'{"op":"gate.capabilities"}', "operate", path=conf, op_opts=opts)
    assert r["data"]["products"]["pqc_compass"]["ops"] == [
        "pqc.report", "pqc.install", "pqc.uninstall", "pqc.refresh"]
    opts["pqc_cap"] = {"state_dir": st, "checker": tg_missing}
    r = g.handle(b'{"op":"gate.capabilities"}', "read", path=conf, op_opts=opts)
    assert "pqc_compass" not in r["data"]["products"]


def test_config_keys_and_schema():
    for bad in (["-q"], ["--root=/"], "a.b"):
        with pytest.raises(ValueError):
            Config.from_dict({"pqc": {"targets": bad}})
    with pytest.raises(ValueError):
        Config.from_dict({"pqc": {"path": "pqc-compass"}})
    assert Config.load.__self__ is Config
    flat = json.dumps(g.schema())
    assert "pqc.keep_days" in flat and "pqc.path" in flat
    assert "pqc.keep_days" in g.WRITABLE and "pqc.targets" not in g.WRITABLE
    assert g._readonly_reason("pqc.path").startswith("path")
    assert "host" in g._readonly_reason("pqc.remote_install")
