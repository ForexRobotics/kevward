# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#416: remediate.list / remediate.apply — kevward's own fixes."""

import json
import os
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from kevward import gate_apply as ga
from kevward import remediate as rm
from kevward import ssh_gate as g
from kevward.engine import gate_change_findings

NOW = datetime(2026, 12, 22, 0, 0, tzinfo=timezone.utc)
PPA = "deb https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble main\n"


class Runner:
    def __init__(self, on=None):
        self.calls, self.on = [], on or {}

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        for key, fn in self.on.items():
            if key in " ".join(argv):
                return fn(argv)
        return SimpleNamespace(rc=0, out="", err="")


def host(tmp_path, **kw):
    root = tmp_path / "root"
    (root / "etc/apt/sources.list.d").mkdir(parents=True)
    (root / "etc/apt/sources.list").write_text("deb http://archive.ubuntu.com/ubuntu noble main\n")
    (root / "proc").mkdir()
    (root / "proc/modules").write_text("")
    h = rm.Host(root=str(root), codename="noble", runner=kw.pop("runner", Runner()),
                state_dir=rm.Path("/var/lib/kevward/remediate"), installed={})
    for k, v in kw.items():
        setattr(h, k, v)
    return h, root


# --- apt.repo.ondrej-php-to-sury ----------------------------------------------------------

def _sury_writer(root):
    def write(argv):
        (root / "etc/apt/sources.list.d/php.sources").write_text(
            "Types: deb\nURIs: https://packages.sury.org/php/\nSuites: noble\n")
        return SimpleNamespace(rc=0, out="", err="")
    return write


def test_ppa_to_sury_apply_verify_undo(tmp_path):
    h, root = host(tmp_path)
    ppa = root / "etc/apt/sources.list.d/ondrej-ubuntu-php-noble.list"
    ppa.write_text(PPA)
    h.runner = Runner({"debsuryorg-repository-php": _sury_writer(root)})
    r = rm.REMEDIATIONS["apt.repo.ondrej-php-to-sury"]
    d = rm.dry_run(r.id, h)
    assert d["applies"] and d["plan"]["packages_in"] == ["debsuryorg-repository-php"]
    assert d["plan"]["files_changed"] == ["/etc/apt/sources.list.d/ondrej-ubuntu-php-noble.list"]
    assert h.runner.calls == []                         # a dry run runs nothing
    res = rm.execute(r.id, h, job_id="J", now=NOW)
    assert res["verified"] and not ppa.exists()
    assert ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update"] in h.runner.calls
    assert rm.REMEDIATIONS[r.id].describe(h)["applied"] is True
    assert not r.check(h)[0]                            # nothing left to do
    rm.execute(r.id, h, undo=True)
    assert ppa.read_text() == PPA
    assert any("remove" in c for c in h.runner.calls[-2])


def test_ppa_line_in_main_sources_is_commented(tmp_path):
    h, root = host(tmp_path)
    main = root / "etc/apt/sources.list"
    main.write_text("deb http://archive.ubuntu.com/ubuntu noble main\n" + PPA)
    h.runner = Runner({"debsuryorg-repository-php": _sury_writer(root)})
    rm.execute("apt.repo.ondrej-php-to-sury", h, now=NOW)
    text = main.read_text()
    assert "# disabled by kevward (#416): deb https://ppa" in text
    assert text.startswith("deb http://archive.ubuntu.com")


def test_ppa_verify_failure_is_reported_not_undone(tmp_path):
    h, root = host(tmp_path)
    (root / "etc/apt/sources.list.d/ondrej.list").write_text(PPA)
    with pytest.raises(rm.RemediateError) as e:
        rm.execute("apt.repo.ondrej-php-to-sury", h, now=NOW)  # no sury entry appears
    assert "verification failed" in e.value.args[0]
    assert e.value.args[1]["undo_available"] is True


def test_ppa_not_applicable(tmp_path):
    h, _ = host(tmp_path)
    assert rm.REMEDIATIONS["apt.repo.ondrej-php-to-sury"].check(h) == (
        False, "no ondrej/php PPA entry in the apt sources")
    h.codename = "focal"
    assert "not supported" in rm.REMEDIATIONS["apt.repo.ondrej-php-to-sury"].check(h)[1]


# --- apt.remove.unused-mod-php ---------------------------------------------------------------

def _sim(removes):
    return lambda argv: SimpleNamespace(
        rc=0, out="".join(f"Remv {p} [1]\n" for p in removes), err="")


def test_unused_mod_php(tmp_path):
    h, root = host(tmp_path, installed={"libapache2-mod-php8.2": "8.2.30-1",
                                        "nginx": "1.24"},
                   service_state={"apache2": ("inactive", "disabled")})
    h.runner = Runner({"-s remove": _sim(["libapache2-mod-php8.2"])})
    r = rm.REMEDIATIONS["apt.remove.unused-mod-php"]
    assert r.check(h)[0] is True
    h.installed = {"libapache2-mod-php8.2": "8.2.30-1"}

    def removed(argv):
        h.installed = {}
        return SimpleNamespace(rc=0, out="", err="")
    h.runner.on["remove -y"] = removed
    res = rm.execute(r.id, h, now=NOW)
    assert res["done"]["removed"] == {"libapache2-mod-php8.2": "8.2.30-1"}
    h.installed = {}
    rm.execute(r.id, h, undo=True)
    assert h.runner.calls[-1][-3:] == ["install", "-y", "libapache2-mod-php8.2"]


def test_mod_php_refusals(tmp_path):
    r = rm.REMEDIATIONS["apt.remove.unused-mod-php"]
    h, root = host(tmp_path, installed={"libapache2-mod-php8.3": "1"},
                   service_state={"apache2": ("active", "enabled")})
    assert "may be in use" in r.check(h)[1]
    h.service_state = {"apache2": ("inactive", "disabled")}
    h.runner = Runner({"-s remove": _sim(["libapache2-mod-php8.3", "php8.3-common"])})
    assert r.check(h) == (False, "removing would also remove: php8.3-common")
    (root / "etc/apache2/mods-enabled").mkdir(parents=True)
    (root / "etc/apache2/mods-enabled/php8.3.load").write_text("x")
    assert "mods-enabled" in r.check(h)[1]
    h.installed = {}
    assert r.check(h)[0] is False


# --- kernel.mitigate.tls-module ---------------------------------------------------------------

def test_tls_module(tmp_path):
    h, root = host(tmp_path)
    r = rm.REMEDIATIONS["kernel.mitigate.tls-module"]
    (root / "proc/modules").write_text("tls 151552 0 - Live 0x0\n")
    ok, why = r.check(h)
    assert ok and "loaded but unused" in why
    assert why.code == "module_loaded_unused" and why.args == {"module": "tls"}
    plan = r.plan(h)
    assert "modprobe -r tls" in plan["commands"]
    assert plan["reboot"]["need"] == "no"

    def run(argv, timeout=None):                    # #428: unload when unused
        h.runner.calls.append(argv)
        if argv[:2] == ["modprobe", "-r"]:
            (root / "proc/modules").write_text("")
        return SimpleNamespace(rc=0, out="", err="")
    h.runner = run
    h.runner.calls = []
    res = rm.execute(r.id, h, now=NOW)
    conf = root / "etc/modprobe.d/kevward-tls.conf"
    assert "install tls /bin/false" in conf.read_text()
    assert res["done"]["unloaded"] is True and res["done"]["reboot"]["need"] == "no"
    assert res["verify"].endswith("tls is not loaded")
    assert r.check(h)[1].code == "already_blocked"
    rm.execute(r.id, h, undo=True)
    assert not conf.exists()
    assert not any(c[0] == "modprobe" and "-r" not in c for c in h.runner.calls)


def test_tls_unload_busy_recommends_reboot(tmp_path):
    h, root = host(tmp_path)
    (root / "proc/modules").write_text("tls 151552 0 - Live 0x0\n")
    h.runner = Runner({"modprobe -r": lambda a: SimpleNamespace(
        rc=1, out="", err="modprobe: FATAL: Module tls is in use.")})
    res = rm.execute("kernel.mitigate.tls-module", h, now=NOW)
    assert res["verified"] is True and res["done"]["unloaded"] is False
    assert res["done"]["reboot"] == {"need": "recommended", "why_code": "module_busy",
                                     "why_args": {"module": "tls"},
                                     "text": "recommended: tls is still loaded"}


def test_reason_codes_in_list_and_dry_run(tmp_path):
    h, _ = host(tmp_path)
    ids = {r["id"]: r for r in rm.op_list(h)["remediations"]}
    assert ids["apt.repo.ondrej-php-to-sury"]["reason_code"] == "no_ppa_entry"
    assert ids["kernel.mitigate.tls-module"]["reason_code"] == "module_not_loaded"
    assert ids["kernel.mitigate.tls-module"]["reason_args"] == {"module": "tls"}
    d = rm.dry_run("apt.remove.unused-mod-php", h)
    assert d["reason_code"] == "no_module_package" and d["reason_args"] == {"module": "php"}
    u = rm.dry_run("kernel.mitigate.tls-module", h, undo=True)
    assert u["reason_code"] == "nothing_to_undo"


def test_tls_refused_when_used(tmp_path):
    h, root = host(tmp_path)
    r = rm.REMEDIATIONS["kernel.mitigate.tls-module"]
    (root / "proc/modules").write_text("tls 151552 2 - Live 0x0\n")
    assert "in use" in r.check(h)[1]
    (root / "proc/modules").write_text("")
    (root / "etc/nginx").mkdir(parents=True)
    (root / "etc/nginx/nginx.conf").write_text("ssl_conf_command Options KTLS;\n")
    assert "KTLS" in r.check(h)[1]


def test_known_sources_is_not_a_remediation():
    assert not any("known_sources" in k for k in rm.REMEDIATIONS)
    with pytest.raises(rm.RemediateError):
        rm.get("ssh_gate.known_sources.add")
    with pytest.raises(rm.RemediateError):
        rm.execute("kernel.mitigate.tls-module", rm.Host(root="/nonexistent"), undo=True)


# --- gate ops and the job ---------------------------------------------------------------------

def _cfg(tmp_path):
    p = tmp_path / "etc" / "config.toml"
    p.parent.mkdir()
    p.write_text(f'report_dir = "{tmp_path}"\n[ssh_gate]\nenabled = true\n')
    return p


def test_gate_list_and_dry_run(tmp_path):
    h, root = host(tmp_path)
    path = _cfg(tmp_path)
    resp = g.handle(b'{"op":"remediate.list"}', "read", path=path,
                    changes_file=tmp_path / "c.jsonl", op_opts={"remediate_host": h})
    ids = {r["id"]: r for r in resp["data"]["remediations"]}
    assert set(ids) == set(rm.REMEDIATIONS)
    assert ids["kernel.mitigate.tls-module"]["applies"] is True
    assert ids["apt.repo.ondrej-php-to-sury"]["needs"] == "operate"
    body = json.dumps({"op": "remediate.apply", "args": {
        "id": "kernel.mitigate.tls-module", "dry_run": True}}).encode()
    r = g.handle(body, "read", path=path, changes_file=tmp_path / "c.jsonl",
                 op_opts={"remediate_host": h})
    assert r["code"] == "forbidden"                       # operate only
    r = g.handle(body, "operate", path=path, changes_file=tmp_path / "c.jsonl",
                 op_opts={"remediate_host": h})
    assert r["ok"] and r["data"]["plan"]["files_changed"] == [
        "/etc/modprobe.d/kevward-tls.conf"]
    assert not (root / "etc/modprobe.d").exists()
    bad = json.dumps({"op": "remediate.apply", "args": {"id": "x; rm -rf /"}}).encode()
    assert g.handle(bad, "operate", path=path, changes_file=tmp_path / "c.jsonl",
                    op_opts={"remediate_host": h})["code"] == "bad_request"
    extra = json.dumps({"op": "remediate.apply", "args": {
        "id": "kernel.mitigate.tls-module", "command": "id"}}).encode()
    assert g.handle(extra, "operate", path=path, changes_file=tmp_path / "c.jsonl",
                    op_opts={"remediate_host": h})["code"] == "bad_request"


def test_gate_apply_starts_job_and_job_runs(tmp_path):
    h, root = host(tmp_path)
    path = _cfg(tmp_path)
    jobs, changes = tmp_path / "jobs", tmp_path / "c.jsonl"
    launched = []
    body = json.dumps({"op": "remediate.apply",
                       "args": {"id": "kernel.mitigate.tls-module"}}).encode()
    r = g.handle(body, "operate", path=path, changes_file=changes, client="203.0.113.5",
                 now=NOW, op_opts={"remediate_host": h, "jobs_dir": jobs,
                                   "busy": lambda: None,
                                   "launcher": lambda a, timeout=None: (
                                       launched.append(a),
                                       SimpleNamespace(rc=0, out="", err=""))[1]})
    assert r["ok"], r
    jid = r["data"]["job_id"]
    assert launched[0][-5:] == ["-c", str(path), "--yes", "--job", jid]
    assert "remediate" in launched[0] and "kernel.mitigate.tls-module" in launched[0]
    code = ga.run_remediate_job(None, "kernel.mitigate.tls-module", undo=False, job_id=jid,
                                jobs_dir=jobs, changes_file=changes, host=h,
                                window=ga._NoWindow(), redirect=False, now_fn=lambda: NOW)
    assert code == 0
    job = ga.read_job(jobs, jid)
    assert job["state"] == "succeeded" and job["result"]["verified"] is True
    recs = [json.loads(x) for x in changes.read_text().splitlines()]
    assert [x["kind"] for x in recs] == ["remediate.start", "remediate.finish"]
    fs = gate_change_findings(recs)
    assert len(fs) == 1 and "remediation kernel.mitigate.tls-module applied" in fs[0].title
    assert ga.last_apply(jobs) is None             # not an apply job


def test_job_refused_by_window(tmp_path):
    h, _ = host(tmp_path)
    jobs = tmp_path / "jobs"
    jobs.mkdir()
    ga.write_job(jobs, {"job_id": "20261222T000000Z-abcdef", "kind": "remediate",
                        "state": "starting", "client": "c"})

    class Locked:
        def acquire(self):
            return "truthgate is in lockdown"

        def release(self):
            pass
    code = ga.run_remediate_job(None, "kernel.mitigate.tls-module", undo=False,
                                job_id="20261222T000000Z-abcdef", jobs_dir=jobs,
                                changes_file=tmp_path / "c.jsonl", host=h, window=Locked(),
                                redirect=False, now_fn=lambda: NOW)
    assert code == 5
    assert not os.path.exists(os.path.join(h.root, "etc/modprobe.d/kevward-tls.conf"))


def test_sury_php_upgrade_is_security_via_cve_table():
    from kevward.integrations import php_releases

    ch = [{"pkg": "php8.3-fpm", "cur": "8.3.37-1+ubuntu24.04.1+deb.sury.org+1",
           "new": "8.3.38-1+ubuntu24.04.1+deb.sury.org+1", "security": False, "origin": "x"},
          {"pkg": "php8.3-cli", "cur": "8.3.38-1", "new": "8.3.39-1", "security": False,
           "origin": "x"}]
    php_releases.classify(ch, fetch=lambda b: None)      # php.net unreachable
    assert ch[0]["security"] is True and "CVE-2026-151113" in ch[0]["security_why"]
    assert ch[1]["security"] is False and "security_unchecked" in ch[1]


def test_treatment_next_and_cves(tmp_path):
    h, _ = host(tmp_path)
    ids = {r["id"]: r for r in rm.op_list(h)["remediations"]}
    assert ids["apt.repo.ondrej-php-to-sury"]["treatment"] == "prepare"
    assert ids["apt.repo.ondrej-php-to-sury"]["next"] == "apply"
    assert ids["apt.remove.unused-mod-php"]["treatment"] == "avoid"
    assert ids["kernel.mitigate.tls-module"]["treatment"] == "reduce"
    assert rm.for_cve("CVE-2026-145930") == ["kernel.mitigate.tls-module"]
    assert rm.for_cve("CVE-2026-23240") == ["kernel.mitigate.tls-module"]
    assert rm.for_cve("CVE-2026-151113") == ["apt.remove.unused-mod-php"]
    assert rm.dry_run("kernel.mitigate.tls-module", h)["treatment"] == "reduce"


# --- #452: php.fpm.stop-unused -------------------------------------------------------------

def _fpm_host(active="active", refs=frozenset({"8.3"})):
    calls = []

    def runner(argv, timeout=None):
        calls.append(argv)
        if argv[:2] == ["systemctl", "is-active"]:
            return SimpleNamespace(rc=0, out=active, err="")
        if argv[:2] == ["systemctl", "is-enabled"]:
            return SimpleNamespace(rc=0, out="enabled", err="")
        return SimpleNamespace(rc=0, out="", err="")

    h = rm.Host(root="/nonexistent", codename="jammy", runner=runner, installed={},
                php_referenced=None if refs is None else set(refs), php_referenced_read=True)
    return h, calls


def test_fpm_stop_unused_checks():
    r = rm.REMEDIATIONS["php.fpm.stop-unused-8.1"]
    h, _ = _fpm_host()
    ok, why = r.check(h)
    assert ok and why.code == "php_fpm_unused" and why.args["referenced"] == ["8.3"]
    assert r.plan(h)["commands"] == ["systemctl stop php8.1-fpm.service",
                                     "systemctl mask php8.1-fpm.service"]
    assert r.treatment == "avoid"
    h, _ = _fpm_host(refs={"8.1"})
    assert r.check(h)[1].code == "php_fpm_in_use"
    h, _ = _fpm_host(refs=None)
    assert r.check(h)[1].code == "webserver_config_unreadable"
    h, _ = _fpm_host(active="inactive")
    assert not r.check(h)[0]


def test_php_findings_point_at_fpm_remediation():
    from datetime import date

    from kevward.plugins.php import php_findings

    fs = php_findings("php", "8.3", ["8.1", "8.3"], {"8.3"}, [], {}, today=date(2027, 1, 5))
    eol = next(f for f in fs if f.title.startswith("PHP 8.1"))
    assert eol.remediation == "php.fpm.stop-unused-8.1" and eol.severity.name == "MEDIUM"
    unused = next(f for f in fs if "not used by the web server" in f.title)
    assert unused.remediation == "php.fpm.stop-unused-8.1"
    assert rm.REMEDIATIONS[unused.remediation].primitive == "fpm.stop-unused"
