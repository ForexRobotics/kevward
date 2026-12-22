# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#420: mitigation primitives — bounded arguments, check/apply/verify/health/undo."""

from types import SimpleNamespace

import pytest

from kevward import primitives as pr
from kevward import remediate as rm


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        return SimpleNamespace(rc=0, out="", err="")


def host(tmp_path, **kw):
    root = tmp_path / "root"
    (root / "proc/sys/kernel").mkdir(parents=True)
    (root / "proc/modules").write_text("")
    return rm.Host(root=str(root), codename="noble", runner=Runner(), installed={}, **kw), root


def test_arguments_are_bounded():
    mb = pr.get_primitive("kernel", "module.block")
    assert mb.validate({"module": "dccp"}) == {"module": "dccp"}
    for bad in ({"module": "ext4"}, {"module": "tls; rm -rf /"}, {},
                {"module": "tls", "command": "id"}, {"module": 3}, "tls"):
        with pytest.raises(pr.ArgError):
            mb.validate(bad)
    ss = pr.get_primitive("kernel", "sysctl.set")
    ss.validate({"key": "kernel.unprivileged_bpf_disabled", "value": 1})
    with pytest.raises(pr.ArgError):
        ss.validate({"key": "kernel.unprivileged_bpf_disabled", "value": 0})
    with pytest.raises(pr.ArgError):
        ss.validate({"key": "vm.overcommit_memory", "value": 1})
    with pytest.raises(pr.ArgError):
        ss.validate({"key": "kernel.kptr_restrict", "value": True})
    st = pr.get_primitive("common", "service.stop")
    for svc in ("ssh", "sshd.service", "systemd-networkd", "kevward-report", "truthgate"):
        with pytest.raises(pr.ArgError):
            st.validate({"service": svc})
    st.validate({"service": "cups"})
    with pytest.raises(rm.RemediateError):
        pr.get_primitive("kernel", "exec")


def test_catalog_lists_schemas():
    cat = {f"{c['plugin']}.{c['primitive']}": c for c in pr.catalog()}
    assert {"kernel.module.block", "kernel.sysctl.set", "apache.package.remove-unused-module",
            "apt_base.repo.migrate", "common.service.stop"} <= set(cat)
    assert "tls" in cat["kernel.module.block"]["args"]["module"]["enum"]
    assert cat["kernel.module.block"]["treatment"] == "reduce"


def test_module_block_other_module(tmp_path):
    h, root = host(tmp_path)
    mb, args = pr.get_primitive("kernel", "module.block"), {"module": "dccp"}
    (root / "proc/modules").write_text("dccp 1 0 - Live 0x0\n")
    assert mb.check(h, args)[0]
    mb.apply(h, args)
    assert (root / "etc/modprobe.d/kevward-dccp.conf").read_text().endswith(
        "install dccp /bin/false\n")
    assert mb.verify(h, args)[0] and mb.health(h, args)[0]
    mb.undo(h, args, {})
    assert not (root / "etc/modprobe.d/kevward-dccp.conf").exists()


def test_sysctl_set_and_undo(tmp_path):
    h, root = host(tmp_path)
    f = root / "proc/sys/kernel/unprivileged_bpf_disabled"
    f.write_text("0\n")
    ss, args = pr.get_primitive("kernel", "sysctl.set"), {
        "key": "kernel.unprivileged_bpf_disabled", "value": 2}

    def run(argv, timeout=None):
        h.runner.calls.append(argv)
        if argv[0] == "sysctl":
            f.write_text(argv[2].split("=")[1] + "\n")
        return SimpleNamespace(rc=0, out="", err="")
    h.runner = run
    h.runner.calls = []
    assert ss.check(h, args) == (True, "kernel.unprivileged_bpf_disabled is 0")
    st = ss.apply(h, args)
    assert st == {"old": "0"} and ss.verify(h, args)[0]
    assert "= 2" in (root / "etc/sysctl.d/90-kevward-kernel.unprivileged_bpf_disabled.conf"
                     ).read_text()
    assert ss.check(h, args)[0] is False
    ss.undo(h, args, st)
    assert f.read_text().strip() == "0"
    assert ss.check(h, {"key": "kernel.io_uring_disabled", "value": 2})[0] is False


def test_service_stop_and_undo(tmp_path):
    h, _ = host(tmp_path, service_state={"cups.service": ("active", "enabled")})
    st, args = pr.get_primitive("common", "service.stop"), {"service": "cups"}
    assert st.check(h, args)[0]
    state = st.apply(h, args)
    assert ["systemctl", "mask", "cups.service"] in h.runner.calls
    assert state == {"was": ["active", "enabled"]}
    st.undo(h, args, state)
    assert h.runner.calls[-3:] == [["systemctl", "unmask", "cups.service"],
                                   ["systemctl", "enable", "cups.service"],
                                   ["systemctl", "start", "cups.service"]]


def test_remediations_are_primitives_and_health_failure_fails(tmp_path):
    for r in rm.REMEDIATIONS.values():
        r.prim.validate(r.args)          # every built-in fix is a valid primitive call
    h, root = host(tmp_path)
    r = rm.REMEDIATIONS["kernel.mitigate.tls-module"]
    assert (r.plugin, r.primitive, r.args) == ("kernel", "module.block", {"module": "tls"})
    orig = pr.ModuleBlock.health
    pr.ModuleBlock.health = lambda self, h, a: (False, "nginx stopped answering")
    try:
        with pytest.raises(rm.RemediateError) as e:
            rm.execute(r.id, h)
    finally:
        pr.ModuleBlock.health = orig
    assert e.value.args[0] == "health check failed: nginx stopped answering"
    assert e.value.args[1]["undo_available"] is True
    d = rm.op_list(h)
    assert {"plugin", "primitive", "args"} <= set(d["remediations"][0])
    assert d["primitives"]
