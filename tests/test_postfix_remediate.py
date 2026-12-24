# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#434: Postfix TLS remediations (PQC Compass actions)."""

from types import SimpleNamespace

import pytest

from kevward import primitives as pr
from kevward import remediate as rm

DEFAULTS = {"mail_version": "3.8.6", "smtpd_tls_mandatory_protocols": "!SSLv2, !SSLv3",
            "smtpd_tls_protocols": "!SSLv2, !SSLv3",
            "tls_eecdh_auto_curves": "X25519 X448 prime256v1 secp384r1 secp521r1"}


class Postfix:
    """postconf / postfix / openssl over an in-memory main.cf."""

    def __init__(self, main=None, version="3.8.6", openssl="OpenSSL 3.5.1 1 Jul 2025",
                 check_rc=0, running=True):
        self.main = dict(main or {})
        self.version, self.openssl, self.check_rc, self.running = (
            version, openssl, check_rc, running)
        self.calls = []

    def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        ok = lambda out="": SimpleNamespace(rc=0, out=out, err="")  # noqa: E731
        if argv[0] == "openssl":
            return ok(self.openssl) if self.openssl else SimpleNamespace(rc=127, out="", err="")
        if argv[0] == "postconf":
            if self.version is None:
                return SimpleNamespace(rc=127, out="", err="not found")
            a = argv[1:]
            if a[:3] == ["-d", "-h", "mail_version"]:
                return ok(self.version)
            if a[0] == "-h":
                return ok(self.main.get(a[1], DEFAULTS.get(a[1], "")))
            if a[0] == "-n":
                return ok(f"{a[1]} = {self.main[a[1]]}" if a[1] in self.main else "")
            if a[0] == "-e":
                k, v = a[1].split(" = ", 1)
                self.main[k] = v
                return ok()
            if a[0] == "-X":
                self.main.pop(a[1], None)
                return ok()
        if argv[:2] == ["postfix", "check"]:
            return SimpleNamespace(rc=self.check_rc, out="", err="bad value")
        if argv[:2] == ["postfix", "status"]:
            return SimpleNamespace(rc=0 if self.running else 1, out="", err="")
        return ok()


def host(pf):
    return rm.Host(root="/nonexistent", codename="noble", runner=pf, installed={})


def test_min_12_mandatory_apply_verify_undo(tmp_path):
    pf = Postfix()
    h = host(pf)
    h.state_dir = rm.Path(str(tmp_path / "state"))
    h.root = str(tmp_path)
    r = rm.REMEDIATIONS["postfix.tls.min-1.2-mandatory"]
    ok, why = r.check(h)
    assert ok and why.code == "postfix_current"
    plan = r.plan(h)
    assert plan["commands"][0] == "postconf -e 'smtpd_tls_mandatory_protocols = >=TLSv1.2'"
    assert plan["restarts"] == ["postfix (reload)"] and r.restarts == ["postfix (reload)"]
    res = rm.execute(r.id, h)
    assert pf.main == {"smtpd_tls_mandatory_protocols": ">=TLSv1.2"}
    assert ["postfix", "reload"] in pf.calls and res["verified"] and res["healthy"]
    assert r.check(h)[1].code == "postfix_already_set"
    rm.execute(r.id, h, undo=True)
    assert pf.main == {}                       # was not set: postconf -X


def test_min_12_all_sets_both_and_restores_old_values(tmp_path):
    pf = Postfix(main={"smtpd_tls_protocols": "!SSLv2"})
    h = host(pf)
    h.state_dir, h.root = rm.Path(str(tmp_path / "s")), str(tmp_path)
    rm.execute("postfix.tls.min-1.2-all", h)
    assert pf.main == {"smtpd_tls_mandatory_protocols": ">=TLSv1.2",
                       "smtpd_tls_protocols": ">=TLSv1.2"}
    rm.execute("postfix.tls.min-1.2-all", h, undo=True)
    assert pf.main == {"smtpd_tls_protocols": "!SSLv2"}


def test_check_failure_restores_and_fails(tmp_path):
    pf = Postfix(main={"smtpd_tls_mandatory_protocols": "TLSv1"}, check_rc=1)
    h = host(pf)
    h.state_dir, h.root = rm.Path(str(tmp_path / "s")), str(tmp_path)
    with pytest.raises(rm.RemediateError) as e:
        rm.execute("postfix.tls.min-1.2-mandatory", h)
    assert e.value.args[0].code == "postfix_check_failed"
    assert pf.main == {"smtpd_tls_mandatory_protocols": "TLSv1"}   # restored
    assert ["postfix", "reload"] in pf.calls                         # reloaded back


def test_add_mlkem(tmp_path):
    pf = Postfix()
    h = host(pf)
    h.state_dir, h.root = rm.Path(str(tmp_path / "s")), str(tmp_path)
    r = rm.REMEDIATIONS["postfix.tls.add-x25519mlkem768"]
    assert r.check(h)[0]
    rm.execute(r.id, h)
    assert pf.main["tls_eecdh_auto_curves"] == \
        "X25519MLKEM768 X25519 X448 prime256v1 secp384r1 secp521r1"
    assert r.check(h)[1].code == "postfix_already_set"
    rm.execute(r.id, h, undo=True)
    assert "tls_eecdh_auto_curves" not in pf.main


@pytest.mark.parametrize("pf, rid, code", [
    (Postfix(version=None), "postfix.tls.min-1.2-mandatory", "postfix_missing"),
    (Postfix(version="3.4.13"), "postfix.tls.min-1.2-all", "postfix_too_old"),
    (Postfix(openssl="OpenSSL 3.0.13 30 Jan 2024"), "postfix.tls.add-x25519mlkem768",
     "openssl_too_old"),
    (Postfix(main={"smtpd_tls_mandatory_protocols": ">=TLSv1.2"}),
     "postfix.tls.min-1.2-mandatory", "postfix_already_set"),
])
def test_not_applicable(pf, rid, code):
    ok, why = rm.REMEDIATIONS[rid].check(host(pf))
    assert not ok and why.code == code


def test_list_fields_and_bounded_profile():
    d = rm.REMEDIATIONS["postfix.tls.min-1.2-all"].describe(host(Postfix()))
    assert d["pqc_actions"] == ["disable-legacy-tls@postfix"]
    assert d["restarts"] == ["postfix (reload)"]
    assert d["risk"] == "medium"
    with pytest.raises(pr.ArgError):
        pr.get_primitive("postfix", "tls.set").validate({"profile": "smtpd_banner=x"})


def test_pqc_actions_map_to_pqc_compass_ids():
    import re
    ids = {r.id: r.pqc_actions for r in rm.REMEDIATIONS.values() if r.pqc_actions}
    assert ids == {
        "postfix.tls.min-1.2-mandatory": ["disable-legacy-tls@postfix"],
        "postfix.tls.min-1.2-all": ["disable-legacy-tls@postfix"],
        "postfix.tls.add-x25519mlkem768": ["postfix-pq-curves@generic"],
    }
    for acts in ids.values():
        assert all(re.fullmatch(r"[a-z0-9][a-z0-9-]*@[a-z0-9][a-z0-9-]*", a) for a in acts)
