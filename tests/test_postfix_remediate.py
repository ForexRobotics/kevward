# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#434: Postfix TLS remediations (PQC Compass actions)."""

from types import SimpleNamespace

import pytest

from kevward import primitives as pr
from kevward import remediate as rm

DEFAULTS = {"mail_version": "3.8.6", "smtpd_tls_security_level": "may",
            "smtpd_tls_mandatory_protocols": "!SSLv2, !SSLv3",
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
        "postfix.tls.enable": ["enable-tls@postfix"],
    }
    for acts in ids.values():
        assert all(re.fullmatch(r"[a-z0-9][a-z0-9-]*@[a-z0-9][a-z0-9-]*", a) for a in acts)


# --- #446: postfix.tls.enable ------------------------------------------------------------

class TlsHost(Postfix):
    """Postfix with TLS off, a certbot tree under root, and openssl x509 / s_client."""

    def __init__(self, root, certs=("mail.example.jp",), fqdn="mail.example.jp",
                 not_after="Mar  1 00:00:00 2099 GMT", san=None, starttls=True, **kw):
        super().__init__(main={"smtpd_tls_security_level": ""}, **kw)
        self.root, self.fqdn, self.not_after, self.starttls = root, fqdn, not_after, starttls
        self.san = san
        for n in certs:
            d = root / "etc/letsencrypt/live" / n
            d.mkdir(parents=True)
            (d / "fullchain.pem").write_text("cert")
            (d / "privkey.pem").write_text("key")
        (root / "etc/letsencrypt/renewal-hooks/deploy").mkdir(parents=True)

    def __call__(self, argv, timeout=None):
        if argv[:2] == ["hostname", "-f"]:
            self.calls.append(list(argv))
            return SimpleNamespace(rc=0, out=self.fqdn + "\n", err="")
        if argv[:2] == ["openssl", "x509"]:
            self.calls.append(list(argv))
            if "-enddate" in argv:
                return SimpleNamespace(rc=0, out=f"notAfter={self.not_after}\n", err="")
            name = self.san or argv[-1].split("/")[-2]
            return SimpleNamespace(rc=0, out=f"subject=CN = {name}\nDNS:{name}\n", err="")
        if argv[:2] == ["openssl", "s_client"]:
            self.calls.append(list(argv))
            out = "Protocol version: TLSv1.3\n" if self.starttls else "connect:errno=111\n"
            return SimpleNamespace(rc=0 if self.starttls else 1, out="", err=out)
        if argv[:3] == ["postconf", "-h", "myhostname"]:
            self.calls.append(list(argv))
            return SimpleNamespace(rc=0, out=self.main.get("myhostname", self.fqdn), err="")
        return super().__call__(argv, timeout)


def tls_host(tmp_path, **kw):
    pf = TlsHost(tmp_path, **kw)
    h = rm.Host(root=str(tmp_path), codename="noble", runner=pf, installed={})
    h.state_dir = rm.Path(str(tmp_path / "state"))
    return pf, h


HOOK = "etc/letsencrypt/renewal-hooks/deploy/kevward-reload-postfix.sh"


def test_enable_apply_verify_undo(tmp_path):
    pf, h = tls_host(tmp_path)
    r = rm.REMEDIATIONS["postfix.tls.enable"]
    ok, why = r.check(h)
    assert ok and why.code == "postfix_tls_off"
    assert why.args["cert"] == "/etc/letsencrypt/live/mail.example.jp/fullchain.pem"
    plan = r.plan(h)
    assert "/etc/letsencrypt/renewal-hooks/deploy/kevward-reload-postfix.sh" in \
        plan["files_changed"]
    res = rm.execute(r.id, h)
    assert pf.main["smtpd_tls_security_level"] == "may"
    assert pf.main["smtpd_tls_key_file"] == "/etc/letsencrypt/live/mail.example.jp/privkey.pem"
    assert pf.main["smtpd_tls_protocols"] == pf.main["smtpd_tls_mandatory_protocols"] \
        == ">=TLSv1.2"
    hook = tmp_path / HOOK
    assert "systemctl reload postfix" in hook.read_text()
    assert hook.stat().st_mode & 0o777 == 0o755
    assert res["verified"]
    assert any(c[:2] == ["openssl", "s_client"] for c in pf.calls)
    assert r.check(h)[1].code == "postfix_tls_already_on"
    rm.execute(r.id, h, undo=True)
    assert pf.main == {"smtpd_tls_security_level": ""} and not hook.exists()


def test_enable_keeps_existing_hook(tmp_path):
    pf, h = tls_host(tmp_path)
    own = tmp_path / "etc/letsencrypt/renewal-hooks/deploy/reload-postfix.sh"
    own.write_text("#!/bin/sh\nsystemctl reload postfix\n")
    r = rm.REMEDIATIONS["postfix.tls.enable"]
    assert all("kevward-reload-postfix" not in f for f in r.plan(h)["files_changed"])
    rm.execute(r.id, h)
    assert not (tmp_path / HOOK).exists()
    rm.execute(r.id, h, undo=True)
    assert own.exists()                      # never touches someone else's hook


@pytest.mark.parametrize("kw, code", [
    ({"certs": ()}, "tls_cert_not_found"),
    ({"certs": ("other.example.jp",)}, "tls_cert_not_found"),
    ({"not_after": "Jan  1 00:00:00 2020 GMT"}, "tls_cert_expired"),
])
def test_enable_certificate_refusals(tmp_path, kw, code):
    _, h = tls_host(tmp_path, **kw)
    ok, why = rm.REMEDIATIONS["postfix.tls.enable"].check(h)
    assert not ok and why.code == code


def test_enable_ambiguous_when_fqdn_and_myhostname_differ(tmp_path):
    pf, h = tls_host(tmp_path, certs=("mail.example.jp", "mx.example.jp"))
    pf.main["myhostname"] = "mx.example.jp"
    ok, why = rm.REMEDIATIONS["postfix.tls.enable"].check(h)
    assert not ok and why.code == "tls_cert_ambiguous"
    assert why.args["names"] == ["mail.example.jp", "mx.example.jp"]


def test_enable_already_on_and_min12_needs_tls(tmp_path):
    pf, h = tls_host(tmp_path)
    for rid in ("postfix.tls.min-1.2-mandatory", "postfix.tls.min-1.2-all"):
        ok, why = rm.REMEDIATIONS[rid].check(h)
        assert not ok and why.code == "postfix_tls_off" and why.args["level"] == ""
    pf.main["smtpd_tls_security_level"] = "encrypt"
    ok, why = rm.REMEDIATIONS["postfix.tls.enable"].check(h)
    assert not ok and why.code == "postfix_tls_already_on" and why.args["level"] == "encrypt"
    pf.main["smtpd_tls_security_level"] = ""
    pf.main["smtpd_use_tls"] = "yes"         # legacy switch still counts as on
    assert rm.REMEDIATIONS["postfix.tls.enable"].check(h)[1].code == "postfix_tls_already_on"
    assert rm.REMEDIATIONS["postfix.tls.min-1.2-all"].check(h)[0]


def test_enable_verify_fails_without_starttls(tmp_path):
    pf, h = tls_host(tmp_path, starttls=False)
    with pytest.raises(rm.RemediateError) as e:
        rm.execute("postfix.tls.enable", h)
    res = e.value.args[1]
    assert not res["verified"] and res["undo_available"]
    assert "STARTTLS" in res["verify"]
