# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""fail2ban jails beyond sshd (#472)."""

from __future__ import annotations

from kevward import jails as jl
from kevward.config import Config, Fail2banConfig
from kevward.util import Cmd

FACTS = {"services": {"nginx": True, "apache2": False, "postfix": True, "fail2ban": True},
         "logs": [jl.NGINX_ERR, jl.NGINX_ACC, jl.MAIL_LOG, jl.F2B_LOG],
         "nginx_auth_basic": False, "php": True}


def by(lines):
    return {p.jail: p for p in lines}


def test_plan_states():
    p = by(jl.plan(["sshd", "recidive", "nginx-botsearch", "apache-noscript"], FACTS,
                   {"postfix-sasl": False}, {}))
    assert p["sshd"].state == "distro"
    assert p["recidive"].state == "enable" and p["recidive"].logpath == [jl.F2B_LOG]
    assert p["nginx-botsearch"].state == "enable"
    assert p["apache-noscript"].state == "not_applicable" and "apache2" in p["apache-noscript"].why
    assert p["nginx-http-auth"].state == "not_applicable"            # no auth_basic
    assert p["postfix"].state == "available"
    assert p["postfix-sasl"].state == "yours"                        # operator's, left alone
    assert p["php-url-fopen"].state == "available"
    assert p["php-url-fopen"].logpath == [jl.NGINX_ACC]


def test_plan_enabled_and_remove(tmp_path):
    ours = {"recidive": tmp_path / "x", "postfix": tmp_path / "y"}
    p = by(jl.plan(["recidive"], FACTS, {}, ours))
    assert p["recidive"].state == "enabled" and p["postfix"].state == "remove"
    # a wanted jail whose log went away is removed, not left half-working
    gone = {**FACTS, "logs": [jl.NGINX_ERR]}
    assert by(jl.plan(["recidive"], gone, {}, ours))["recidive"].state == "remove"


def test_no_log_no_jail():
    f = {**FACTS, "logs": []}
    p = by(jl.plan(["nginx-botsearch"], f, {}, {}))["nginx-botsearch"]
    assert p.state == "not_applicable" and "no recent log" in p.why


def test_operator_jails_and_our_files(tmp_path):
    jd = tmp_path / "jail.d"
    jd.mkdir()
    (tmp_path / "jail.local").write_text("[DEFAULT]\nbantime = 1h\n[recidive]\nenabled = true\n")
    (jd / "defaults-debian.conf").write_text("[sshd]\nenabled = true\n")
    (jd / "kevward-jail-postfix.local").write_text("[postfix]\nenabled = true\n")
    assert jl.operator_jails(tmp_path) == {"recidive": True, "sshd": True}
    assert set(jl.kevward_files(tmp_path)) == {"postfix"}


def test_render():
    t = jl.render(jl.JailPlan("postfix", "enable", "", [jl.MAIL_LOG]))
    assert "[postfix]\nenabled = true\nbackend = auto\nlogpath = /var/log/mail.log\n" in t
    assert t.startswith("# Written by kevward (#472)")


class Runner:
    def __init__(self, test_rc=0, logpath="/var/log/fail2ban.log"):
        self.calls, self.test_rc, self.logpath = [], test_rc, logpath

    def __call__(self, argv, timeout=None):
        self.calls.append(argv)
        if argv[1] == "-t":
            return Cmd(self.test_rc, "", "bad file")
        if argv[1] == "get":
            return Cmd(0, f"Current monitored log file(s):\n`- {self.logpath}\n", "")
        return Cmd(0, "", "")


def test_apply_writes_checks_and_reloads(tmp_path):
    (tmp_path / "jail.d").mkdir()
    lines = [jl.JailPlan("recidive", "enable", "", [jl.F2B_LOG], True)]
    r = Runner()
    res = jl.apply(lines, f2b=tmp_path, runner=r)
    assert res == {"written": ["recidive"], "removed": [], "errors": []}
    assert (tmp_path / "jail.d" / "kevward-jail-recidive.local").is_file()
    assert [c[1] for c in r.calls] == ["-t", "reload", "get"]
    # again: nothing to change
    assert jl.apply(lines, f2b=tmp_path, runner=Runner()) == \
        {"written": [], "removed": [], "errors": []}


def test_apply_puts_old_files_back(tmp_path):
    jd = tmp_path / "jail.d"
    jd.mkdir()
    (jd / "kevward-jail-postfix.local").write_text("old")
    lines = [jl.JailPlan("recidive", "enable", "", [jl.F2B_LOG], True),
             jl.JailPlan("postfix", "remove")]
    res = jl.apply(lines, f2b=tmp_path, runner=Runner(test_rc=1))
    assert "rejected" in res["errors"][0] and res["written"] == []
    assert (jd / "kevward-jail-postfix.local").read_text() == "old"
    assert not (jd / "kevward-jail-recidive.local").exists()
    # the jail did not come up reading its log
    r = Runner(logpath="/elsewhere")
    res = jl.apply(lines, f2b=tmp_path, runner=r, sleep=lambda s: None)
    assert "did not come up" in res["errors"][0] and "/elsewhere" in res["errors"][0]
    assert sum(1 for c in r.calls if c[1] == "get") == jl.VERIFY_TRIES
    assert (jd / "kevward-jail-postfix.local").read_text() == "old"


def test_available_findings():
    pend = jl.available_findings(jl.plan(["sshd", "recidive"], FACTS, {}, {}))
    assert pend[0].ident == "fail2ban:jails:pending" and "recidive (add)" in pend[0].title
    lines = jl.plan(["sshd"], FACTS, {}, {})
    fs = jl.available_findings(lines)
    assert len(fs) == 1 and fs[0].ident == "fail2ban:jails:available"
    assert "recidive" in fs[0].title and "postfix" in fs[0].title
    assert "kevward jails enable" in fs[0].detail


def test_config_rejects_unknown_jail():
    import pytest

    with pytest.raises(ValueError):
        Fail2banConfig(jails=["sshd", "made-up"])
    assert Config().fail2ban.jails == ["sshd", "recidive"]


def test_cli_enable(monkeypatch, tmp_path, capsys):
    from kevward import cli

    conf = tmp_path / "config.toml"
    conf.write_text("[firewall]\nttl_days = 14\n")
    monkeypatch.setattr(jl, "host_facts", lambda: FACTS)
    monkeypatch.setattr(jl, "operator_jails", lambda f2b=None: {})
    monkeypatch.setattr(jl, "kevward_files", lambda f2b=None: {})
    monkeypatch.setattr(jl, "can_manage", lambda: True)
    applied = []
    monkeypatch.setattr(jl, "apply", lambda lines: applied.append(lines) or
                        {"written": ["postfix", "recidive"], "removed": [], "errors": []})
    p = cli.build_parser()
    a = p.parse_args(["jails", "enable", "postfix", "-c", str(conf)])
    assert a.func(a) == 0 and "DRY RUN" in capsys.readouterr().out
    assert "fail2ban" not in conf.read_text() and not applied
    a = p.parse_args(["jails", "enable", "postfix", "--yes", "-c", str(conf)])
    assert a.func(a) == 0
    assert "postfix" in conf.read_text() and "ttl_days = 14" in conf.read_text()
    assert applied
    bad = p.parse_args(["jails", "enable", "sshd", "-c", str(conf)])
    assert bad.func(bad) == 2


def test_apply_waits_for_the_jail(tmp_path):                          # #475
    (tmp_path / "jail.d").mkdir()

    class Slow(Runner):
        n = 0

        def __call__(self, argv, timeout=None):
            if argv[1] == "get":
                Slow.n += 1
                if Slow.n < 3:
                    self.calls.append(argv)
                    return Cmd(255, "", "Sorry but the jail 'recidive' does not exist")
            return super().__call__(argv, timeout)

    lines = [jl.JailPlan("recidive", "enable", "", [jl.F2B_LOG], True)]
    res = jl.apply(lines, f2b=tmp_path, runner=Slow(), sleep=lambda s: None)
    assert res["written"] == ["recidive"] and res["errors"] == []
