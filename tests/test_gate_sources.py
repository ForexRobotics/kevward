# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#283 NEW source, #285 whether the caller's address is exempt."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from kevward import gate_sources as gs
from kevward import ssh_gate as g
from kevward.config import Config, SshGateConfig
from kevward.model import Severity

NOW = datetime(2026, 11, 26, 0, 30, tzinfo=timezone.utc)
CONSOLE, HOTEL = "124.44.207.82", "221.188.80.53"


def rec(t, client, kind="self.update", key=None):
    r = {"time": t, "client": client, "kind": kind}
    if key:
        r["key"] = key
    return r


HISTORY = [rec("2026-11-20T01:00:00+00:00", CONSOLE),
           rec("2026-11-24T01:00:00+00:00", CONSOLE, "apply.start"),
           rec("2026-11-25T14:21:00+00:00", HOTEL, key="console-operate"),
           rec("2026-11-25T14:30:00+00:00", HOTEL, "report.refresh", key="console-operate")]


def test_new_source_medium():
    fs = gs.new_source_findings(HISTORY, NOW, lambda a: a == CONSOLE)
    assert len(fs) == 1 and fs[0].severity == Severity.MEDIUM
    assert fs[0].title == ("NEW source: self.update, report.refresh via ssh-gate from "
                           f"{HOTEL} (key console-operate) — 2 operation(s) "
                           "11-25 14:21–14:30 UTC")
    assert "2 operation(s)" in fs[0].detail


def test_old_and_known_sources_are_quiet():
    assert gs.new_source_findings(HISTORY, NOW, lambda a: a in (HOTEL, CONSOLE)) == []
    later = NOW.replace(day=28)                          # > 2 days after first use
    fs = gs.new_source_findings(HISTORY, later, lambda a: a == CONSOLE)
    # no longer NEW, but still unknown: its update stays medium (#379)
    assert [f.title for f in fs] == [
        f"self.update via ssh-gate from {HOTEL}, a source this host does not know "
        "(key console-operate) — 1 operation(s) 11-25 14:21 UTC"]
    assert fs[0].severity == Severity.MEDIUM and "known_sources" in fs[0].detail
    # a known source used long ago is quiet even when used again now
    again = HISTORY + [rec("2026-11-26T00:00:00+00:00", CONSOLE)]
    assert [f.title for f in gs.new_source_findings(again, NOW, lambda a: a == CONSOLE)
            if CONSOLE in f.title] == []
    # an unknown one is not NEW, but its operations are medium (#379)
    t = [f.title for f in gs.new_source_findings(again, NOW, lambda a: False)
         if CONSOLE in f.title]
    assert t == [f"self.update, apply.start via ssh-gate from {CONSOLE}, a source this "
                 "host does not know — 3 operation(s) 11-20 01:00–11-26 00:00 UTC"]
    # report rebuilds are not sensitive and fall away; an old apply stays until
    # acknowledged (#467)
    quiet = [rec("2026-11-25T00:00:00+00:00", "198.51.100.9", "report.refresh"),
             rec("2026-11-10T00:00:00+00:00", "198.51.100.10", "apply.start")]
    fs = gs.new_source_findings(quiet, NOW.replace(day=28), lambda a: False)
    assert [f.title for f in fs] == [
        "apply.start via ssh-gate from 198.51.100.10, a source this host does not know, "
        "not acknowledged — 1 operation(s) 11-10 00:00 UTC"]
    assert fs[0].severity == Severity.MEDIUM and "ssh-gate ack 198.51.100.10" in fs[0].detail


def test_setup_and_local_records_ignored():
    recs = [rec("2026-11-26T00:00:00+00:00", "", "apply.finish"),
            {"time": "2026-11-26T00:00:00+00:00", "kind": "setup", "client": "local"}]
    assert gs.new_source_findings(recs, NOW, lambda a: False) == []


def test_matches():
    assert gs.matches(HOTEL, ["221.188.80.0/24"])
    assert gs.matches("2001:db8::5", ["2001:db8::/32"])
    assert not gs.matches(HOTEL, ["124.44.207.82", "example.org", "%(x)s", ""])
    assert not gs.matches("not-an-ip", ["0.0.0.0/0"])


def test_fail2ban_ignoreip(tmp_path):
    assert gs.fail2ban_ignoreip(tmp_path / "none") is None
    (tmp_path / "jail.d").mkdir()
    (tmp_path / "jail.conf").write_text("[DEFAULT]\nignoreip = 127.0.0.1/8 ::1\n")
    (tmp_path / "jail.d" / "kevward-console.local").write_text(
        f"[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 {CONSOLE}\n")
    (tmp_path / "jail.d" / "z.local").write_text(
        "[sshd]\nenabled = true\nignoreip = %(known/ignoreip)s 198.51.100.7\n")
    toks = gs.fail2ban_ignoreip(tmp_path)
    assert CONSOLE in toks and "198.51.100.7" in toks and not any("%(" in t for t in toks)


def test_persisted_allow():
    text = """table inet kevward {
\tset allow4 {
\t\ttype ipv4_addr
\t\tflags interval
\t\telements = { 10.0.0.0/8, 124.44.207.82,
\t\t\t     192.168.0.0/16 }
\t}
\tset blocklist4 {
\t\ttype ipv4_addr
\t\telements = { 203.0.113.9 }
\t}
}
"""
    got = gs._persisted_allow(text)
    assert "124.44.207.82" in got and "203.0.113.9" not in got


def test_firewall_allow(tmp_path):
    cfg = Config()
    assert gs.firewall_allow(cfg, in_use=False) is None
    toks = gs.firewall_allow(cfg, in_use=True,
                             persisted="set allow4 {\n elements = { 124.44.207.82 }\n}")
    assert gs.matches(CONSOLE, toks) and gs.matches("10.1.2.3", toks)
    assert not gs.matches(HOTEL, toks)


def test_address_status():
    cfg = Config()
    s = gs.address_status(HOTEL, cfg, f2b=["127.0.0.1/8", CONSOLE], fw_allow=None,
                          seen={CONSOLE})
    assert s == {"address": HOTEL, "fail2ban_ignored": False, "firewall_allowed": None,
                 "configured": False, "seen_before": False, "known_source": False}
    cfg.ssh_gate = SshGateConfig(known_sources=["221.188.80.0/24"])
    assert gs.address_status(HOTEL, cfg, f2b=None, fw_allow=None)["known_source"]
    s = gs.address_status(CONSOLE, Config(), f2b=[CONSOLE], fw_allow=[CONSOLE])
    assert s["fail2ban_ignored"] and s["firewall_allowed"] and s["known_source"]


def test_known_sources_validated():
    with pytest.raises(ValueError):
        SshGateConfig(known_sources=["hotel.example"])
    with pytest.raises(ValueError):
        SshGateConfig(known_sources="1.2.3.4")
    SshGateConfig(known_sources=["1.2.3.4", "2001:db8::/32"])


def test_host_new_source_findings(tmp_path):
    p = tmp_path / "changes.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in HISTORY) + "garbage\n")
    fs = gs.host_new_source_findings(Config(), p, NOW, f2b=[CONSOLE], fw_allow=None)
    assert len(fs) == 1 and HOTEL in fs[0].title
    fs = gs.host_new_source_findings(Config(), p, NOW, f2b=[CONSOLE, HOTEL], fw_allow=None)
    assert fs == []


def test_capabilities_returns_client(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[ssh_gate]\nenabled = true\ntruthgate_path = "{tmp_path}/no"\n')
    resp = g.handle(b'{"op":"gate.capabilities"}', "read", path=cfg,
                    changes_file=tmp_path / "c.jsonl", client=HOTEL,
                    op_opts={"client_status": lambda a: {"address": a, "known_source": False}})
    assert resp["data"]["client"] == {"address": HOTEL, "known_source": False,
                                      "exempt_slot": None}
    resp = g.handle(b'{"op":"gate.capabilities"}', "read", path=cfg,
                    changes_file=tmp_path / "c.jsonl", client=HOTEL)
    c = resp["data"]["client"]
    assert c["address"] == HOTEL and set(c) >= {"fail2ban_ignored", "firewall_allowed",
                                                "known_source"}


def test_known_sources_not_writable_through_gate():
    keys = {k["key"]: k for k in g.schema()["keys"]}
    assert not keys["ssh_gate.known_sources"].get("writable")


# --- 2026-12-05: a new source that exempts itself ---------------------------------------

NEW = "124.45.166.182"
SELF_EXEMPT = [rec("2026-11-20T01:00:00+00:00", CONSOLE),
               rec("2026-11-25T15:27:00+00:00", NEW, "self.update", key="console-operate"),
               dict(rec("2026-11-25T15:30:00+00:00", NEW, "client.exempt",
                        key="console-operate"), address=NEW, replaced=CONSOLE)]


def test_self_exempting_new_source_is_high():
    fs = gs.new_source_findings(SELF_EXEMPT, NOW, lambda a: a == CONSOLE,
                                exemptions=["127.0.0.1/8", "::1", CONSOLE])
    assert len(fs) == 1 and fs[0].severity == Severity.HIGH
    assert fs[0].title.endswith("and it exempted itself from fail2ban")
    assert "stolen key" in fs[0].detail
    assert f"fail2ban already ignores: {CONSOLE}." in fs[0].detail


def test_exempting_another_address_stays_medium():
    recs = SELF_EXEMPT[:2] + [dict(SELF_EXEMPT[2], address=CONSOLE)]
    fs = gs.new_source_findings(recs, NOW, lambda a: a == CONSOLE)
    assert len(fs) == 1 and fs[0].title.startswith("NEW source")
    assert fs[0].severity == Severity.MEDIUM and "exempted itself" not in fs[0].title


def test_console_slot_does_not_make_a_source_known(tmp_path):
    """The console sets its slot to the caller: that must not silence #283."""
    from kevward.exempt import SLOT_CONF_NAME

    (tmp_path / "jail.d").mkdir()
    (tmp_path / "jail.conf").write_text("[DEFAULT]\nignoreip = 127.0.0.1/8 ::1\n")
    (tmp_path / "jail.d" / "kevward-console.local").write_text(
        f"[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 {CONSOLE}\n")
    (tmp_path / "jail.d" / SLOT_CONF_NAME).write_text(
        f"[sshd]\nignoreip = %(known/ignoreip)s {NEW}\n")
    assert NEW in gs.fail2ban_ignoreip(tmp_path)                       # fail2ban: ignored
    assert NEW not in gs.fail2ban_ignoreip(tmp_path, exclude=(SLOT_CONF_NAME,))
    p = tmp_path / "changes.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in SELF_EXEMPT))
    fs = gs.host_new_source_findings(
        Config(), p, NOW, f2b=gs.fail2ban_ignoreip(tmp_path, exclude=(SLOT_CONF_NAME,)),
        fw_allow=None)
    assert [f.severity for f in fs] == [Severity.HIGH] and NEW in fs[0].title


def test_known_sources_still_silences():
    cfg = Config()
    cfg.ssh_gate = SshGateConfig(known_sources=["124.45.0.0/16", CONSOLE])
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "c.jsonl"
        p.write_text("".join(json.dumps(r) + "\n" for r in SELF_EXEMPT))
        assert gs.host_new_source_findings(cfg, p, NOW, f2b=[], fw_allow=None) == []


def test_ack_is_one_off(tmp_path):                                    # #467
    path = tmp_path / "acks.json"
    old = [rec("2026-11-10T00:00:00+00:00", "198.51.100.10", "apply.start")]
    acked_at = datetime(2026, 11, 20, tzinfo=timezone.utc)
    gs.add_ack("198.51.100.10", by="kt", note="hotel wifi", now=acked_at, path=path)
    acks = gs.read_acks(path)
    assert acks[0]["by"] == "kt" and acks[0]["note"] == "hotel wifi"
    later = NOW.replace(day=28)
    assert gs.new_source_findings(old, later, lambda a: False, acks=acks) == []
    # it operates again after the ack: shown again (as NEW when recent)
    again = old + [rec("2026-11-27T00:00:00+00:00", "198.51.100.10", "reboot.schedule")]
    fs = gs.new_source_findings(again, later, lambda a: False, acks=acks)
    assert len(fs) == 1 and fs[0].title.startswith("NEW source: reboot.schedule")
    # a CIDR ack covers the network
    gs.add_ack("203.0.113.0/24", by=None, note=None, now=acked_at, path=path)
    other = [rec("2026-11-10T00:00:00+00:00", "203.0.113.7", "apply.start")]
    assert gs.new_source_findings(other, later, lambda a: False,
                                  acks=gs.read_acks(path)) == []
    with pytest.raises(ValueError):
        gs.add_ack("not-an-ip", by=None, note=None, path=path)
