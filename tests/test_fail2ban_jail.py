# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#336: fail2ban's sshd jail counters; "0 banned" is not "broken"."""

from __future__ import annotations

from kevward.engine import RunResult
from kevward.integrations import fail2ban as fb
from kevward.reporting import data as D
from kevward.reporting.html import render

# www2, 2026-12-04
JOURNAL = """Status for the jail: sshd
|- Filter
|  |- Currently failed: 1
|  |- Total failed:     62
|  `- Journal matches:  _SYSTEMD_UNIT=sshd.service + _COMM=sshd
`- Actions
   |- Currently banned: 0
   |- Total banned:     6
   `- Banned IP list:
"""

FILE = """Status for the jail: sshd
|- Filter
|  |- Currently failed: 0
|  |- Total failed:     0
|  `- File list:        /var/log/auth.log
`- Actions
   |- Currently banned: 2
   |- Total banned:     2
   `- Banned IP list:   203.0.113.7 198.51.100.9
"""


def test_parse_journal_and_file():
    assert fb.parse_jail_status(JOURNAL) == {
        "currently_failed": 1, "total_failed": 62, "currently_banned": 0,
        "total_banned": 6, "banned": [], "source": "journal"}
    f = fb.parse_jail_status(FILE)
    assert f["source"] == "file" and f["banned"] == ["203.0.113.7", "198.51.100.9"]
    assert fb.parse_jail_status("Sorry but the jail 'sshd' does not exist")["total_failed"] is None


def test_jail_findings():
    www2 = fb.parse_jail_status(JOURNAL)
    assert fb.jail_findings(www2, 64) == []                 # working jail, 0 banned now
    silent = fb.parse_jail_status(FILE)
    fs = fb.jail_findings(silent, 64)
    assert [(f.severity.value, f.service) for f in fs] == [("low", "fail2ban")]
    assert "64 sshd failures" in fs[0].detail and "a log file" in fs[0].detail
    assert fb.jail_findings(silent, 5) == []                # too few to judge
    assert fb.jail_findings(None, 64) == []                 # no jail / not root
    assert fb.jail_findings(silent, None) == []


def test_collect_uses_one_status_call_per_jail(monkeypatch):
    calls = []

    def run(argv, timeout=20):
        from kevward.util import Cmd
        calls.append(argv)
        if argv == ["fail2ban-client", "status"]:
            return Cmd(0, "Number of jail: 1\n`- Jail list: sshd\n", "")
        return Cmd(0, JOURNAL, "")
    monkeypatch.setattr(fb, "run", run)
    monkeypatch.setattr(fb, "have", lambda c: True)
    monkeypatch.setattr(fb, "is_root", lambda: True)
    monkeypatch.setattr(fb, "ban_history", lambda: {"counts": fb.Counter(),
                                                    "counts_24h": fb.Counter(),
                                                    "first": None, "last": None})
    d = fb.collect()
    assert d["sshd"]["total_failed"] == 62 and d["live_total"] == 0
    # one status call per jail, plus the sshd jail's settings (#353), what it
    # reads and when fail2ban started (#375)
    assert [c[:3] for c in calls] == [["fail2ban-client", "status"],
                                      ["fail2ban-client", "status", "sshd"]] + \
        [["systemctl", "show", "--timestamp=unix"]] + \
        [["fail2ban-client", "get", "sshd"]] * 5


def _result():
    r = RunResult(host="www2", generated_at="2026-12-04T00:00:00+00:00", os="Ubuntu 24.04")
    r.attackers = {"fail2ban": {"sshd": {k: v for k, v in fb.parse_jail_status(JOURNAL).items()
                                         if k != "banned"}, "live_total": 0, "unique_ips": 6},
                   "logwatch": {"ssh_attempts_24h": 64, "ssh_sources_24h": 41}}
    return r


def test_html_and_json():
    r = _result()
    en, ja, de = render(r), render(r, lang="ja"), render(r, lang="de")
    assert ("fail2ban sshd jail — total failed <b>62</b> · total banned <b>6</b> "
            "(since fail2ban started) · last 24 h: <b>64</b> attempts from <b>41</b> "
            "sources (≈1.6 per source)") in en
    assert "累計の失敗 <b>62</b>" in ja and "1 送信元あたり約 1.6 回" in ja
    assert "Fehlschläge gesamt <b>62</b>" in de
    a = D.summarize(r)["attack"]
    assert a["fail2ban_sshd"]["total_banned"] == 6 and a["ssh_sources_24h"] == 41


def test_no_jail_no_line():
    r = RunResult(host="h", generated_at="t", os="Linux")
    r.attackers = {"fail2ban": {"sshd": None}, "logwatch": {}}
    assert "fail2ban sshd jail" not in render(r)
