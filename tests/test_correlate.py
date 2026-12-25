# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#458: KEV under attack; outbound to an attacker."""

from types import SimpleNamespace

from kevward import audit as ad
from kevward import correlate as cr
from kevward.firewall import Allowlist

SSH_KEV = {"cve": "CVE-2026-1111", "vendor": "openbsd", "product": "openssh",
           "applicability": "applicable"}
NGINX_POSSIBLE = {"cve": "CVE-2026-2222", "vendor": "f5", "product": "nginx",
                  "applicability": "possible"}
FIXED = {"cve": "CVE-2026-3333", "vendor": "apache", "product": "http server",
         "applicability": "fixed"}


def test_kev_under_attack_by_live_bans():
    f2b = {"live_by_jail": {"sshd": ["198.51.100.7", "10.0.0.5"],
                            "apache-badbots": ["203.0.113.9"]}}
    fs = cr.kev_under_attack([SSH_KEV, NGINX_POSSIBLE, FIXED], f2b, {},
                             Allowlist.build(["10.0.0.0/8"]))
    assert len(fs) == 1                         # nginx not attacked, apache fixed
    f = fs[0]
    assert f.severity.name == "HIGH" and f.cves == ["CVE-2026-1111"]
    assert f.title.startswith("sshd is under attack and has unfixed CISA KEV CVE-2026-1111")
    assert "198.51.100.7" in f.detail and "10.0.0.5" not in f.detail     # allowlisted


def test_kev_under_attack_possible_and_ssh_failures():
    fs = cr.kev_under_attack([NGINX_POSSIBLE], {"live_by_jail": {
        "nginx-botsearch": ["192.0.2.1"]}}, {})
    assert fs[0].severity.name == "MEDIUM" and "Possibly applicable" in fs[0].detail
    lw = {"ssh_failed_logins_24h": [["192.0.2.50", 15], ["192.0.2.51", 9]]}
    fs = cr.kev_under_attack([SSH_KEV], {"live_by_jail": {"sshd": []}}, lw)
    assert fs and "24 failed SSH logins in 24 h" in fs[0].detail
    assert cr.kev_under_attack([SSH_KEV], {}, {"ssh_failed_logins_24h": [["192.0.2.50", 3]]}) \
        == []


def test_attacker_outbound():
    f2b = {"live_by_jail": {"sshd": ["198.51.100.7"]}, "top_offenders": [["203.0.113.9", 4]]}
    lw = {"ssh_failed_logins": [["192.0.2.50", 30]]}
    peers = [("bash", "198.51.100.7", 4444), ("curl", "203.0.113.9", 443),
             ("apt", "91.189.91.81", 80), ("bash", "198.51.100.7", 4444)]
    fs = cr.attacker_outbound(peers, f2b, lw)
    assert [f.title for f in fs] == [
        "outbound connection to an address that attacked this host: bash -> "
        "198.51.100.7:4444",
        "outbound connection to an address that attacked this host: curl -> "
        "203.0.113.9:443"]
    assert all(f.severity.name == "HIGH" for f in fs)
    assert "banned by fail2ban (sshd) now" in fs[0].detail
    assert cr.attacker_outbound(peers, f2b, lw, Allowlist.build(["198.51.100.0/24",
                                                                  "203.0.113.0/24"])) == []


def test_audit_collects_outbound_peers(monkeypatch):
    ss = ("State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
          "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n"
          "ESTAB 0 0 10.0.0.2:51515 93.184.216.34:4444 users:((\"curl\",pid=77,fd=3))\n"
          "ESTAB 0 0 10.0.0.2:22 203.0.113.9:50000 users:((\"sshd\",pid=9,fd=4))\n")
    monkeypatch.setattr(ad, "run", lambda argv, timeout=None: SimpleNamespace(
        ok=True, out=ss, rc=0, err=""))
    peers: list = []
    ad.check_connections(peers=peers, exe_of=lambda pid: "/usr/bin/curl",
                         proc_info=lambda pid: ("/usr/bin/curl", "curl", False, "0"))
    assert peers == [("curl", "93.184.216.34", 4444)]          # inbound sshd skipped
