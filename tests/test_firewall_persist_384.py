# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#384: the daily top-up runs in the read-only report service; saving the
blocklist must need only /etc/kevward/firewall.nft, and a failure says why."""

from __future__ import annotations

import pytest

from kevward import firewall as fw
from kevward.util import Cmd

pytestmark = pytest.mark.host_state


@pytest.fixture
def files(tmp_path, monkeypatch):
    nft_file = tmp_path / "firewall.nft"
    unit_file = tmp_path / "kevward-firewall.service"
    monkeypatch.setattr(fw, "PERSIST_FILE", str(nft_file))
    monkeypatch.setattr(fw, "PERSIST_UNIT_FILE", str(unit_file))
    monkeypatch.setattr(fw, "is_root", lambda: True)
    monkeypatch.setattr(fw, "which", lambda n: "/usr/sbin/nft")
    monkeypatch.setattr(fw, "_nft", lambda args, **k: Cmd(0, "table inet kevward {\n}\n", ""))
    calls = []

    def run(argv, timeout=20, **k):
        calls.append(argv)
        return Cmd(0, "", "")

    monkeypatch.setattr(fw, "run", run)
    return nft_file, unit_file, calls


def test_unit_in_place_only_the_set_is_written(files):
    nft_file, unit_file, calls = files
    unit_file.write_text(fw._UNIT_TEMPLATE.format(nft="/usr/sbin/nft", file=str(nft_file)))
    unit_file.chmod(0o444)                 # as in the report service: read-only
    ok, msg = fw.persist_ruleset()
    assert ok and msg == "saved (boot unit already enabled)"
    assert nft_file.read_text().startswith("table inet kevward\ndelete table inet kevward\n")
    assert calls == [["systemctl", "is-enabled", "--quiet", "kevward-firewall.service"]]


def test_first_time_writes_and_enables_the_unit(files):
    nft_file, unit_file, calls = files
    ok, msg = fw.persist_ruleset()
    assert ok and "enabled" in msg and unit_file.exists()
    assert ["systemctl", "enable", "kevward-firewall.service"] in calls


def test_top_up_reports_why_saving_failed(monkeypatch):
    class C:
        def __init__(self, ip):
            self.ip = ip

    monkeypatch.setattr(fw, "persist_ruleset",
                        lambda: (False, "write failed: [Errno 30] Read-only file system"))
    monkeypatch.setattr(fw, "nft_available", lambda: True)
    monkeypatch.setattr(fw, "is_root", lambda: True)
    monkeypatch.setattr(fw, "in_use", lambda: True)
    monkeypatch.setattr(fw, "_nft", lambda args, **k: Cmd(0, "", ""))
    monkeypatch.setattr(fw, "_plan_data", lambda *a: {
        "to_add": [C("198.51.100.7")], "already_present": [], "cidr_covered": []})
    monkeypatch.setattr(fw, "add_elements", lambda ips, ttl: (len(ips), []))
    res = fw.top_up(ttl_days=14, min_sshd=20, extra_allow=[], block=[], persist=True,
                    gateways=[])
    assert res["added"] == 1 and res["persisted"] is False
    assert res["errors"] == ["could not save the blocklist for the next boot: "
                             "write failed: [Errno 30] Read-only file system"]
