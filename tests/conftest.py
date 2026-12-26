# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

import pytest

from kevward import apply_history, deprecated_repos, engine, firewall, firewall_watch
from kevward.integrations import notices, pqc, upstream
from kevward.plugins import _apt


@pytest.fixture(autouse=True)
def _fresh_apt_plan():
    """The apt plan is cached per run (#171); start every test without one."""
    _apt.reset_simulation()
    yield
    _apt.reset_simulation()


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "host_state: let engine.run() read this machine's kevward state")


@pytest.fixture(autouse=True)
def _no_host_state(request, monkeypatch):
    """engine.run() must not read the machine's own kevward state (change log,
    fail2ban, sandbox, ...): run as root on a host where kevward ran, that
    changed results (#294). Tests of those findings call their functions."""
    if "host_state" not in request.keywords:
        monkeypatch.setattr(engine, "kevward_findings", lambda cfg, do_apply: ([], []))
        # nor look up this machine's kernel against Ubuntu's CVE data (#334)
        monkeypatch.setattr(firewall_watch, "host_findings", lambda: [])
        # nor top up this machine's firewall from a report (2026-12-05)
        monkeypatch.setattr(firewall, "top_up", lambda **k: None)
        # nor run this machine's PQC Compass from a report (#356)
        monkeypatch.setattr(pqc, "for_report", lambda cfg, **k: None)
        # nor look up Ubuntu's notices for this machine's updates (#390)
        monkeypatch.setattr(notices, "enrich", lambda services, codename=None: None)
        # nor this machine's apt lists for retired repositories (#396)
        monkeypatch.setattr(deprecated_repos, "host_findings", lambda *a, **k: [])
        # nor read this machine's apt history or write kevward's run log (#410)
        monkeypatch.setattr(apply_history, "host_history", lambda *a, **k: [])
        monkeypatch.setattr(apply_history, "record_run", lambda *a, **k: None)
        # nor fetch nodejs.org / php.net release lists (#153, #398)
        monkeypatch.setattr(upstream, "_get_json", lambda url, name, timeout=10: [])


@pytest.fixture(autouse=True)
def _no_package_downloads(monkeypatch):
    """Never `apt-get download` a real package in tests (#452)."""
    from kevward.integrations import deb_changelog

    monkeypatch.setattr(deb_changelog, "fetch_entries", lambda *a, **k: None)


@pytest.fixture(autouse=True)
def _no_host_os_support(monkeypatch):
    """The test machine's own OS release must not add an end-of-support finding (#464)."""
    from kevward import os_support

    monkeypatch.setattr(os_support, "status", lambda *a, **k: None)

