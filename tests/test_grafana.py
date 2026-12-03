# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""#310: the Grafana plugin."""

from __future__ import annotations

from kevward.plugin import discover
from kevward.plugins import grafana as gf


def test_grafana_registered_and_metadata():
    assert "grafana" in discover()
    p = gf.GrafanaPlugin()
    assert (p.packages, p.service_unit, p.kev_terms) == (
        ["grafana"],
        "grafana-server.service",
        ["grafana"],
    )


def test_not_installed_is_silent(monkeypatch):
    monkeypatch.setattr("kevward.plugins._apt._pkg_version", lambda p: None)
    p = gf.GrafanaPlugin()
    assert p.detect() is False
    rep = p.report(do_apply=False, dry_run=True)
    assert rep.present is False and rep.error is None
