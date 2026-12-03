# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Grafana (#310): apt package + CISA KEV detection.

Grafana has CISA KEV entries (including CVE-2021-43798, unauthenticated path
traversal). It is usually installed from Grafana's own apt repository
(apt.grafana.com), not Ubuntu's, so its pending updates are minor upgrades
unless that origin is listed in ``[apt] security_origins``; they are never
classified as Ubuntu security updates.
"""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class GrafanaPlugin(AptServicePlugin):
    name = "grafana"
    packages = ["grafana"]
    service_unit = "grafana-server.service"
    kev_terms = ["grafana"]
