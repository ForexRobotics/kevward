# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Kibana (#313): apt packages + pending updates.

Kibana has a CISA KEV entry (CVE-2019-7609, code execution through
Timelion). It is installed from Elastic's own apt repository
(artifacts.elastic.co), not Ubuntu's, so its pending updates are minor
upgrades unless that origin is listed in ``[apt] security_origins``; they are
never classified as Ubuntu security updates.
"""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class KibanaPlugin(AptServicePlugin):
    name = "kibana"
    packages = ["kibana"]
    service_unit = "kibana.service"
    kev_terms = ["kibana"]
