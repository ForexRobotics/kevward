# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Zabbix server (#311): apt packages + pending updates.

Zabbix has CISA KEV entries for its web frontend (CVE-2022-23131,
CVE-2022-23134). The packages come either from Ubuntu or from Zabbix's own
apt repository (repo.zabbix.com). In the latter case its pending updates are
minor upgrades unless that origin is listed in ``[apt] security_origins``;
they are never classified as Ubuntu security updates.
"""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class ZabbixPlugin(AptServicePlugin):
    name = "zabbix"
    packages = ["zabbix-server-mysql", "zabbix-server-pgsql", "zabbix-frontend-php"]
    service_unit = "zabbix-server.service"
    kev_terms = ["zabbix"]
