# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Cacti (#314): apt packages + pending updates.

Cacti has a CISA KEV entry (CVE-2022-46169, unauthenticated command
injection) that botnets exploit widely. It is a PHP application served by the
web server, so it has no systemd unit of its own (see roundcube.py).
"""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class CactiPlugin(AptServicePlugin):
    name = "cacti"
    packages = ["cacti"]
    service_unit = ""
    kev_terms = ["cacti"]
