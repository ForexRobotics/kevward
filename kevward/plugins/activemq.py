# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Apache ActiveMQ (#309): apt packages + security-update detection.

ActiveMQ has CISA KEV entries, among them CVE-2023-46604 (remote code
execution over the OpenWire port, 61616). Ubuntu ships it as ``activemq``.
"""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class ActiveMQPlugin(AptServicePlugin):
    name = "activemq"
    packages = ["activemq"]
    service_unit = "activemq.service"
    kev_terms = ["activemq"]
