# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Apache ActiveMQ: apt packages + security-update detection (apt-based)."""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class ActiveMQPlugin(AptServicePlugin):
    name = "activemq"
    packages = ["activemq"]
    service_unit = "activemq.service"
    kev_terms = ["activemq"]
