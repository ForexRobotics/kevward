# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Elasticsearch (#312): apt packages + pending updates.

Elasticsearch has CISA KEV entries for remote code execution through
scripting (CVE-2014-3120, CVE-2015-1427). It is installed from Elastic's own
apt repository (artifacts.elastic.co), not Ubuntu's, so its pending updates
are minor upgrades unless that origin is listed in ``[apt] security_origins``;
they are never classified as Ubuntu security updates.
"""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class ElasticsearchPlugin(AptServicePlugin):
    name = "elasticsearch"
    packages = ["elasticsearch"]
    service_unit = "elasticsearch.service"
    kev_terms = ["elasticsearch"]
