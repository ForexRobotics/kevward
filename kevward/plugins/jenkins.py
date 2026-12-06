# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""Jenkins (#307): apt packages + pending updates.

Jenkins has several CISA KEV entries, among them CVE-2024-23897 (arbitrary
file read through the CLI). It is installed from Jenkins' own apt repository
(pkg.jenkins.io), not Ubuntu's, so its pending updates are minor upgrades
unless that origin is listed in ``[apt] security_origins``; they are never
classified as Ubuntu security updates.
"""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class JenkinsPlugin(AptServicePlugin):
    name = "jenkins"
    packages = ["jenkins"]
    service_unit = "jenkins.service"
    kev_terms = ["jenkins"]
