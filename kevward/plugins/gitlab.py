# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Forex Robotics Co., Ltd.

"""GitLab Omnibus (#308): apt packages + pending updates.

GitLab has several CISA KEV entries, among them CVE-2023-7028 (account
takeover through password reset). The Omnibus packages (``gitlab-ce`` /
``gitlab-ee``) come from GitLab's own apt repository (packages.gitlab.com),
not Ubuntu's, so their pending updates are minor upgrades unless that origin
is listed in ``[apt] security_origins``; they are never classified as Ubuntu
security updates.
"""

from __future__ import annotations

from ..plugin import register
from ._apt import AptServicePlugin


@register
class GitlabPlugin(AptServicePlugin):
    name = "gitlab"
    packages = ["gitlab-ce", "gitlab-ee"]
    service_unit = "gitlab-runsvdir.service"
    kev_terms = ["gitlab"]
