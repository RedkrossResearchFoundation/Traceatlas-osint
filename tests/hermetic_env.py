"""Keep fixture tests independent of provider credentials in the shell.

Developers and CI runners often export GITHUB_TOKEN or similar keys. Optional
credentials change source planning (for example, a configured GitHub token
requires an unattended entitlement), so fixtures must not inherit them.
"""
from __future__ import annotations

import os
from unittest.mock import patch

PROVIDER_CREDENTIALS = (
    "GITHUB_TOKEN", "GH_TOKEN", "GREYNOISE_API_KEY", "IPDATA_API_KEY",
    "MASTODON_ACCESS_TOKEN", "NVD_API_KEY", "ORCID_ACCESS_TOKEN", "SHODAN_API_KEY",
    "URLSCAN_API_KEY", "VIRUSTOTAL_API_KEY", "YOUTUBE_API_KEY",
)


def clear_provider_credentials(test_case) -> None:
    """Remove provider credentials for the duration of one test."""
    patcher = patch.dict(os.environ)
    patcher.start()
    test_case.addCleanup(patcher.stop)
    for name in PROVIDER_CREDENTIALS:
        os.environ.pop(name, None)
