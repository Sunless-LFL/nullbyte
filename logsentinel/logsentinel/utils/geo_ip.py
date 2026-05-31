"""Geo-IP resolution using ip-api.com (free, no key required)."""

from __future__ import annotations

import time
from functools import lru_cache
from typing import Any

import requests

from logsentinel.constants import GEO_IP_API_URL

_PRIVATE_RANGES = (
    "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
    "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "192.168.", "127.", "::1", "localhost",
)

_LAST_REQUEST: list[float] = [0.0]
_RATE_LIMIT_DELAY = 1.0 / 45  # ip-api free tier: 45 req/s


def is_private(ip: str) -> bool:
    return any(ip.startswith(prefix) for prefix in _PRIVATE_RANGES)


@lru_cache(maxsize=512)
def lookup(ip: str, timeout: int = 5) -> dict[str, Any]:
    """Return geo information for an IP address.

    Returns an empty dict for private IPs or on failure.
    """
    if not ip or is_private(ip):
        return {}

    # Respect rate limit
    elapsed = time.monotonic() - _LAST_REQUEST[0]
    if elapsed < _RATE_LIMIT_DELAY:
        time.sleep(_RATE_LIMIT_DELAY - elapsed)

    try:
        url = GEO_IP_API_URL.format(ip=ip)
        resp = requests.get(url, timeout=timeout)
        _LAST_REQUEST[0] = time.monotonic()

        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success" or "country" in data:
                return {
                    "country": data.get("country", ""),
                    "city": data.get("city", ""),
                    "isp": data.get("isp", ""),
                    "proxy": data.get("proxy", False),
                    "hosting": data.get("hosting", False),
                }
    except Exception:
        pass

    return {}


def enrich_finding(finding, enabled: bool = True) -> None:
    """Mutate a Finding in-place by adding geo data to finding.geo."""
    if not enabled or not finding.source_ip:
        return
    geo = lookup(finding.source_ip)
    if geo:
        finding.geo = geo
