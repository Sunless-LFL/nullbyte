"""Geo-IP resolution using ip-api.com (free, no key required)."""

from __future__ import annotations

import ipaddress
import time
from functools import lru_cache
from typing import Any

import requests

from nullbyte.constants import GEO_IP_API_URL

_LAST_REQUEST: list[float] = [0.0]
_RATE_LIMIT_DELAY = 1.0 / 45  # ip-api free tier: 45 req/s


def is_private(ip: str) -> bool:
    """Return True for any address that must not be sent to the public Geo-IP API.

    Uses the standard library instead of string prefixes, so private, loopback,
    link-local, CGNAT (100.64.0.0/10), documentation (RFC 5737 / RFC 3849) and
    IPv6 unique-local addresses are all covered. Unparseable values are treated
    as private, so they are never sent either.
    """
    try:
        return not ipaddress.ip_address(ip.strip()).is_global
    except ValueError:
        return True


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
