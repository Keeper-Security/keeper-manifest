"""Shared URL safety checks used by all outbound HTTP callers.

Why this module exists
----------------------
Every outbound HTTP call in keeper-manifest (service_client, ticket_gate,
notify-webhook, audit sink) must reject:

  1. Non-http(s) schemes — file://, gopher://, ftp:// allow local-file reads
     and protocol pivoting (SSRF classic).
  2. Cloud IMDS / link-local endpoints — http://169.254.169.254/ exposes IAM
     credential material on AWS, GCP, Azure, and DigitalOcean when the process
     runs inside a VM or container.  Scheme-only guards do not stop this because
     the scheme is legitimately http://.

Public surface
--------------
:func:`require_safe_url`  — raises on unsafe URL; returns the URL unchanged.
:func:`is_imds_host`      — True when the host is a known IMDS endpoint.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse

# Scheme allow-list shared across all callers.
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

# Known IMDS hostnames and literal IP strings.
# 169.254.169.254 is used by AWS, GCP, Azure, DigitalOcean, Hetzner, etc.
# 169.254.169.253 is the Azure alternate IMDS address (DNS-resolved).
# fd00:ec2::254 is the AWS IPv6 IMDS address.
# metadata.google.internal resolves to 169.254.169.254 on GCP.
_IMDS_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.169.253",
        "[fd00:ec2::254]",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.internal",  # Azure alt
    }
)

# Link-local network block that contains IMDS addresses.
_LINK_LOCAL_V4 = ipaddress.IPv4Network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")
# AWS/GCP-specific IPv6 IMDS prefix.
_FD00_EC2 = ipaddress.IPv6Network("fd00:ec2::/32")


def is_imds_host(host: str) -> bool:
    """Return True when *host* is a cloud IMDS or link-local address.

    *host* is the bare hostname from a parsed URL (no port, no brackets for
    IPv6 — ``urllib.parse.urlparse`` strips those).
    """
    bare = host.strip().lower().rstrip(".")
    if bare in _IMDS_HOSTS:
        return True
    # Try to parse as IP and check against link-local / IMDS ranges.
    try:
        addr = ipaddress.ip_address(bare.strip("[]"))
        if isinstance(addr, ipaddress.IPv4Address):
            return addr in _LINK_LOCAL_V4
        return addr in _LINK_LOCAL_V6 or addr in _FD00_EC2
    except ValueError:
        pass
    return False


def require_safe_url(
    url: str,
    *,
    context: str = "URL",
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
) -> str:
    """Validate *url* for safe outbound HTTP use.

    Raises :class:`ValueError` when:
    - The scheme is not in *allowed_schemes* (blocks file://, gopher://, etc.)
    - The host is missing
    - The host is a known IMDS / link-local endpoint (blocks cloud credential theft)

    Returns *url* unchanged when all checks pass.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{context} must be a non-empty string")
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise ValueError(
            f"{context} scheme {scheme!r} is not allowed — "
            f"only {sorted(allowed_schemes)} are permitted (SSRF guard)"
        )
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"{context} is missing a host component")
    if is_imds_host(host):
        raise ValueError(
            f"{context} resolves to a cloud IMDS / link-local address ({host!r}); "
            "requests to instance metadata endpoints are blocked (SSRF guard)"
        )
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError as exc:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            infos = []
        for info in infos:
            if is_imds_host(str(info[4][0])):
                raise ValueError(
                    f"{context} host {host!r} resolves to a link-local/IMDS address (SSRF guard)"
                ) from exc
    return url
