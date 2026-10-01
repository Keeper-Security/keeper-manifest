"""Shared URL safety checks used by all outbound HTTP callers.

Why this module exists
----------------------
Every outbound HTTP call in keeper-manifest (service_client, ticket_gate,
notify-webhook, audit sink) must reject:

  1. Non-http(s) schemes - file://, gopher://, ftp:// allow local-file reads
     and protocol pivoting (SSRF classic).
  2. Cloud IMDS / link-local endpoints - http://169.254.169.254/ exposes IAM
     credential material on AWS, GCP, Azure, and DigitalOcean when the process
     runs inside a VM or container.  Scheme-only guards do not stop this because
     the scheme is legitimately http://.

Public surface
--------------
:func:`require_safe_url` - raises on unsafe URL; returns the URL unchanged.
:func:`is_imds_host` - True when the host is a known IMDS endpoint.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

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
    IPv6 - ``urllib.parse.urlparse`` strips those).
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


def is_private_host(host: str) -> bool:
    """Return True when *host* is a literal loopback/private/reserved address.

    Hostnames are not resolved here; :func:`require_safe_url` resolves and checks
    each returned address separately.
    """
    try:
        addr = ipaddress.ip_address(host.strip().lower().rstrip(".").strip("[]"))
    except ValueError:
        return False
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_reserved
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
    )


def require_safe_url(
    url: str,
    *,
    context: str = "URL",
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
    allow_private_targets: bool = True,
) -> str:
    """Validate *url* for safe outbound HTTP use.

    Raises :class:`ValueError` when:
    - The scheme is not in *allowed_schemes* (blocks file://, gopher://, etc.)
    - The host is missing
    - The host is a known IMDS / link-local endpoint (blocks cloud credential theft)
    - ``allow_private_targets`` is False and the host is (or resolves to) a
      loopback/private/reserved address.

    ``allow_private_targets`` defaults to True because several legitimate callers
    deliberately target internal hosts (Commander Service Mode is normally reached
    on ``localhost``). Pass ``allow_private_targets=False`` for any URL that comes
    from *manifest content or an API request body* -- otherwise an untrusted
    manifest can make a privileged runner probe internal-only HTTP services, which
    the IMDS-only check does not prevent.

    Returns *url* unchanged when all checks pass.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{context} must be a non-empty string")
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise ValueError(
            f"{context} scheme {scheme!r} is not allowed - "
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
    if not allow_private_targets and is_private_host(host):
        raise ValueError(
            f"{context} host {host!r} is a loopback/private/reserved address; "
            "internal targets are not permitted for this URL (SSRF guard)"
        )
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError as exc:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            infos = []
        for info in infos:
            resolved = str(info[4][0])
            if is_imds_host(resolved):
                raise ValueError(
                    f"{context} host {host!r} resolves to a link-local/IMDS address (SSRF guard)"
                ) from exc
            if not allow_private_targets and is_private_host(resolved):
                raise ValueError(
                    f"{context} host {host!r} resolves to a loopback/private/reserved "
                    "address; internal targets are not permitted for this URL (SSRF guard)"
                ) from exc
    return url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise urllib.error.HTTPError(
            req.full_url, code, "redirect refused by SSRF guard", headers, fp
        )


_SAFE_URL_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def safe_urlopen(url_or_request: str | urllib.request.Request, *, timeout: float) -> Any:
    """Open a URL after validation without following attacker-controlled redirects."""
    if isinstance(url_or_request, str):
        req = urllib.request.Request(url_or_request)
    else:
        req = url_or_request

    url = req.full_url
    parsed = urllib.parse.urlparse(url)
    original_host = parsed.hostname or ""

    # 1. Validate original URL (this catches scheme, missing host, and initial resolution)
    require_safe_url(url, allow_private_targets=False)

    # 2. Resolve to IP to prevent DNS rebinding TOCTOU
    try:
        ipaddress.ip_address(original_host.strip("[]"))
        resolved_ip = original_host.strip("[]")
    except ValueError:
        try:
            infos = socket.getaddrinfo(original_host, None)
            if not infos:
                raise ValueError(f"Could not resolve host {original_host!r}")
            # Use the first resolved IP
            resolved_ip = str(infos[0][4][0])
        except OSError as exc:
            raise ValueError(f"Could not resolve host {original_host!r}") from exc

    # 3. Validate resolved IP against forbidden subnets (TOCTOU guard)
    if is_imds_host(resolved_ip) or is_private_host(resolved_ip):
        raise ValueError("DNS rebinding detected: host resolved to forbidden subnet")

    # Ensure IPv6 IPs are bracketed in the URL
    try:
        addr = ipaddress.ip_address(resolved_ip)
        if isinstance(addr, ipaddress.IPv6Address):
            url_ip = f"[{resolved_ip}]"
        else:
            url_ip = resolved_ip
    except ValueError:
        url_ip = resolved_ip

    # 4. Connect directly to validated IP with Host header
    netloc = url_ip
    if parsed.port:
        netloc = f"{url_ip}:{parsed.port}"

    new_url = urllib.parse.urlunparse((
        parsed.scheme,
        netloc,
        parsed.path,
        parsed.params,
        parsed.query,
        parsed.fragment
    ))

    new_req = urllib.request.Request(
        new_url,
        data=req.data,
        headers=req.headers,
        origin_req_host=req.origin_req_host,
        unverifiable=req.unverifiable,
        method=req.get_method()
    )
    if not new_req.has_header("Host"):
        new_req.add_unredirected_header("Host", parsed.netloc)

    return _SAFE_URL_OPENER.open(new_req, timeout=timeout)
