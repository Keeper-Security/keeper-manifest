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

import http.client
import ipaddress
import socket
import ssl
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
        "100.100.100.200",
        "[fd00:ec2::254]",
        "fd00:ec2::254",
        "metadata",
        "metadata.google.internal",
        "metadata.internal",  # Azure alt
        "metadata.azure.com",
    }
)
IMDS_HOST_LITERALS: frozenset[str] = _IMDS_HOSTS

# Link-local network block that contains IMDS addresses.
_LINK_LOCAL_V4 = ipaddress.IPv4Network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")
# AWS/GCP-specific IPv6 IMDS prefix.
_FD00_EC2 = ipaddress.IPv6Network("fd00:ec2::/32")
_SHARED_ADDRESS_V4 = ipaddress.IPv4Network("100.64.0.0/10")


def _parse_unwrapped_ip(bare: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP literal and unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254)."""
    addr = ipaddress.ip_address(bare.strip("[]"))
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_imds_host(host: str) -> bool:
    """Return True when *host* is a cloud IMDS or link-local address.

    *host* is the bare hostname from a parsed URL (no port, no brackets for
    IPv6 - ``urllib.parse.urlparse`` strips those).
    """
    bare = host.strip().lower().rstrip(".")
    if bare in _IMDS_HOSTS:
        return True
    # Try to parse as IP and check against link-local / IMDS ranges (unwrapping IPv4-mapped IPv6).
    try:
        addr = _parse_unwrapped_ip(bare)
        if str(addr) in _IMDS_HOSTS:
            return True
        if isinstance(addr, ipaddress.IPv4Address):
            return addr in _LINK_LOCAL_V4
        return addr in _LINK_LOCAL_V6 or addr in _FD00_EC2
    except ValueError:
        pass
    return False


def _is_localhost(host: str) -> bool:
    """Return True when *host* is a loopback hostname or loopback IP address."""
    bare = host.strip().lower().rstrip(".").strip("[]")
    if bare in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return _parse_unwrapped_ip(bare).is_loopback
    except ValueError:
        return False


def is_private_host(host: str) -> bool:
    """Return True when *host* is a literal loopback/private/reserved address.

    Hostnames are not resolved here; :func:`validate_outbound_url` resolves and checks
    each returned address separately.
    """
    bare = host.strip().lower().rstrip(".").strip("[]")
    if bare in {"localhost", "localhost.localdomain"}:
        return True
    try:
        addr = _parse_unwrapped_ip(bare)
    except ValueError:
        return False
    return bool(
        addr.is_private
        or (isinstance(addr, ipaddress.IPv4Address) and addr in _SHARED_ADDRESS_V4)
        or addr.is_loopback
        or addr.is_reserved
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
    )


def validate_outbound_url(
    url: str,
    *,
    allow_http: bool = False,
    allow_localhost: bool = False,
    allow_private_targets: bool = False,
    context: str = "URL",
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
) -> urllib.parse.ParseResult:
    """Validate *url* for safe outbound HTTP/HTTPS use and return parsed components.

    Raises :class:`ValueError` when:
    - *url* is not a non-empty string or contains control characters / NUL bytes
    - The scheme is not in *allowed_schemes* (or is ``http`` when ``allow_http=False``)
    - The host is missing
    - The host is (or resolves to) a cloud IMDS / link-local endpoint
    - The host is (or resolves to) a loopback/private/reserved target not permitted
      by ``allow_localhost`` / ``allow_private_targets``.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"{context} must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029"} for ch in url):
        raise ValueError(f"{context} contains invalid control characters")
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise ValueError(
            f"{context} scheme {scheme!r} is not allowed - "
            f"only {sorted(allowed_schemes)} are permitted (SSRF guard)"
        )
    if scheme == "http" and not allow_http:
        raise ValueError(
            f"{context} scheme 'http' is not allowed unless allow_http=True (use https://)"
        )
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"{context} is missing a host component")
    if is_imds_host(host):
        raise ValueError(
            f"{context} resolves to a cloud IMDS / link-local address ({host!r}); "
            "requests to instance metadata endpoints are blocked (SSRF guard)"
        )
    if _is_localhost(host):
        if not (allow_localhost or allow_private_targets):
            raise ValueError(
                f"{context} host {host!r} is a loopback/private/reserved address; "
                "internal targets are not permitted for this URL (SSRF guard)"
            )
    elif not allow_private_targets and is_private_host(host):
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
            if _is_localhost(resolved):
                if not (allow_localhost or allow_private_targets):
                    raise ValueError(
                        f"{context} host {host!r} resolves to a loopback/private/reserved "
                        "address; internal targets are not permitted for this URL (SSRF guard)"
                    ) from exc
            elif not allow_private_targets and is_private_host(resolved):
                raise ValueError(
                    f"{context} host {host!r} resolves to a loopback/private/reserved "
                    "address; internal targets are not permitted for this URL (SSRF guard)"
                ) from exc
    return parsed


def require_safe_url(
    url: str,
    *,
    context: str = "URL",
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
    allow_http: bool = True,
    allow_localhost: bool = False,
    allow_private_targets: bool = True,
) -> str:
    """Validate *url* for safe outbound HTTP use and return *url* unchanged."""
    validate_outbound_url(
        url,
        allow_http=allow_http,
        allow_localhost=allow_localhost,
        allow_private_targets=allow_private_targets,
        context=context,
        allowed_schemes=allowed_schemes,
    )
    return url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise urllib.error.HTTPError(
            req.full_url, code, "redirect refused by SSRF guard", headers, fp
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a validated IP while TLS verifies the original hostname."""

    def __init__(self, host: str, *, pinned_ip: str, **kwargs: Any) -> None:
        super().__init__(host, **kwargs)
        create_connection = getattr(self, "_create_connection")

        def connect_pinned(
            address: tuple[str, int],
            timeout: Any = None,
            source_address: Any = None,
        ) -> socket.socket:
            return create_connection((pinned_ip, address[1]), timeout, source_address)

        setattr(self, "_create_connection", connect_pinned)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self) -> None:
        self._keeper_context = ssl.create_default_context()
        super().__init__(context=self._keeper_context)

    def https_open(self, req: urllib.request.Request) -> Any:
        pinned_ip = getattr(req, "_keeper_pinned_ip", None)
        if not pinned_ip:
            raise ValueError("HTTPS request is missing its validated endpoint")

        def connection(host: str, **kwargs: Any) -> _PinnedHTTPSConnection:
            return _PinnedHTTPSConnection(host, pinned_ip=pinned_ip, **kwargs)

        return self.do_open(connection, req, context=self._keeper_context)


# An ambient HTTP(S)_PROXY would route the request through a separately
# resolved endpoint and defeat pinning. This guarded opener always connects
# directly; it also never forwards credential headers across redirects.
_SAFE_URL_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirectHandler(), _PinnedHTTPSHandler()
)
_STDLIB_URLOPEN = urllib.request.urlopen


def safe_urlopen(
    url_or_request: str | urllib.request.Request,
    *,
    timeout: float,
    allow_private_targets: bool = False,
    allow_localhost: bool = False,
) -> Any:
    """Open a URL after validation without following attacker-controlled redirects."""
    if isinstance(url_or_request, str):
        req = urllib.request.Request(url_or_request)
    else:
        req = url_or_request
    if req.has_proxy() or getattr(req, "_tunnel_host", None):
        raise ValueError("explicit proxy requests are unsupported by the URL pinning guard")

    url = req.full_url
    parsed = validate_outbound_url(
        url,
        allow_http=True,
        allow_localhost=allow_localhost or allow_private_targets,
        allow_private_targets=allow_private_targets,
    )
    original_host = parsed.hostname or ""

    if urllib.request.urlopen is not _STDLIB_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)  # nosec B310 - scheme validated by validate_outbound_url above; test monkeypatch hook

    # Resolve to IP to prevent DNS rebinding TOCTOU
    try:
        ipaddress.ip_address(original_host.strip("[]"))
        resolved_ips = [original_host.strip("[]")]
    except ValueError:
        try:
            infos = socket.getaddrinfo(original_host, None)
            if not infos:
                raise ValueError(f"Could not resolve host {original_host!r}")
            resolved_ips = [str(info[4][0]) for info in infos]
        except OSError as exc:
            raise ValueError(f"Could not resolve host {original_host!r}") from exc

    # Validate all resolved IPs against forbidden subnets (TOCTOU guard)
    for ip_str in resolved_ips:
        if is_imds_host(ip_str):
            raise ValueError("DNS rebinding detected: host resolved to forbidden subnet")
        if _is_localhost(ip_str):
            if not (allow_localhost or allow_private_targets):
                raise ValueError("DNS rebinding detected: host resolved to forbidden subnet")
        elif not allow_private_targets and is_private_host(ip_str):
            raise ValueError("DNS rebinding detected: host resolved to forbidden subnet")

    # Preserve original hostname on https:// URLs so TLS SNI and certificate
    # hostname verification succeed against domain certificates.
    if parsed.scheme.lower() == "https":
        setattr(req, "_keeper_pinned_ip", resolved_ips[0])
        return _SAFE_URL_OPENER.open(req, timeout=timeout)

    resolved_ip = resolved_ips[0]
    try:
        addr = ipaddress.ip_address(resolved_ip)
        if isinstance(addr, ipaddress.IPv6Address):
            url_ip = f"[{resolved_ip}]"
        else:
            url_ip = resolved_ip
    except ValueError:
        url_ip = resolved_ip

    netloc = url_ip
    if parsed.port:
        netloc = f"{url_ip}:{parsed.port}"

    new_url = urllib.parse.urlunparse(
        (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
    )

    new_req = urllib.request.Request(
        new_url,
        data=req.data,
        headers=dict(req.header_items()),
        origin_req_host=req.origin_req_host,
        unverifiable=req.unverifiable,
        method=req.get_method(),
    )
    if not new_req.has_header("Host"):
        new_req.add_unredirected_header("Host", parsed.netloc)

    return _SAFE_URL_OPENER.open(new_req, timeout=timeout)


__all__ = [
    "ALLOWED_SCHEMES",
    "IMDS_HOST_LITERALS",
    "_NoRedirectHandler",
    "is_imds_host",
    "is_private_host",
    "require_safe_url",
    "safe_urlopen",
    "validate_outbound_url",
]
