"""Single-owner connect-time IP-pinned, redirect-revalidated outbound HTTP(S) boundary.

All outbound HTTP/HTTPS egress in keeper-manifest routes through this module.

Security invariants
-------------------
1. Strict URL & scheme validation:
   - Only ``http`` and ``https`` (``http`` requires explicit ``allow_http=True``).
   - Rejects embedded userinfo (``user:pass@``), URL fragments (``#...``),
     IPv6 zone/scope IDs (``%eth0`` / ``%25eth0``), percent-encoded hostnames,
     backslashes in authority, non-ASCII hostnames, and all control/whitespace
     characters.
2. Single-shot DNS resolution & all-IP validation:
   - Resolves hostnames exactly ONCE per hop via
     ``socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)``.
   - Validates EVERY returned address (unwrapping IPv4-mapped IPv6 and checking
     NAT64 embedded IPv4): cloud IMDS/link-local, multicast, unspecified, and
     reserved ranges are ALWAYS blocked even when ``allow_private_targets=True``.
   - Loopback and RFC1918/ULA/CGNAT ranges are blocked unless explicitly opted in.
3. Connect-time IP pinning:
   - Dials ``(pinned_ip, port)`` directly via ``http.client.HTTPConnection`` /
     ``HTTPSConnection`` subclasses while preserving ``Host: <original_host>[:port]``
     and TLS ``server_hostname=<original_host>`` SNI + certificate verification.
   - Immune to DNS rebinding between validation and connect.
4. Mandatory TLS verification:
   - Rejects ``verify=False``, ``insecure=True``, or any ``SSLContext`` without
     ``verify_mode == ssl.CERT_REQUIRED`` and ``check_hostname is True``.
5. Manual redirect handling:
   - Never uses ``urllib.request`` blind redirect following.
   - When ``follow_redirects=True`` (max hops default 5), every redirect target
     is resolved via ``urljoin``, checked against HTTPS->HTTP downgrade (default
     deny), re-parsed, re-validated, re-resolved, and re-pinned, and sensitive
     auth/cookie headers are stripped on cross-origin hops.
   - ``safe_urlopen`` defaults to ``follow_redirects=False`` (raises
     ``urllib.error.HTTPError`` on 3xx) for credential-bearing API callers.
6. Proxy immunity:
   - Ignores ``HTTP_PROXY`` / ``HTTPS_PROXY`` / ``ALL_PROXY`` / ``NO_PROXY``
     environment variables unconditionally; rejects explicit request proxies.
7. Bounded timeouts and response size:
   - Requires a finite positive timeout and enforces ``max_response_bytes``
     (default 10 MiB) cumulatively across reads.
"""

from __future__ import annotations

import http.client
import io
import ipaddress
import math
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_DEFAULT_MAX_ERROR_BODY_BYTES = 1 * 1024 * 1024
_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_SENSITIVE_REDIRECT_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-vault-token",
        "x-api-key",
    }
)

_IMDS_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.169.253",
        "100.100.100.200",
        "[fd00:ec2::254]",
        "fd00:ec2::254",
        "metadata",
        "metadata.google.internal",
        "metadata.internal",
        "metadata.azure.com",
    }
)
IMDS_HOST_LITERALS: frozenset[str] = _IMDS_HOSTS

_LINK_LOCAL_V4 = ipaddress.IPv4Network("169.254.0.0/16")
_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")
_FD00_EC2 = ipaddress.IPv6Network("fd00:ec2::/32")
_SHARED_ADDRESS_V4 = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")


class NetBoundaryError(ValueError):
    """Raised when an outbound HTTP(S) request violates network boundary policy."""


class CrossOriginBodyRedirectError(NetBoundaryError):
    """Raised when a cross-origin redirect would forward a request body without explicit opt-in."""


@dataclass(frozen=True)
class ResolvedTarget:
    """Validated URL components bound to a single-shot resolved pinned IP."""

    url: str
    parsed: urllib.parse.SplitResult
    scheme: str
    host: str
    port: int
    pinned_ip: str
    resolved_ips: tuple[str, ...]
    dns_lookups: int


def _has_control_or_newline(text: str) -> bool:
    return any(
        ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029"} for ch in text
    )


def _has_bad_url_char(url: str) -> bool:
    return any(
        ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029"} or ch.isspace()
        for ch in url
    )


def _parse_unwrapped_ip(bare: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP literal (rejecting zone IDs) and unwrap IPv4-mapped IPv6."""
    if "%" in bare:
        raise ValueError("IPv6 zone/scope IDs are forbidden")
    addr = ipaddress.ip_address(bare.strip("[]"))
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_imds_host(host: str) -> bool:
    """Return True when *host* is a cloud IMDS or link-local address."""
    bare = host.strip().lower().rstrip(".")
    if bare in _IMDS_HOSTS:
        return True
    try:
        addr = _parse_unwrapped_ip(bare)
        if str(addr) in _IMDS_HOSTS:
            return True
        if isinstance(addr, ipaddress.IPv4Address):
            return addr in _LINK_LOCAL_V4
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL_USE:
            embedded = ipaddress.IPv4Address(addr.packed[-4:])
            return str(embedded) in _IMDS_HOSTS or embedded in _LINK_LOCAL_V4
        return addr in _LINK_LOCAL_V6 or addr in _FD00_EC2
    except ValueError:
        pass
    return False


def _is_localhost(host: str) -> bool:
    """Return True when *host* is a loopback hostname or loopback IP address."""
    bare = host.strip().lower().rstrip(".").strip("[]")
    if bare in {"localhost", "localhost.localdomain"} or bare.endswith(".localhost"):
        return True
    try:
        addr = _parse_unwrapped_ip(bare)
        if addr.is_loopback:
            return True
        if isinstance(addr, ipaddress.IPv6Address) and (
            addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL_USE
        ):
            return ipaddress.IPv4Address(addr.packed[-4:]).is_loopback
        return False
    except ValueError:
        return False


def is_private_host(host: str) -> bool:
    """Return True when *host* is a literal loopback/private/reserved address."""
    bare = host.strip().lower().rstrip(".").strip("[]")
    if bare in {"localhost", "localhost.localdomain"} or bare.endswith(".localhost"):
        return True
    try:
        addr = _parse_unwrapped_ip(bare)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and (
        addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL_USE
    ):
        embedded = ipaddress.IPv4Address(addr.packed[-4:])
        if _is_disallowed_non_imds(embedded, allow_localhost=False, allow_private_targets=False):
            return True
    return bool(
        addr.is_private
        or (isinstance(addr, ipaddress.IPv4Address) and addr in _SHARED_ADDRESS_V4)
        or addr.is_loopback
        or addr.is_reserved
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
    )


def _is_disallowed_non_imds(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_localhost: bool,
    allow_private_targets: bool,
) -> bool:
    if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return True
    # Check loopback before is_reserved because Python 3.12 marks ::1 as is_reserved=True.
    if addr.is_loopback:
        return not (allow_localhost or allow_private_targets)
    if addr.is_reserved:
        return True
    if addr.is_private or (isinstance(addr, ipaddress.IPv4Address) and addr in _SHARED_ADDRESS_V4):
        return not allow_private_targets
    return False


def _validate_ip_address(
    raw_ip: str,
    *,
    context: str,
    host_label: str,
    allow_localhost: bool,
    allow_private_targets: bool,
    from_dns: bool = False,
) -> str:
    bare = raw_ip.strip().strip("[]")
    if "%" in bare:
        raise NetBoundaryError(
            f"{context} {'resolved to' if from_dns else 'uses'} an IPv6 zone/scope ID "
            f"({host_label!r}); zone IDs are blocked (SSRF guard)"
        )
    try:
        addr = _parse_unwrapped_ip(bare)
    except ValueError as exc:
        raise NetBoundaryError(
            f"{context} has invalid IP address for host {host_label!r} (SSRF guard)"
        ) from exc

    if (
        str(addr) in _IMDS_HOSTS
        or addr.is_link_local
        or (isinstance(addr, ipaddress.IPv6Address) and addr in _FD00_EC2)
    ):
        msg = (
            f"{context} host {host_label!r} resolves to a link-local/IMDS address (SSRF guard)"
            if from_dns
            else f"{context} resolves to a cloud IMDS / link-local address ({host_label!r}); "
            "requests to instance metadata endpoints are blocked (SSRF guard)"
        )
        raise NetBoundaryError(msg)
    if addr.is_multicast or addr.is_unspecified or (addr.is_reserved and not addr.is_loopback):
        raise NetBoundaryError(
            f"{context} host {host_label!r} resolves to a loopback/private/reserved "
            "address; internal targets are not permitted for this URL (SSRF guard)"
        )
    if isinstance(addr, ipaddress.IPv6Address) and (
        addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL_USE
    ):
        embedded = ipaddress.IPv4Address(addr.packed[-4:])
        _validate_ip_address(
            str(embedded),
            context=context,
            host_label=host_label,
            allow_localhost=allow_localhost,
            allow_private_targets=allow_private_targets,
            from_dns=from_dns,
        )
    if _is_disallowed_non_imds(
        addr,
        allow_localhost=allow_localhost,
        allow_private_targets=allow_private_targets,
    ):
        prefix = "DNS rebinding detected: " if from_dns else ""
        raise NetBoundaryError(
            f"{prefix}{context} host {host_label!r} is a loopback/private/reserved "
            "address; internal targets are not permitted for this URL (SSRF guard)"
        )
    return str(addr)


def format_url_origin(url: str) -> str:
    """Return origin-only display form (scheme + host + optional port)."""
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return "<invalid-url>"
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if not scheme or not host:
        return "<redacted-url>"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port is not None else host
    return urllib.parse.urlunsplit((scheme, netloc, "", "", ""))


def _parse_and_validate_url_syntax(
    url: str,
    *,
    allow_http: bool,
    context: str,
    allowed_schemes: frozenset[str],
) -> tuple[urllib.parse.SplitResult, str, str, int]:
    if not isinstance(url, str) or not url:
        raise NetBoundaryError(f"{context} must be a non-empty string")
    if _has_bad_url_char(url):
        raise NetBoundaryError(f"{context} contains invalid control or whitespace characters")
    if "#" in url:
        raise NetBoundaryError(f"{context} must not contain a URL fragment (SSRF guard)")

    parsed = urllib.parse.urlsplit(url)
    if parsed.fragment:
        raise NetBoundaryError(f"{context} must not contain a URL fragment (SSRF guard)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise NetBoundaryError(
            f"{context} must not contain embedded userinfo credentials (SSRF guard)"
        )
    if "\\" in parsed.netloc:
        raise NetBoundaryError(f"{context} must not contain backslashes in authority (SSRF guard)")
    if "%" in parsed.netloc:
        raise NetBoundaryError(
            f"{context} must not contain percent-encoding or IPv6 zone IDs in host (SSRF guard)"
        )

    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise NetBoundaryError(
            f"{context} scheme {scheme!r} is not allowed - "
            f"only {sorted(allowed_schemes)} are permitted (SSRF guard)"
        )
    if scheme == "http" and not allow_http:
        raise NetBoundaryError(
            f"{context} scheme 'http' is not allowed unless allow_http=True (use https://)"
        )

    host = parsed.hostname or ""
    if not host:
        raise NetBoundaryError(f"{context} is missing a host component")
    try:
        host.encode("ascii")
    except UnicodeEncodeError as exc:
        raise NetBoundaryError(f"{context} host must be ASCII/punycode (SSRF guard)") from exc

    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise NetBoundaryError(f"{context} has an invalid port") from exc
    if raw_port is None:
        port = 443 if scheme == "https" else 80
    else:
        if raw_port < 1 or raw_port > 65535:
            raise NetBoundaryError(f"{context} port {raw_port} is out of range")
        port = raw_port
    return parsed, scheme, host, port


def _check_hostname_policy(
    host: str,
    *,
    context: str,
    allow_localhost: bool,
    allow_private_targets: bool,
) -> None:
    if is_imds_host(host):
        raise NetBoundaryError(
            f"{context} resolves to a cloud IMDS / link-local address ({host!r}); "
            "requests to instance metadata endpoints are blocked (SSRF guard)"
        )
    if _is_localhost(host) and not (allow_localhost or allow_private_targets):
        raise NetBoundaryError(
            f"{context} host {host!r} is a loopback/private/reserved address; "
            "internal targets are not permitted for this URL (SSRF guard)"
        )


def _validate_and_resolve(
    url: str,
    *,
    allow_http: bool = False,
    allow_localhost: bool = False,
    allow_private_targets: bool = False,
    fail_closed_dns: bool = True,
    context: str = "URL",
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
) -> ResolvedTarget:
    """Validate URL syntax, host policy, resolve DNS once, and validate every returned IP."""
    parsed, scheme, host, port = _parse_and_validate_url_syntax(
        url,
        allow_http=allow_http,
        context=context,
        allowed_schemes=allowed_schemes,
    )
    _check_hostname_policy(
        host,
        context=context,
        allow_localhost=allow_localhost,
        allow_private_targets=allow_private_targets,
    )

    bare = host.strip("[]")
    try:
        ipaddress.ip_address(bare)
        is_literal = True
    except ValueError:
        is_literal = False

    if is_literal:
        pinned_ip = _validate_ip_address(
            bare,
            context=context,
            host_label=host,
            allow_localhost=allow_localhost,
            allow_private_targets=allow_private_targets,
            from_dns=False,
        )
        return ResolvedTarget(
            url=url,
            parsed=parsed,
            scheme=scheme,
            host=host,
            port=port,
            pinned_ip=pinned_ip,
            resolved_ips=(pinned_ip,),
            dns_lookups=0,
        )

    # Single-shot DNS resolution per hop.
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    except OSError as exc:
        if not fail_closed_dns:
            return ResolvedTarget(
                url=url,
                parsed=parsed,
                scheme=scheme,
                host=host,
                port=port,
                pinned_ip="",
                resolved_ips=(),
                dns_lookups=1,
            )
        raise NetBoundaryError(
            f"{context} host {host!r} could not be resolved (SSRF guard)"
        ) from exc

    if not infos:
        if not fail_closed_dns:
            return ResolvedTarget(
                url=url,
                parsed=parsed,
                scheme=scheme,
                host=host,
                port=port,
                pinned_ip="",
                resolved_ips=(),
                dns_lookups=1,
            )
        raise NetBoundaryError(f"{context} host {host!r} could not be resolved (SSRF guard)")

    validated_ips: list[str] = []
    for info in infos:
        raw_ip = str(info[4][0])
        checked_ip = _validate_ip_address(
            raw_ip,
            context=context,
            host_label=host,
            allow_localhost=allow_localhost,
            allow_private_targets=allow_private_targets,
            from_dns=True,
        )
        if checked_ip not in validated_ips:
            validated_ips.append(checked_ip)

    return ResolvedTarget(
        url=url,
        parsed=parsed,
        scheme=scheme,
        host=host,
        port=port,
        pinned_ip=validated_ips[0],
        resolved_ips=tuple(validated_ips),
        dns_lookups=1,
    )


def validate_outbound_url(
    url: str,
    *,
    allow_http: bool = False,
    allow_localhost: bool = False,
    allow_private_targets: bool = False,
    fail_closed_dns: bool = True,
    context: str = "URL",
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
) -> urllib.parse.ParseResult:
    """Validate *url* for safe outbound HTTP/HTTPS use and return parsed components."""
    target = _validate_and_resolve(
        url,
        allow_http=allow_http,
        allow_localhost=allow_localhost,
        allow_private_targets=allow_private_targets,
        fail_closed_dns=fail_closed_dns,
        context=context,
        allowed_schemes=allowed_schemes,
    )
    return urllib.parse.urlparse(target.url)


def require_safe_url(
    url: str,
    *,
    context: str = "URL",
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
    allow_http: bool = False,
    allow_localhost: bool = False,
    allow_private_targets: bool = False,
    fail_closed_dns: bool = True,
) -> str:
    """Validate *url* for safe outbound HTTP/HTTPS use and return *url* unchanged."""
    _validate_and_resolve(
        url,
        allow_http=allow_http,
        allow_localhost=allow_localhost,
        allow_private_targets=allow_private_targets,
        fail_closed_dns=fail_closed_dns,
        context=context,
        allowed_schemes=allowed_schemes,
    )
    return url


def _require_verified_ssl_context(ssl_context: ssl.SSLContext | None) -> ssl.SSLContext:
    if ssl_context is None:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        if not isinstance(ssl_context, ssl.SSLContext):
            raise NetBoundaryError("ssl_context must be an ssl.SSLContext instance")
        ctx = ssl_context
    if ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:
        raise NetBoundaryError(
            "TLS verification cannot be disabled (CERT_REQUIRED and check_hostname=True mandatory)"
        )
    if (
        ctx.maximum_version != ssl.TLSVersion.MAXIMUM_SUPPORTED
        and ctx.maximum_version < ssl.TLSVersion.TLSv1_2
    ):
        raise NetBoundaryError("TLS maximum version must be TLSv1.2 or higher")
    if ctx.minimum_version == ssl.TLSVersion.MINIMUM_SUPPORTED:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    elif ctx.minimum_version < ssl.TLSVersion.TLSv1_2:
        raise NetBoundaryError("TLS minimum version must be TLSv1.2 or higher")
    return ctx


def _validate_tls_flags(*, verify: bool, insecure: bool) -> None:
    if verify is not True or insecure is not False:
        raise NetBoundaryError(
            "TLS verification cannot be disabled (verify=True and insecure=False mandatory)"
        )


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise NetBoundaryError("timeout must be a positive finite number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0:
        raise NetBoundaryError("timeout must be a positive finite number")
    return val


def _validate_max_response_bytes(max_response_bytes: int) -> int:
    if (
        isinstance(max_response_bytes, bool)
        or not isinstance(max_response_bytes, int)
        or max_response_bytes <= 0
    ):
        raise NetBoundaryError("max_response_bytes must be a positive integer")
    return max_response_bytes


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated pinned IP while keeping Host intact."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float,
        source_address: tuple[str, int] | None = None,
    ) -> None:
        if not pinned_ip:
            raise NetBoundaryError("HTTP connection requires a validated pinned IP")
        super().__init__(host=host, port=port, timeout=timeout, source_address=source_address)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            getattr(self, "source_address", None),
        )
        if getattr(self, "_tunnel_host", None):
            raise NetBoundaryError("HTTP tunneling/proxies are unsupported by network boundary")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pinned IP while verifying TLS against original host."""

    def __init__(
        self,
        host: str,
        port: int = 443,
        *,
        pinned_ip: str,
        context: ssl.SSLContext | None = None,
        timeout: float = 10.0,
        source_address: tuple[str, int] | None = None,
    ) -> None:
        if not pinned_ip:
            raise NetBoundaryError("HTTPS connection requires a validated pinned IP")
        verified_ctx = _require_verified_ssl_context(context)
        super().__init__(
            host=host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=verified_ctx,
        )
        self._pinned_ip = pinned_ip
        self._original_host = host
        self._verified_context = verified_ctx

    def connect(self) -> None:
        if (
            self._verified_context.verify_mode != ssl.CERT_REQUIRED
            or not self._verified_context.check_hostname
        ):
            raise NetBoundaryError(
                "TLS verification cannot be disabled (CERT_REQUIRED and check_hostname=True mandatory)"
            )
        if getattr(self, "_tunnel_host", None):
            raise NetBoundaryError("HTTPS tunneling/proxies are unsupported by network boundary")
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            getattr(self, "source_address", None),
        )
        try:
            self.sock = self._verified_context.wrap_socket(
                raw_sock,
                server_hostname=self._original_host,
            )
        except BaseException:
            raw_sock.close()
            raise


class _BoundedHTTPResponse:
    """Context-managed HTTP response wrapper enforcing cumulative byte limits."""

    def __init__(
        self,
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        *,
        url: str,
        max_response_bytes: int,
    ) -> None:
        self._conn = conn
        self._resp = resp
        self.url = url
        self.status = resp.status
        self.code = resp.status
        self.reason = resp.reason
        self.headers = resp.headers
        self._max_response_bytes = max_response_bytes
        self._bytes_read = 0
        self._closed = False

    def __enter__(self) -> _BoundedHTTPResponse:
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    def getcode(self) -> int:
        return self.status

    def geturl(self) -> str:
        return self.url

    def info(self) -> http.client.HTTPMessage:
        return self.headers

    def read(self, amt: int | None = -1) -> bytes:
        if self._closed:
            return b""
        remaining = self._max_response_bytes - self._bytes_read
        if remaining <= 0:
            # Check if EOF or overflow
            probe = self._resp.read(1)
            if probe:
                self.close()
                raise NetBoundaryError(
                    f"response body exceeded max_response_bytes={self._max_response_bytes}"
                )
            return b""
        if amt is None or amt < 0:
            chunk = self._resp.read(remaining + 1)
            if len(chunk) > remaining:
                self.close()
                raise NetBoundaryError(
                    f"response body exceeded max_response_bytes={self._max_response_bytes}"
                )
            self._bytes_read += len(chunk)
            return chunk
        to_read = min(amt, remaining + 1)
        chunk = self._resp.read(to_read)
        if self._bytes_read + len(chunk) > self._max_response_bytes:
            self.close()
            raise NetBoundaryError(
                f"response body exceeded max_response_bytes={self._max_response_bytes}"
            )
        self._bytes_read += len(chunk)
        return chunk

    def readinto(self, b: Any) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._resp.close()
        finally:
            self._conn.close()


def _sanitize_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    clean: dict[str, str] = {}
    if not headers:
        return clean
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise NetBoundaryError("HTTP header names and values must be strings")
        if _has_control_or_newline(key) or _has_control_or_newline(value):
            raise NetBoundaryError("HTTP header contains invalid control characters")
        clean[key] = value
    return clean


def _validate_method(method: str) -> str:
    if not isinstance(method, str) or not method.strip() or _has_bad_url_char(method):
        raise NetBoundaryError("HTTP method must be a non-empty token without control characters")
    upper = method.upper()
    if not upper.isascii() or not all(ch.isalnum() or ch in "-_" for ch in upper):
        raise NetBoundaryError(f"invalid HTTP method {method!r}")
    return upper


def _build_request_target(parsed: urllib.parse.SplitResult) -> str:
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    target = f"{path}?{parsed.query}" if parsed.query else path
    if _has_bad_url_char(target):
        raise NetBoundaryError("request target contains invalid control or whitespace characters")
    return target


def _validate_redirect_hop(
    *,
    current_target: ResolvedTarget,
    headers: http.client.HTTPMessage,
    allow_http: bool,
    allow_localhost: bool,
    allow_private_targets: bool,
    allow_https_downgrade: bool,
    context: str,
) -> ResolvedTarget:
    """Resolve, check downgrade, re-validate, re-resolve, and re-pin one redirect hop."""
    locations = headers.get_all("Location") or []
    if len(locations) != 1:
        raise NetBoundaryError("redirect response must contain exactly one Location header")
    raw_location = locations[0]
    if not raw_location or _has_bad_url_char(raw_location):
        raise NetBoundaryError("redirect Location header is empty or contains invalid characters")
    next_url = urllib.parse.urljoin(current_target.url, raw_location)
    next_scheme = urllib.parse.urlsplit(next_url).scheme.lower()
    if current_target.scheme == "https" and next_scheme == "http" and not allow_https_downgrade:
        raise NetBoundaryError(
            "HTTPS to HTTP redirect downgrade refused by network boundary (SSRF/TLS guard)"
        )
    return _validate_and_resolve(
        next_url,
        allow_http=allow_http,
        allow_localhost=allow_localhost,
        allow_private_targets=allow_private_targets,
        fail_closed_dns=True,
        context=context,
    )


def _canonical_origin(target: ResolvedTarget) -> tuple[str, str, int]:
    """Return canonical ``(scheme, normalized_host, port)`` tuple for origin comparisons."""
    return (target.scheme.lower(), target.host.lower().rstrip("."), int(target.port))


def _authorize_redirect_hop(
    *,
    status: int,
    current_target: ResolvedTarget,
    next_target: ResolvedTarget,
    req_method: str,
    req_data: bytes | None,
    req_headers: dict[str, str],
    allow_cross_origin_body_redirect: bool,
) -> tuple[str, bytes | None, dict[str, str]]:
    """Authorize redirect headers and body together as one capability decision."""
    next_method = req_method
    next_data = req_data
    next_headers = dict(req_headers)

    if status == 303 or (status in {301, 302} and req_method == "POST"):
        next_method = "GET"
        next_data = None
        next_headers = {
            k: v
            for k, v in next_headers.items()
            if k.lower() not in {"content-length", "content-type"}
        }

    same_origin = _canonical_origin(next_target) == _canonical_origin(current_target)
    if not same_origin:
        next_headers = {
            k: v for k, v in next_headers.items() if k.lower() not in _SENSITIVE_REDIRECT_HEADERS
        }
        if next_data is not None and not allow_cross_origin_body_redirect:
            raise CrossOriginBodyRedirectError(
                f"cross-origin {status} redirect refused: request body forwarding to a "
                "different origin requires explicit allow_cross_origin_body_redirect=True"
            )
    return next_method, next_data, next_headers


def _open_pinned_connection(
    target: ResolvedTarget,
    *,
    timeout: float,
    ssl_context: ssl.SSLContext | None,
) -> http.client.HTTPConnection:
    if target.scheme == "https":
        ctx = _require_verified_ssl_context(ssl_context)
        return _PinnedHTTPSConnection(
            target.host,
            port=target.port,
            pinned_ip=target.pinned_ip,
            context=ctx,
            timeout=timeout,
        )
    return _PinnedHTTPConnection(
        target.host,
        port=target.port,
        pinned_ip=target.pinned_ip,
        timeout=timeout,
    )


def _coerce_request(
    url_or_request: str | urllib.request.Request,
    *,
    method: str | None,
    data: bytes | None,
    headers: Mapping[str, str] | None,
) -> tuple[str, str, bytes | None, dict[str, str]]:
    if isinstance(url_or_request, urllib.request.Request):
        if url_or_request.has_proxy() or getattr(url_or_request, "_tunnel_host", None):
            raise NetBoundaryError("explicit proxy requests are unsupported by network boundary")
        url = url_or_request.full_url
        req_method = method or url_or_request.get_method()
        req_data: Any = url_or_request.data if data is None else data
        req_headers = dict(url_or_request.header_items())
        if headers:
            req_headers.update(headers)
    else:
        url = url_or_request
        req_method = method or ("POST" if data is not None else "GET")
        req_data = data
        req_headers = dict(headers) if headers else {}

    if req_data is not None and not isinstance(req_data, (bytes, bytearray)):
        raise NetBoundaryError("request body must be bytes or bytearray")
    clean_method = _validate_method(req_method)
    clean_headers = _sanitize_headers(req_headers)
    return url, clean_method, (bytes(req_data) if req_data is not None else None), clean_headers


def open_url(
    url_or_request: str | urllib.request.Request,
    *,
    method: str | None = None,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float,
    allow_http: bool = False,
    allow_private_targets: bool = False,
    allow_localhost: bool = False,
    follow_redirects: bool = True,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    allow_https_downgrade: bool = False,
    allow_cross_origin_body_redirect: bool = False,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    verify: bool = True,
    insecure: bool = False,
    ssl_context: ssl.SSLContext | None = None,
    context: str = "URL",
) -> _BoundedHTTPResponse:
    """Execute a connect-time IP-pinned HTTP(S) request through the single egress boundary.

    Returns a context-managed :class:`_BoundedHTTPResponse` for 2xx/3xx (when
    not redirected); raises ``urllib.error.HTTPError`` for 4xx/5xx or refused
    redirects when ``follow_redirects=False``.
    """
    _validate_tls_flags(verify=verify, insecure=insecure)
    valid_timeout = _validate_timeout(timeout)
    valid_max_bytes = _validate_max_response_bytes(max_response_bytes)
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int) or max_redirects < 0:
        raise NetBoundaryError("max_redirects must be a non-negative integer")

    url, req_method, req_data, req_headers = _coerce_request(
        url_or_request,
        method=method,
        data=data,
        headers=headers,
    )

    target = _validate_and_resolve(
        url,
        allow_http=allow_http,
        allow_localhost=allow_localhost,
        allow_private_targets=allow_private_targets,
        fail_closed_dns=True,
        context=context,
    )

    hops = 0
    while True:
        req_target = _build_request_target(target.parsed)
        conn = _open_pinned_connection(target, timeout=valid_timeout, ssl_context=ssl_context)
        try:
            conn.request(req_method, req_target, body=req_data, headers=req_headers)
            resp = conn.getresponse()
        except BaseException:
            conn.close()
            raise

        status = int(resp.status)
        if status in _REDIRECT_STATUSES:
            if not follow_redirects:
                err_body = resp.read(min(valid_max_bytes, _DEFAULT_MAX_ERROR_BODY_BYTES))
                resp_headers = resp.headers
                resp.close()
                conn.close()
                raise urllib.error.HTTPError(
                    target.url,
                    status,
                    "redirect refused by SSRF guard",
                    resp_headers,
                    io.BytesIO(err_body),
                )
            if hops >= max_redirects:
                resp.close()
                conn.close()
                raise NetBoundaryError(
                    f"too many redirects (exceeded max_redirects={max_redirects})"
                )
            resp_headers = resp.headers
            resp.close()
            conn.close()
            next_target = _validate_redirect_hop(
                current_target=target,
                headers=resp_headers,
                allow_http=allow_http,
                allow_localhost=allow_localhost,
                allow_private_targets=allow_private_targets,
                allow_https_downgrade=allow_https_downgrade,
                context=context,
            )
            req_method, req_data, req_headers = _authorize_redirect_hop(
                status=status,
                current_target=target,
                next_target=next_target,
                req_method=req_method,
                req_data=req_data,
                req_headers=req_headers,
                allow_cross_origin_body_redirect=allow_cross_origin_body_redirect,
            )
            target = next_target
            hops += 1
            continue

        if status >= 400:
            err_body = resp.read(min(valid_max_bytes, _DEFAULT_MAX_ERROR_BODY_BYTES))
            resp_headers = resp.headers
            reason = resp.reason
            resp.close()
            conn.close()
            raise urllib.error.HTTPError(
                target.url,
                status,
                reason,
                resp_headers,
                io.BytesIO(err_body),
            )

        return _BoundedHTTPResponse(
            conn,
            resp,
            url=target.url,
            max_response_bytes=valid_max_bytes,
        )


def safe_urlopen(
    url_or_request: str | urllib.request.Request,
    *,
    timeout: float,
    allow_http: bool = False,
    allow_private_targets: bool = False,
    allow_localhost: bool = False,
    follow_redirects: bool = False,
    max_redirects: int = 0,
    allow_https_downgrade: bool = False,
    allow_cross_origin_body_redirect: bool = False,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    verify: bool = True,
    insecure: bool = False,
    ssl_context: ssl.SSLContext | None = None,
) -> _BoundedHTTPResponse:
    """Backwards-compatible wrapper defaulting to ``follow_redirects=False``.

    Credential-bearing API callers (Slack, Jira/ServiceNow, Vault, Service Mode,
    Drift Watch) must refuse redirects by default so tokens are never steered.
    """
    return open_url(
        url_or_request,
        timeout=timeout,
        allow_http=allow_http,
        allow_private_targets=allow_private_targets,
        allow_localhost=allow_localhost,
        follow_redirects=follow_redirects,
        max_redirects=max_redirects,
        allow_https_downgrade=allow_https_downgrade,
        allow_cross_origin_body_redirect=allow_cross_origin_body_redirect,
        max_response_bytes=max_response_bytes,
        verify=verify,
        insecure=insecure,
        ssl_context=ssl_context,
    )


__all__ = [
    "ALLOWED_SCHEMES",
    "CrossOriginBodyRedirectError",
    "DEFAULT_MAX_REDIRECTS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "IMDS_HOST_LITERALS",
    "NetBoundaryError",
    "ResolvedTarget",
    "_BoundedHTTPResponse",
    "_PinnedHTTPConnection",
    "_PinnedHTTPSConnection",
    "_authorize_redirect_hop",
    "_canonical_origin",
    "_is_localhost",
    "_validate_and_resolve",
    "_validate_redirect_hop",
    "format_url_origin",
    "is_imds_host",
    "is_private_host",
    "open_url",
    "require_safe_url",
    "safe_urlopen",
    "validate_outbound_url",
]
