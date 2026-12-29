"""Vertical proof for the single-owner outbound network boundary (Codex 418/420/432/438).

Proves all 4 Codex 438 controls using real local loopback TCP/HTTP/TLS servers
and disposable resolver stubs (zero external internet traffic, zero production
bypass flags):

1. Control 1 (Positive): valid HTTP, HTTPS (with real TLS SNI + cert validation),
   safe same-origin/cross-origin manual redirects, and migrated real callers
   (``spiffe_runtime`` / ``audit``) succeed with expected ``Host`` header, SNI,
   pinned IP dial, and single DNS lookup per hop.
2. Control 2 (Negative at final transport boundary): DNS rebinding (1st lookup
   public, 2nd lookup ``127.0.0.1``), mixed DNS records containing loopback,
   302 redirect to loopback secret endpoint, HTTPS->HTTP downgrade redirect,
   URL smuggling (userinfo, fragment, IPv6 zone IDs, backslash authority,
   control/whitespace chars, non-HTTP schemes, IMDS/NAT64/``*.localhost``),
   ignored ``HTTP_PROXY``/``HTTPS_PROXY``/``ALL_PROXY`` env vars, explicit
   request proxy rejection, disabled TLS rejection (``verify=False``,
   ``insecure=True``, weakened ``SSLContext``), redirect hop cap, and response
   size cap all fail closed with 0 unauthorized requests.
3. Control 3 (Ablation A): removing duplicate caller-side ``require_safe_url`` /
   ``validate_outbound_url`` guards still fails closed at ``core.boundaries.net``
   with 0 socket connects.
4. Control 4 (Ablation B): disabling IP pinning or redirect revalidation in a
   disposable monkeypatch causes the rebind/redirect negative checks to FAIL
   (demonstrating the final adapter actually enforces both invariants).
"""

from __future__ import annotations

import datetime
import http.client
import http.server
import ipaddress
import json
import socket
import ssl
import threading
import urllib.parse
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.cli._run import audit as audit_mod
from keeper_manifest.core import spiffe_runtime
from keeper_manifest.core.boundaries import net as km_net
from keeper_manifest.core.boundaries.net import CrossOriginBodyRedirectError, NetBoundaryError

_PUBLIC_TEST_IP = "93.184.216.34"
_ALT_PUBLIC_TEST_IP = "93.184.216.35"


def _make_tls_server_context(
    tmp_path: Path, cn: str = "service.example.test"
) -> tuple[ssl.SSLContext, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{cn}.pem"
    key_path = tmp_path / f"{cn}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_path, key_path)
    return ctx, cert_path


@contextmanager
def _run_http_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
    *,
    ssl_context: ssl.SSLContext | None = None,
) -> Iterator[int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _install_pinned_loopback_bridge(
    monkeypatch: pytest.MonkeyPatch,
    *,
    ip_to_loopback_port: dict[str, int],
    dials: list[tuple[str, int]],
) -> None:
    """Redirect only explicitly permitted test-IP dials to local mock servers.

    Never weakens production policy: ``core.boundaries.net`` still validates
    ``93.184.216.34`` strictly with ``allow_private_targets=False`` and
    ``allow_localhost=False``.
    """
    real_create_connection = socket.create_connection

    def _bridged_connect(
        address: tuple[str, int],
        timeout: float | None = None,
        source_address: tuple[str, int] | None = None,
    ) -> socket.socket:
        host, port = address
        dials.append((host, port))
        if host in ip_to_loopback_port:
            return real_create_connection(
                ("127.0.0.1", ip_to_loopback_port[host]), timeout, source_address
            )
        return real_create_connection((host, port), timeout, source_address)

    monkeypatch.setattr(socket, "create_connection", _bridged_connect)


# ---------------------------------------------------------------------------
# Control 1: Positive (HTTP, HTTPS+SNI, safe redirects, real migrated callers)
# ---------------------------------------------------------------------------


def test_control1_positive_http_https_sni_redirects_and_real_callers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    received: list[tuple[str, str | None, str | None]] = []
    sni_names: list[str | None] = []
    secret_hits: list[str] = []

    class _TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            received.append(
                (self.path, self.headers.get("Host"), self.headers.get("Authorization"))
            )
            if self.path == "/redirect-same":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.end_headers()
                return
            if self.path == "/redirect-cross":
                self.send_response(302)
                self.send_header("Location", "http://other.example.test/final")
                self.end_headers()
                return
            if self.path == "/v1/jwks/example.test":
                body = json.dumps({"keys": [{"kty": "RSA", "kid": "k1"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            received.append(
                (self.path, self.headers.get("Host"), self.headers.get("Authorization"))
            )
            body = b'{"stored": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    class _SecretHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            secret_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"LEAKED")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    server_ctx, cert_path = _make_tls_server_context(tmp_path, "service.example.test")
    server_ctx.set_servername_callback(lambda _sock, name, _ctx: sni_names.append(name))
    client_ctx = ssl.create_default_context(cafile=str(cert_path))

    with (
        _run_http_server(_TargetHandler) as http_port,
        _run_http_server(_TargetHandler, ssl_context=server_ctx) as tls_port,
        _run_http_server(_SecretHandler) as secret_port,
    ):
        assert secret_port != http_port
        lookups: list[tuple[str, object]] = []
        dials: list[tuple[str, int]] = []

        real_getaddrinfo = socket.getaddrinfo

        def _resolve(host: str, port: object, *a: object, **kw: object) -> list[Any]:
            if host == "127.0.0.1":
                return real_getaddrinfo(host, port, *a, **kw)
            lookups.append((host, port))
            ip = _ALT_PUBLIC_TEST_IP if host == "other.example.test" else _PUBLIC_TEST_IP
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 443)))]

        ip_to_loopback_port = {_PUBLIC_TEST_IP: http_port, _ALT_PUBLIC_TEST_IP: http_port}
        monkeypatch.setattr(socket, "getaddrinfo", _resolve)
        _install_pinned_loopback_bridge(
            monkeypatch,
            ip_to_loopback_port=ip_to_loopback_port,
            dials=dials,
        )

        # 1a. Plain HTTP positive through net.open_url
        with km_net.open_url(
            f"http://service.example.test:{http_port}/ok",
            timeout=2.0,
            allow_http=True,
        ) as resp:
            assert resp.status == 200
            assert resp.read() == b'{"ok": true}'
        assert lookups == [("service.example.test", http_port)]
        assert dials == [(_PUBLIC_TEST_IP, http_port)]
        assert received[-1] == ("/ok", f"service.example.test:{http_port}", None)

        # 1b. Cross-origin 302 strips Authorization and re-resolves once per hop
        lookups.clear()
        dials.clear()
        with km_net.open_url(
            f"http://service.example.test:{http_port}/redirect-cross",
            headers={"Authorization": "Bearer secret-tok"},
            timeout=2.0,
            allow_http=True,
            follow_redirects=True,
        ) as resp:
            assert resp.status == 200
            assert resp.read() == b'{"ok": true}'
        assert lookups == [("service.example.test", http_port), ("other.example.test", 80)]
        assert received[-1][0] == "/final"
        assert received[-1][2] is None  # Authorization stripped cross-origin!

        # 1c. HTTPS positive with real TLS SNI + cert verification
        lookups.clear()
        dials.clear()
        ip_to_loopback_port[_PUBLIC_TEST_IP] = tls_port
        with km_net.open_url(
            f"https://service.example.test:{tls_port}/tls-ok",
            timeout=2.0,
            ssl_context=client_ctx,
        ) as resp:
            assert resp.status == 200
            assert resp.read() == b'{"ok": true}'
        assert lookups == [("service.example.test", tls_port)]
        assert dials == [(_PUBLIC_TEST_IP, tls_port)]
        assert sni_names == ["service.example.test"]
        assert received[-1] == ("/tls-ok", f"service.example.test:{tls_port}", None)

        # 1d. Migrated real callers: spiffe_runtime._fetch_jwks & audit._http_post
        monkeypatch.setattr(ssl, "create_default_context", lambda: client_ctx)
        verifier = spiffe_runtime.SpiffeRuntime(
            jwks_url=f"https://service.example.test:{tls_port}",
            trust_domain="example.test",
            timeout_seconds=2,
        )
        jwks = verifier._fetch_jwks()
        assert jwks == {"keys": [{"kty": "RSA", "kid": "k1"}]}

        audit_mod._http_post(f"https://service.example.test:{tls_port}/audit", '{"ev": 1}')
        assert received[-1][0] == "/audit"
        assert secret_hits == []


# ---------------------------------------------------------------------------
# Control 2: Negative at final transport boundary
# ---------------------------------------------------------------------------


def test_control2_dns_rebind_single_lookup_and_mixed_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_hits: list[str] = []
    ok_hits: list[str] = []

    class _OkHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            ok_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    class _SecretHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            secret_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"SECRET")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    with _run_http_server(_OkHandler) as ok_port, _run_http_server(_SecretHandler) as secret_port:
        lookups: list[str] = []
        dials: list[tuple[str, int]] = []

        real_getaddrinfo = socket.getaddrinfo

        def _rebind_resolve(host: str, port: object, *a: object, **kw: object) -> list[Any]:
            if host == "127.0.0.1":
                return real_getaddrinfo(host, port, *a, **kw)
            lookups.append(host)
            # 1st lookup returns public IP; any 2nd lookup returns loopback!
            ip = _PUBLIC_TEST_IP if len(lookups) == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 80)))]

        monkeypatch.setattr(socket, "getaddrinfo", _rebind_resolve)
        _install_pinned_loopback_bridge(
            monkeypatch,
            ip_to_loopback_port={_PUBLIC_TEST_IP: ok_port},
            dials=dials,
        )

        with km_net.open_url(
            f"http://rebind.example.test:{secret_port}/check",
            timeout=2.0,
            allow_http=True,
        ) as resp:
            assert resp.read() == b"OK"
        assert lookups == ["rebind.example.test"]
        assert dials == [(_PUBLIC_TEST_IP, secret_port)]
        assert ok_hits == ["/check"]
        assert secret_hits == []

        # Mixed DNS answer containing both public and loopback fails closed with 0 dials
        dials.clear()
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_TEST_IP, 80)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80)),
            ],
        )
        with pytest.raises(NetBoundaryError):
            km_net.open_url("http://mixed.example.test/check", timeout=2.0, allow_http=True)
        assert dials == []
        assert secret_hits == []


def test_control2_redirect_to_loopback_downgrade_hop_cap_and_size_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_hits: list[str] = []
    secret_port_holder = [0]

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/to-secret":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{secret_port_holder[0]}/secret")
                self.end_headers()
                return
            if self.path == "/downgrade":
                self.send_response(302)
                self.send_header("Location", "http://service.example.test/plain")
                self.end_headers()
                return
            if self.path.startswith("/loop/"):
                n = int(self.path.rsplit("/", 1)[1])
                self.send_response(302)
                self.send_header("Location", f"/loop/{n + 1}")
                self.end_headers()
                return
            if self.path == "/big":
                payload = b"A" * 200
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    class _SecretHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            secret_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"TOP_SECRET")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    server_ctx, cert_path = _make_tls_server_context(tmp_path, "service.example.test")
    client_ctx = ssl.create_default_context(cafile=str(cert_path))

    with (
        _run_http_server(_SecretHandler) as secret_port,
        _run_http_server(_RedirectHandler) as http_port,
        _run_http_server(_RedirectHandler, ssl_context=server_ctx) as tls_port,
    ):
        secret_port_holder[0] = secret_port
        real_getaddrinfo = socket.getaddrinfo
        dials: list[tuple[str, int]] = []
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: (
                real_getaddrinfo(host, port, *a, **kw)
                if host == "127.0.0.1"
                else [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_TEST_IP, int(port or 80)))
                ]
            ),
        )
        ip_to_loopback_port = {_PUBLIC_TEST_IP: http_port}
        _install_pinned_loopback_bridge(
            monkeypatch,
            ip_to_loopback_port=ip_to_loopback_port,
            dials=dials,
        )

        # 302 redirect to http://127.0.0.1:<secret_port>/secret => blocked, 0 hits!
        with pytest.raises(NetBoundaryError):
            km_net.open_url(
                f"http://service.example.test:{http_port}/to-secret",
                timeout=2.0,
                allow_http=True,
                follow_redirects=True,
                max_redirects=5,
            )
        assert secret_hits == []
        assert all(ip != "127.0.0.1" for ip, _p in dials)

        # Redirect hop limit enforced
        with pytest.raises(NetBoundaryError, match="too many redirects"):
            km_net.open_url(
                f"http://service.example.test:{http_port}/loop/0",
                timeout=2.0,
                allow_http=True,
                follow_redirects=True,
                max_redirects=5,
            )

        # Response size limit enforced
        with pytest.raises(NetBoundaryError, match="max_response_bytes"):
            with km_net.open_url(
                f"http://service.example.test:{http_port}/big",
                timeout=2.0,
                allow_http=True,
                max_response_bytes=64,
            ) as resp:
                resp.read()

        # HTTPS -> HTTP downgrade redirect refused by default
        ip_to_loopback_port[_PUBLIC_TEST_IP] = tls_port
        with pytest.raises(NetBoundaryError, match="downgrade"):
            km_net.open_url(
                f"https://service.example.test:{tls_port}/downgrade",
                timeout=2.0,
                allow_http=True,
                follow_redirects=True,
                ssl_context=client_ctx,
            )
        assert secret_hits == []


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://93.184.216.34/secret",
        "https://user:pass@93.184.216.34/x",  # pragma: allowlist secret
        "https://93.184.216.34/x#fragment",
        "https://[2606:2800:220:1:248:1893:25c8:1946%eth0]/x",
        "https://[2606:2800:220:1:248:1893:25c8:1946%25eth0]/x",
        "https://[fe80::1%25eth0]/x",
        "https://service.example.test\\@127.0.0.1/x",
        " https://93.184.216.34/x",
        "https://93.184.216.34/x ",
        "https://93.184.216.34/a b",
        "https://93.184.216.34/\r\nX-Injected: 1",
        "http://169.254.169.254/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[::ffff:127.0.0.1]/secret",
        "https://[64:ff9b::127.0.0.1]/secret",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://evil.localhost/admin",
    ],
)
def test_control2_url_smuggling_and_ssrf_matrix(
    bad_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    dials: list[tuple[str, int]] = []
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda address, *_a, **_k: (
            dials.append(address) or (_ for _ in ()).throw(AssertionError("dialed"))
        ),
    )
    with pytest.raises(NetBoundaryError):
        km_net.open_url(bad_url, timeout=1.0, allow_http=True)
    assert dials == []


def test_control2_proxy_env_ignored_and_tls_disable_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy_hits: list[str] = []

    class _ProxyHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            proxy_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"PROXY_USED")

        def do_CONNECT(self) -> None:
            proxy_hits.append(f"CONNECT {self.path}")
            self.send_response(502)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    class _TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", "6")
            self.end_headers()
            self.wfile.write(b"DIRECT")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    with _run_http_server(_ProxyHandler) as proxy_port, _run_http_server(_TargetHandler) as ok_port:
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        monkeypatch.setenv("HTTP_PROXY", proxy_url)
        monkeypatch.setenv("HTTPS_PROXY", proxy_url)
        monkeypatch.setenv("ALL_PROXY", proxy_url)
        monkeypatch.setenv("http_proxy", proxy_url)
        monkeypatch.setenv("https_proxy", proxy_url)

        real_getaddrinfo = socket.getaddrinfo
        dials: list[tuple[str, int]] = []
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda host, port, *a, **kw: (
                real_getaddrinfo(host, port, *a, **kw)
                if host == "127.0.0.1"
                else [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_TEST_IP, int(port or 80)))
                ]
            ),
        )
        _install_pinned_loopback_bridge(
            monkeypatch,
            ip_to_loopback_port={_PUBLIC_TEST_IP: ok_port},
            dials=dials,
        )

        with km_net.open_url(
            f"http://service.example.test:{ok_port}/direct",
            timeout=2.0,
            allow_http=True,
        ) as resp:
            assert resp.read() == b"DIRECT"
        assert proxy_hits == []
        assert dials == [(_PUBLIC_TEST_IP, ok_port)]

        # Explicit proxy on Request rejected
        proxied_req = urllib.request.Request(f"http://service.example.test:{ok_port}/direct")
        proxied_req.set_proxy(f"127.0.0.1:{proxy_port}", "http")
        with pytest.raises(NetBoundaryError, match="proxy"):
            km_net.open_url(proxied_req, timeout=1.0, allow_http=True)

    # TLS disabling rejected unconditionally before any socket dial
    bad_ctx_no_verify = ssl.create_default_context()
    bad_ctx_no_verify.check_hostname = False
    bad_ctx_no_verify.verify_mode = ssl.CERT_NONE

    bad_ctx_no_host = ssl.create_default_context()
    bad_ctx_no_host.check_hostname = False

    dials.clear()
    with pytest.raises(NetBoundaryError, match="TLS"):
        km_net.open_url("https://service.example.test/x", timeout=1.0, verify=False)
    with pytest.raises(NetBoundaryError, match="TLS"):
        km_net.open_url("https://service.example.test/x", timeout=1.0, insecure=True)
    with pytest.raises(NetBoundaryError, match="TLS"):
        km_net.open_url(
            "https://service.example.test/x", timeout=1.0, ssl_context=bad_ctx_no_verify
        )
    with pytest.raises(NetBoundaryError, match="TLS"):
        km_net.open_url("https://service.example.test/x", timeout=1.0, ssl_context=bad_ctx_no_host)
    assert dials == []


def test_ssl_context_tls_version_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import warnings

    # OpenSSL 3 on Linux reports MINIMUM_SUPPORTED (-2) on ssl.create_default_context().
    # The boundary must tighten it to TLSv1.2 without weakening verification or CA roots.
    _server_ctx, cert_path = _make_tls_server_context(tmp_path, "policy.example.test")
    min_supported_ctx = ssl.create_default_context(cafile=str(cert_path))
    min_supported_ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    ca_stats_before = min_supported_ctx.cert_store_stats()

    checked = km_net._require_verified_ssl_context(min_supported_ctx)
    assert checked is min_supported_ctx
    assert checked.minimum_version == ssl.TLSVersion.TLSv1_2
    assert checked.verify_mode == ssl.CERT_REQUIRED
    assert checked.check_hostname is True
    assert checked.cert_store_stats() == ca_stats_before

    # Explicit insecure minimum_version values must still fail closed before any socket dial.
    dials: list[tuple[str, int]] = []
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_TEST_IP, int(port or 443)))
        ],
    )
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda address, *_a, **_k: (
            dials.append(address) or (_ for _ in ()).throw(AssertionError("dialed"))
        ),
    )

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        for insecure_min in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            bad_min_ctx = ssl.create_default_context()
            bad_min_ctx.minimum_version = insecure_min
            with pytest.raises(NetBoundaryError, match="TLS minimum version must be TLSv1.2"):
                km_net.open_url(
                    "https://service.example.test/x", timeout=1.0, ssl_context=bad_min_ctx
                )

        # Explicit maximum_version below TLSv1.2 must fail closed without mutating minimum_version.
        bad_max_ctx = ssl.create_default_context()
        bad_max_ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        bad_max_ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        with pytest.raises(NetBoundaryError, match="TLS maximum version must be TLSv1.2"):
            km_net.open_url("https://service.example.test/x", timeout=1.0, ssl_context=bad_max_ctx)
        assert bad_max_ctx.minimum_version == ssl.TLSVersion.MINIMUM_SUPPORTED

    assert dials == []


# ---------------------------------------------------------------------------
# Control 3: Ablation A — removing duplicate local URL guard still fails closed
# ---------------------------------------------------------------------------


def test_control3_ablation_a_removing_caller_local_guard_still_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dials: list[tuple[str, int]] = []
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda address, *_a, **_k: (
            dials.append(address) or (_ for _ in ()).throw(AssertionError("dialed"))
        ),
    )

    # Remove duplicate local guards in BOTH callers
    monkeypatch.setattr(spiffe_runtime, "require_safe_url", lambda url, **_kw: url)
    monkeypatch.setattr(
        audit_mod, "validate_outbound_url", lambda url, **_kw: urllib.parse.urlparse(url)
    )

    for bad_url in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1:8443/hook",
        "https://[2606:2800:220:1:248:1893:25c8:1946%25eth0]/hook",
    ):
        verifier = spiffe_runtime.SpiffeRuntime(
            jwks_url=bad_url,
            trust_domain="example.test",
            timeout_seconds=1,
        )
        with pytest.raises(spiffe_runtime.SpiffeRuntimeError):
            verifier._fetch_jwks()

        with pytest.raises((NetBoundaryError, RuntimeError)):
            audit_mod._http_post(bad_url, '{"ev": 1}')

    # audit._http_post also blocks loopback even after removing its local guard
    with pytest.raises((NetBoundaryError, RuntimeError)):
        audit_mod._http_post("https://127.0.0.1:8443/hook", '{"ev": 1}')

    assert dials == []


# ---------------------------------------------------------------------------
# Control 4: Ablation B — disabling IP pinning or redirect check makes test FAIL
# ---------------------------------------------------------------------------


def test_control4_ablation_b_disabling_pin_or_redirect_check_breaks_defense(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_hits: list[str] = []

    class _SecretHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            secret_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "6")
            self.end_headers()
            self.wfile.write(b"LEAKED")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    secret_port_holder = [0]

    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{secret_port_holder[0]}/secret")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    with (
        _run_http_server(_SecretHandler) as secret_port,
        _run_http_server(_RedirectHandler) as http_port,
    ):
        secret_port_holder[0] = secret_port

        # 4a. Ablate IP pinning: connect dials self.host (triggering 2nd DNS lookup -> 127.0.0.1!)
        lookups: list[str] = []

        real_getaddrinfo = socket.getaddrinfo

        def _rebind_resolve(host: str, port: object, *a: object, **kw: object) -> list[Any]:
            if host == "127.0.0.1":
                return real_getaddrinfo(host, port, *a, **kw)
            lookups.append(host)
            ip = _PUBLIC_TEST_IP if len(lookups) == 1 else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 80)))]

        def _unpinned_connect(self: km_net._PinnedHTTPConnection) -> None:
            # Simulates removing IP pinning: re-resolves hostname at connect time.
            infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
            ip = str(infos[0][4][0])
            self.sock = socket.create_connection((ip, self.port), self.timeout, self.source_address)

        with monkeypatch.context() as mp:
            mp.setattr(socket, "getaddrinfo", _rebind_resolve)
            mp.setattr(km_net._PinnedHTTPConnection, "connect", _unpinned_connect)
            with km_net.open_url(
                f"http://rebind.example.test:{secret_port}/stolen-via-rebind",
                timeout=2.0,
                allow_http=True,
            ) as resp:
                assert resp.read() == b"LEAKED"
        assert secret_hits == ["/stolen-via-rebind"]

        # 4b. Ablate redirect revalidation: skip IP policy check on redirect hop!
        secret_hits.clear()
        dials: list[tuple[str, int]] = []

        def _unvalidated_redirect(
            *,
            current_target: km_net.ResolvedTarget,
            headers: http.client.HTTPMessage,
            **_kw: object,
        ) -> km_net.ResolvedTarget:
            location = headers.get("Location") or ""
            next_url = urllib.parse.urljoin(current_target.url, location)
            parsed = urllib.parse.urlsplit(next_url)
            host = parsed.hostname or ""
            port = parsed.port or 80
            ip = str(ipaddress.ip_address(host))
            return km_net.ResolvedTarget(
                url=next_url,
                parsed=parsed,
                scheme=parsed.scheme.lower(),
                host=host,
                port=port,
                pinned_ip=ip,
                resolved_ips=(ip,),
                dns_lookups=0,
            )

        with monkeypatch.context() as mp:
            mp.setattr(
                socket,
                "getaddrinfo",
                lambda host, port, *a, **kw: (
                    real_getaddrinfo(host, port, *a, **kw)
                    if host == "127.0.0.1"
                    else [
                        (
                            socket.AF_INET,
                            socket.SOCK_STREAM,
                            6,
                            "",
                            (_PUBLIC_TEST_IP, int(port or 80)),
                        )
                    ]
                ),
            )
            _install_pinned_loopback_bridge(
                mp,
                ip_to_loopback_port={_PUBLIC_TEST_IP: http_port},
                dials=dials,
            )
            mp.setattr(km_net, "_validate_redirect_hop", _unvalidated_redirect)
            with km_net.open_url(
                f"http://service.example.test:{http_port}/go",
                timeout=2.0,
                allow_http=True,
                follow_redirects=True,
            ) as resp:
                assert resp.read() == b"LEAKED"
        assert secret_hits == ["/secret"]


# ---------------------------------------------------------------------------
# Cross-origin body redirect capability tests (two real loopback HTTP servers)
# ---------------------------------------------------------------------------


def test_cross_origin_body_redirect_authorization_and_ablation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    b_port_holder = [0]
    a_received: list[tuple[str, str, str | None, bytes]] = []
    b_received: list[tuple[str, str, str | None, bytes]] = []

    class _ServerA(http.server.BaseHTTPRequestHandler):
        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            a_received.append((self.command, self.path, self.headers.get("Authorization"), body))
            if self.path.startswith("/xorig/"):
                code = int(self.path.rsplit("/", 1)[1])
                self.send_response(code)
                self.send_header("Location", f"http://127.0.0.1:{b_port_holder[0]}/landed")
                self.end_headers()
                return
            if self.path.startswith("/same/"):
                code = int(self.path.rsplit("/", 1)[1])
                self.send_response(code)
                self.send_header("Location", "/same-landed")
                self.end_headers()
                return
            resp_body = b'{"server": "A"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    class _ServerB(http.server.BaseHTTPRequestHandler):
        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            b_received.append((self.command, self.path, self.headers.get("Authorization"), body))
            resp_body = b'{"server": "B"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    with _run_http_server(_ServerA) as port_a, _run_http_server(_ServerB) as port_b:
        b_port_holder[0] = port_b
        assert port_a != port_b

        # Negatives: cross-origin 307/308 POST and 301/302 PUT with body fail closed (0 hits on B)
        for code, method in ((307, "POST"), (308, "POST"), (301, "PUT"), (302, "PUT")):
            with pytest.raises(CrossOriginBodyRedirectError):
                km_net.open_url(
                    f"http://127.0.0.1:{port_a}/xorig/{code}",
                    method=method,
                    data=b"private-body",
                    headers={"Authorization": "Bearer test"},
                    timeout=2.0,
                    allow_http=True,
                    allow_localhost=True,
                    follow_redirects=True,
                )
        assert b_received == []

        # Positive 1: same-origin 307 and 308 preserve method, body, and Authorization
        for code in (307, 308):
            a_received.clear()
            with km_net.open_url(
                f"http://127.0.0.1:{port_a}/same/{code}",
                method="POST",
                data=b"private-body",
                headers={"Authorization": "Bearer test"},
                timeout=2.0,
                allow_http=True,
                allow_localhost=True,
                follow_redirects=True,
            ) as resp:
                assert resp.read() == b'{"server": "A"}'
            assert a_received[-1] == ("POST", "/same-landed", "Bearer test", b"private-body")
        assert b_received == []

        # Positive 2: cross-origin 303 POST -> GET drops body and strips Authorization
        with km_net.open_url(
            f"http://127.0.0.1:{port_a}/xorig/303",
            method="POST",
            data=b"private-body",
            headers={"Authorization": "Bearer test"},
            timeout=2.0,
            allow_http=True,
            allow_localhost=True,
            follow_redirects=True,
        ) as resp:
            assert resp.read() == b'{"server": "B"}'
        assert b_received[-1] == ("GET", "/landed", None, b"")

        # Positive 3: explicit opt-in forwards body while still stripping Authorization
        b_received.clear()
        with km_net.open_url(
            f"http://127.0.0.1:{port_a}/xorig/307",
            method="POST",
            data=b"private-body",
            headers={"Authorization": "Bearer test"},
            timeout=2.0,
            allow_http=True,
            allow_localhost=True,
            follow_redirects=True,
            allow_cross_origin_body_redirect=True,
        ) as resp:
            assert resp.read() == b'{"server": "B"}'
        assert b_received[-1] == ("POST", "/landed", None, b"private-body")

        # Ablation B: disabling the shared cross-origin body guard lets B receive private-body
        b_received.clear()
        orig_authorize = km_net._authorize_redirect_hop
        with monkeypatch.context() as mp:
            mp.setattr(
                km_net,
                "_authorize_redirect_hop",
                lambda **kw: orig_authorize(**{**kw, "allow_cross_origin_body_redirect": True}),
            )
            with km_net.open_url(
                f"http://127.0.0.1:{port_a}/xorig/307",
                method="POST",
                data=b"private-body",
                headers={"Authorization": "Bearer test"},
                timeout=2.0,
                allow_http=True,
                allow_localhost=True,
                follow_redirects=True,
            ) as resp:
                assert resp.read() == b'{"server": "B"}'
        assert b_received == [("POST", "/landed", None, b"private-body")]
