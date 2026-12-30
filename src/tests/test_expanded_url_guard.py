"""Guarded HTTPS pins its endpoint without weakening TLS verification."""

from __future__ import annotations

import datetime
import os
import socket
import ssl
import threading
import urllib.error
import urllib.request

import pytest

from keeper_manifest.core.boundaries import net as net_guard


def test_shared_address_space_is_private_unless_explicitly_allowed():
    assert net_guard.is_private_host("100.64.1.2")
    with pytest.raises(ValueError):
        net_guard.validate_outbound_url("https://100.64.1.2", allow_private_targets=False)
    assert net_guard.require_safe_url(
        "http://127.0.0.1:8200", allow_http=True, allow_localhost=True, allow_private_targets=True
    )


def test_guard_rejects_explicit_proxy_requests(monkeypatch):
    request = urllib.request.Request("https://service.example.test/resource")
    request.set_proxy("proxy.example.test:8080", "http")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: [(2, 1, 6, "", ("8.8.8.8", 443))])
    with pytest.raises(ValueError, match="proxy"):
        net_guard.safe_urlopen(request, timeout=1)


def _server_context(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "service.example.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("service.example.test")]), False)
        .sign(key, hashes.SHA256())
    )
    certificate = tmp_path / "server.pem"
    private = tmp_path / "server.key"
    certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, private)
    return context, certificate


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: uses socket.AF_UNIX socketpair for TLS handshake test",
)
@pytest.mark.parametrize(
    "host,trusted,success",
    [
        ("service.example.test", True, True),
        ("wrong.example.test", True, False),
        ("service.example.test", False, False),
    ],
)
def test_pinned_connection_keeps_real_sni_hostname_and_certificate_validation(
    tmp_path, monkeypatch, host, trusted, success
):
    server_context, certificate = _server_context(tmp_path)
    names = []
    server_context.set_servername_callback(lambda _socket, name, _ctx: names.append(name))
    client_socket, server_socket = socket.socketpair()

    class UnixTLSSocket(socket.socket):
        def setsockopt(self, level, name, value):
            # HTTPConnection applies a TCP performance option; AF_UNIX is used
            # solely to exercise a real TLS handshake without opening a port.
            if level == socket.IPPROTO_TCP and name == socket.TCP_NODELAY:
                return None
            return super().setsockopt(level, name, value)

    client_socket = UnixTLSSocket(socket.AF_UNIX, socket.SOCK_STREAM, fileno=client_socket.detach())
    client_socket.settimeout(2)
    server_socket.settimeout(2)

    def serve():
        try:
            with server_context.wrap_socket(server_socket, server_side=True):
                pass
        except ssl.SSLError:
            server_socket.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    targets = []

    def connect(address, *_a, **_k):
        targets.append(address)
        return client_socket

    monkeypatch.setattr(socket, "create_connection", connect)
    context = ssl.create_default_context(cafile=str(certificate) if trusted else None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = net_guard._PinnedHTTPSConnection(
        host, pinned_ip="8.8.8.8", context=context, timeout=2
    )
    try:
        if success:
            connection.connect()
        else:
            with pytest.raises(ssl.SSLCertVerificationError):
                connection.connect()
        assert targets == [("8.8.8.8", 443)]
        assert names == [host]
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
    finally:
        connection.close()
        client_socket.close()
        server_socket.close()
        thread.join(3)


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: uses socket.AF_UNIX socketpair for TLS handshake test",
)
def test_guarded_https_handler_pins_address_and_blocks_credential_redirects(tmp_path, monkeypatch):
    server_context, certificate = _server_context(tmp_path)
    client_socket, server_socket = socket.socketpair()

    class UnixTLSSocket(socket.socket):
        def setsockopt(self, level, name, value):
            if level == socket.IPPROTO_TCP and name == socket.TCP_NODELAY:
                return None
            return super().setsockopt(level, name, value)

    client_socket = UnixTLSSocket(socket.AF_UNIX, socket.SOCK_STREAM, fileno=client_socket.detach())
    client_socket.settimeout(2)
    server_socket.settimeout(2)
    requests = []

    def serve():
        with server_context.wrap_socket(server_socket, server_side=True) as server:
            request = b""
            while b"\r\n\r\n" not in request:
                request += server.recv(4096)
            requests.append(request)
            server.sendall(
                b"HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/latest\r\nContent-Length: 0\r\n\r\n"
            )

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    lookups = []
    targets = []

    def resolve(host, *_a, **_k):
        lookups.append(host)
        # Single-shot DNS resolution: even if a subsequent lookup would return IMDS,
        # the connection is pinned to the single resolved IP from the first lookup.
        ip = "8.8.8.8" if len(lookups) == 1 else "169.254.169.254"
        return [(2, 1, 6, "", (ip, 443))]

    def connect(address, *_a, **_k):
        targets.append(address)
        return client_socket

    context = ssl.create_default_context(cafile=str(certificate))
    monkeypatch.setattr(ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setenv("HTTPS_PROXY", "http://untrusted-proxy.example:8080")
    request = urllib.request.Request(
        "https://service.example.test/resource",
        headers={"Authorization": "Bearer synthetic-credential"},
    )
    try:
        with pytest.raises(urllib.error.HTTPError) as failure:
            net_guard.safe_urlopen(request, timeout=2)
        assert failure.value.code == 302
        assert targets == [("8.8.8.8", 443)]
        assert lookups == ["service.example.test"]
        assert b"Host: service.example.test" in requests[0]
        assert b"Authorization: Bearer synthetic-credential" in requests[0]
    finally:
        client_socket.close()
        server_socket.close()
        thread.join(3)
