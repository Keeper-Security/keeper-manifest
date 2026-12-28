import http.server
import json
import socket
import threading
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core.boundaries.net import require_safe_url
from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import resolve_source_path
from keeper_manifest.integrations.ticket_gate import TicketGateError, check_ticket
from keeper_manifest.providers._commander.transport_helpers import _prepare_share_or_vault_argv


def test_require_safe_url_defaults() -> None:
    # Test rejection of http
    with pytest.raises(ValueError, match="scheme"):
        require_safe_url("http://example.com")

    # RFC1918, CGNAT, loopback, IMDS, IPv4-mapped IPv6
    with pytest.raises(ValueError):
        require_safe_url("https://10.0.0.1")
    with pytest.raises(ValueError):
        require_safe_url("https://100.64.0.1")
    with pytest.raises(ValueError):
        require_safe_url("https://127.0.0.1")
    with pytest.raises(ValueError):
        require_safe_url("https://169.254.169.254")
    with pytest.raises(ValueError):
        require_safe_url("https://[::ffff:169.254.169.254]")


def test_resolve_source_path(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        resolve_source_path("", tmp_path)
    with pytest.raises(ValueError):
        resolve_source_path(".", tmp_path)
    with pytest.raises(ValueError):
        resolve_source_path("..", tmp_path)
    with pytest.raises(ValueError):
        resolve_source_path("./a.yaml", tmp_path)
    with pytest.raises(ValueError):
        resolve_source_path(".hidden.yaml", tmp_path)
    with pytest.raises(ValueError):
        resolve_source_path("sub/.hidden/a.yaml", tmp_path)
    with pytest.raises(ValueError):
        resolve_source_path(".yaml", tmp_path)
    with pytest.raises(ValueError):
        resolve_source_path("a.yaml.txt", tmp_path)
    with pytest.raises(ValueError):
        resolve_source_path("notes.txt", tmp_path)

    # valid
    assert resolve_source_path("a.yaml", tmp_path).name == "a.yaml"
    assert resolve_source_path("a.yml", tmp_path).name == "a.yml"
    assert resolve_source_path("a.YAML", tmp_path).name == "a.YAML"
    assert resolve_source_path("my.spec.v1.yaml", tmp_path).name == "my.spec.v1.yaml"

    # dangling symlink
    dangling = tmp_path / "dangling.yaml"
    dangling.symlink_to(tmp_path / "does_not_exist.yaml")
    with pytest.raises(ValueError, match="symlink"):
        resolve_source_path("dangling.yaml", tmp_path)


def test_prepare_share_or_vault_argv() -> None:
    assert _prepare_share_or_vault_argv(["mkdir"]) == []
    assert _prepare_share_or_vault_argv(["mkdir", "-s"]) == ["-s"]
    assert _prepare_share_or_vault_argv(["mkdir", "foo"]) == ["--", "foo"]
    assert _prepare_share_or_vault_argv(["mkdir", "-s", "foo"]) == ["-s", "--", "foo"]

    assert _prepare_share_or_vault_argv(
        ["share-record", "-e", "user@example.com", "uid1234567890123456789"]
    ) == ["-e", "user@example.com", "--", "uid1234567890123456789"]
    assert _prepare_share_or_vault_argv(
        ["share-record", "-a", "grant", "uid1234567890123456789"]
    ) == ["-a", "grant", "--", "uid1234567890123456789"]


def test_ticket_gate_loopback_http_redirect_and_cleartext_private_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    leaked_paths: list[str] = []
    srv_port = 0

    class _TicketHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if "REDIRECT" in self.path:
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{srv_port}/leaked")
                self.end_headers()
                return
            if self.path == "/leaked":
                leaked_paths.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")
                return
            if self.path.startswith("/rest/api/3/issue/"):
                body = json.dumps({"fields": {"status": {"name": "Approved"}}}).encode("utf-8")
            elif self.path.startswith("/api/now/table/change_request"):
                body = json.dumps(
                    {"result": [{"number": "CHG0042", "approval": "approved", "state": "3"}]}
                ).encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: Any) -> None:
            return None

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TicketHandler)
    port = srv.server_address[1]
    srv_port = port
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("JIRA_BASE_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("JIRA_TOKEN", "tok-jira")
        check_ticket("INFRA-42", system="jira", required_status="Approved")

        with pytest.raises(TicketGateError, match="302"):
            check_ticket("REDIRECT-1", system="jira", required_status="Approved")

        monkeypatch.setenv("SNOW_INSTANCE", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("SNOW_TOKEN", "tok-snow")
        check_ticket("CHG0042", system="servicenow", required_status="approved")

        with pytest.raises(TicketGateError, match="302"):
            check_ticket("REDIRECT-2", system="servicenow", required_status="approved")

        assert leaked_paths == []
    finally:
        srv.shutdown()
        srv.server_close()

    monkeypatch.setenv("JIRA_BASE_URL", "http://10.0.0.5:8080")
    monkeypatch.setenv("JIRA_TOKEN", "tok-jira")
    with pytest.raises(TicketGateError):
        check_ticket("INFRA-99", system="jira")

    monkeypatch.setenv("SNOW_INSTANCE", "http://10.0.0.5:8080")
    monkeypatch.setenv("SNOW_TOKEN", "tok-snow")
    with pytest.raises(TicketGateError):
        check_ticket("CHG0099", system="servicenow", required_status="approved")

    for sys_name, env_url, env_tok, t_id, req_state in (
        ("jira", "JIRA_BASE_URL", "JIRA_TOKEN", "INFRA-999", "Approved"),
        ("servicenow", "SNOW_INSTANCE", "SNOW_TOKEN", "CHG-REB", "approved"),
    ):
        call_count = 0

        def _rebinding_getaddrinfo(host: str, *args: Any, **kwargs: Any) -> list[Any]:
            nonlocal call_count
            call_count += 1
            # Lookup 1 (caller base-URL pre-check) passes; lookup 2
            # (net boundary single-shot resolve) rebinds to IMDS.
            ip = "93.184.216.34" if call_count <= 1 else "169.254.169.254"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

        monkeypatch.setattr(socket, "getaddrinfo", _rebinding_getaddrinfo)
        monkeypatch.setenv(env_url, "https://ticket.rebinding.example")
        monkeypatch.setenv(env_tok, "tok-reb")
        with pytest.raises(TicketGateError, match="DNS rebinding|SSRF guard"):
            check_ticket(t_id, system=sys_name, required_status=req_state)
