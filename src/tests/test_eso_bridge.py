"""Tests for Keeper Manifest ESO bridge (offline - no Keeper connection)."""

from __future__ import annotations

import json
import os
import sys
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("keeper_manifest.integrations")
import keeper_manifest.integrations.eso_bridge as eso_bridge  # noqa: E402


class _TestableEsoBridgeHandler(eso_bridge._EsoBridgeHandler):
    """Minimal handler shell for exercising do_GET/_respond without a socket."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.headers = {"Authorization": "Bearer test-token"}
        self.bridge_token = "test-token"
        self.rfile = BytesIO()
        self.wfile = BytesIO()
        self._status_code: int | None = None

    def send_response(self, code: int, message: str | None = None) -> None:  # noqa: ARG002
        self._status_code = code

    def send_header(self, keyword: str, value: str) -> None:
        pass

    def end_headers(self) -> None:
        pass

    def json_body(self) -> dict[str, str]:
        return json.loads(self.wfile.getvalue().decode())


def test_resolve_uid_ref_returns_none_on_failure(monkeypatch) -> None:
    from keeper_manifest.integrations.eso_bridge import _resolve_uid_ref

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stderr="not found", stdout="")
        result = _resolve_uid_ref("res.unknown")
    assert result is None


def test_handler_rejects_missing_bridge_token() -> None:
    handler = _TestableEsoBridgeHandler("/secrets/rec1")
    handler.headers = {}

    handler.do_GET()

    assert handler._status_code == 401


def test_resolve_uid_ref_parses_fields(monkeypatch) -> None:
    from keeper_manifest.integrations.eso_bridge import _resolve_uid_ref

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    fake_output = json.dumps(
        {
            "record_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "fields": [
                {"type": "password", "label": "Password", "value": ["s3cr3t"]},
                {"type": "login", "label": "Login", "value": ["admin"]},
            ],
        }
    )
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout=fake_output, stderr="")
        result = _resolve_uid_ref("AAAAAAAAAAAAAAAAAAAAAA")
    assert result is not None
    assert result.get("password") == "s3cr3t"
    assert result.get("login") == "admin"


def test_detect_mode_ksm_when_config_file_set(monkeypatch) -> None:
    from keeper_manifest.integrations.eso_bridge import _detect_fetch_mode

    monkeypatch.setenv("KSM_CONFIG_FILE", "/tmp/ksm.json")
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    assert _detect_fetch_mode() == "ksm"


def test_detect_mode_commander_by_default(monkeypatch) -> None:
    from keeper_manifest.integrations.eso_bridge import _detect_fetch_mode

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    assert _detect_fetch_mode() == "commander"


def test_resolve_via_ksm_missing_package_returns_none() -> None:
    from keeper_manifest.integrations.eso_bridge import _resolve_via_ksm

    with patch.dict(sys.modules, {"keeper_secrets_manager_core": None}):
        result = _resolve_via_ksm("ABC123")
    assert result is None


@pytest.mark.parametrize(
    ("path", "expected_status", "body_keys"),
    [
        (
            "/secrets/rec1/customfield",
            200,
            {"value"},
        ),
        (
            "/secrets/rec1",
            200,
            {"value"},
        ),
    ],
)
def test_handler_get_returns_json_value_structure(
    monkeypatch: pytest.MonkeyPatch,
    path: str,
    expected_status: int,
    body_keys: set[str],
) -> None:
    """ESO webhook response is JSON with a ``value`` key (REMOTE web hook contract)."""

    monkeypatch.setenv("KSM_CONFIG_FILE", "/tmp/absent-ksm.json")
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    def fake_resolve(_uid: str) -> dict[str, str]:
        return {"password": "pw1", "customfield": "extra"}

    with patch.object(eso_bridge, "_resolve_uid_ref", side_effect=fake_resolve):
        h = _TestableEsoBridgeHandler(path)
        h.do_GET()

    assert h._status_code == expected_status
    body = h.json_body()
    assert set(body.keys()) == body_keys
    assert isinstance(body["value"], str)


def test_handler_bad_path_returns_404_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    with patch.object(eso_bridge, "_resolve_uid_ref") as resolve:
        h = _TestableEsoBridgeHandler("/v1/other")
        h.do_GET()
    resolve.assert_not_called()
    assert h._status_code == 404
    assert "error" in h.json_body()


def test_handler_uid_not_found_returns_404(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    with patch.object(eso_bridge, "_resolve_uid_ref", return_value=None):
        h = _TestableEsoBridgeHandler("/secrets/missing-record")
        h.do_GET()
    assert h._status_code == 404
    err = h.json_body()["error"]
    assert "not found" in err.lower()


def test_resolve_via_ksm_no_config_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """KSM stubs importable but no file or credential - client cannot run."""

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    import types

    ksm_pkg = types.ModuleType("keeper_secrets_manager_core")
    ksm_storage = types.ModuleType("keeper_secrets_manager_core.storage")
    ksm_pkg.SecretsManager = MagicMock
    ksm_storage.FileKeyValueStorage = MagicMock

    with patch.dict(
        sys.modules,
        {
            "keeper_secrets_manager_core": ksm_pkg,
            "keeper_secrets_manager_core.storage": ksm_storage,
        },
    ):
        result = eso_bridge._resolve_via_ksm("ANYUID22CHARACTERSSSS")

    assert result is None


def test_resolve_via_commander_malformed_json_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.integrations.eso_bridge import _resolve_via_commander

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    with patch("keeper_manifest.integrations.eso_bridge.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout="not-json", stderr="")
        assert _resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is None


def test_resolve_via_commander_timeout_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from keeper_manifest.integrations.eso_bridge import (
        _COMMANDER_TIMEOUT_SECONDS,
        _resolve_via_commander,
    )

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    def timeout_run(*_args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs["timeout"] == _COMMANDER_TIMEOUT_SECONDS
        raise subprocess.TimeoutExpired(cmd=["keeper", "get"], timeout=_COMMANDER_TIMEOUT_SECONDS)

    with patch("keeper_manifest.integrations.eso_bridge.subprocess.run", side_effect=timeout_run):
        assert _resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is None


def test_resolve_via_commander_accepts_at_json_byte_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations.eso_bridge import _resolve_via_commander

    payload = json.dumps(
        {
            "record_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "fields": [{"type": "password", "value": ["secret"]}],
        }
    )
    monkeypatch.setenv("KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES", str(len(payload)))
    with patch("keeper_manifest.integrations.eso_bridge.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout=payload, stderr="")

        assert _resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") == {"password": "secret"}
        cwd = run.call_args.kwargs["cwd"]
        assert cwd != os.getcwd()
        assert not Path(cwd).exists()


def test_resolve_via_commander_rejects_just_over_json_byte_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations.eso_bridge import _resolve_via_commander

    payload = json.dumps(
        {
            "record_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "fields": [{"type": "password", "value": ["secret"]}],
        }
    )
    monkeypatch.setenv("KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES", str(len(payload) - 1))
    with patch("keeper_manifest.integrations.eso_bridge.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout=payload, stderr="")

        assert _resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is None


def test_resolve_via_ksm_with_config_file_returns_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    """_resolve_via_ksm returns field dict when KSM fetch returns a record."""
    import json
    import types
    from unittest.mock import MagicMock, patch

    from keeper_manifest.integrations import eso_bridge

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    mock_record = MagicMock()
    mock_record.raw_json = json.dumps(
        {
            "fields": [
                {"type": "login", "value": ["admin"], "label": "login"},
                {"type": "password", "value": ["secret123"], "label": "password"},
            ],
            "custom": [],
        }
    )

    ksm_pkg = types.ModuleType("keeper_secrets_manager_core")
    ksm_storage = types.ModuleType("keeper_secrets_manager_core.storage")
    mock_sm = MagicMock()
    mock_sm.get_secrets.return_value = [mock_record]
    ksm_pkg.SecretsManager = MagicMock(return_value=mock_sm)
    ksm_storage.FileKeyValueStorage = MagicMock()

    with patch.dict(
        pytest.importorskip("sys").modules,
        {
            "keeper_secrets_manager_core": ksm_pkg,
            "keeper_secrets_manager_core.storage": ksm_storage,
        },
    ):
        result = eso_bridge._resolve_via_ksm("uid-xyz")

    assert result is not None
    assert "login" in result or "password" in result


def test_detect_fetch_mode_returns_ksm_when_config_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """_detect_fetch_mode returns 'ksm' when KSM_CONFIG_FILE is set."""
    from keeper_manifest.integrations.eso_bridge import _detect_fetch_mode

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    monkeypatch.delenv("KEEPER_EMAIL", raising=False)
    mode = _detect_fetch_mode()
    assert mode == "ksm"


def test_detect_fetch_mode_returns_commander_when_email_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_detect_fetch_mode returns 'commander' when KEEPER_EMAIL is set."""
    from keeper_manifest.integrations.eso_bridge import _detect_fetch_mode

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    monkeypatch.setenv("KEEPER_EMAIL", "user@example.com")
    mode = _detect_fetch_mode()
    assert mode == "commander"


# ── eso_bridge additional coverage ────────────────────────────────────────


def test_resolve_via_ksm_returns_none_without_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """_resolve_via_ksm returns None when neither KSM_CONFIG_FILE nor KEEPER_CREDENTIAL set."""
    from keeper_manifest.integrations.eso_bridge import _resolve_via_ksm

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)
    result = _resolve_via_ksm("fake.uid")
    assert result is None


def test_resolve_via_ksm_returns_none_on_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    """_resolve_via_ksm returns None when KSM package import raises."""
    import sys
    from unittest.mock import patch

    from keeper_manifest.integrations.eso_bridge import _resolve_via_ksm

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    with patch.dict(
        sys.modules,
        {"keeper_secrets_manager_core": None, "keeper_secrets_manager_core.storage": None},
    ):
        result = _resolve_via_ksm("fake.uid")
    assert result is None


def test_resolve_uid_ref_returns_ksm_when_available(monkeypatch: pytest.MonkeyPatch) -> None:
    """_resolve_uid_ref returns KSM result when KSM mode active and succeeds."""
    from unittest.mock import patch

    from keeper_manifest.integrations.eso_bridge import _resolve_uid_ref

    monkeypatch.setenv("KSM_CONFIG_FILE", "/fake/ksm.json")
    monkeypatch.delenv("KEEPER_EMAIL", raising=False)
    with patch(
        "keeper_manifest.integrations.eso_bridge._resolve_via_ksm", return_value={"login": "user"}
    ):
        with patch("keeper_manifest.integrations.eso_bridge._resolve_via_commander") as mock_cmd:
            result = _resolve_uid_ref("fake.uid")
    assert result == {"login": "user"}
    mock_cmd.assert_not_called()


# ── KM-25 Stage 1 RED: bounded ESO HTTP server, deadlines & auth-before-fetch ──

_TEST_BRIDGE_TOKEN = "eso-bridge-test-token-0123456789abcdef"  # pragma: allowlist secret


def _eso_pid_alive(pid: int) -> bool:
    import os

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _eso_reap_pids(pids: list[int]) -> None:
    import os
    import signal
    import time

    self_pid = os.getpid()
    safe_pids = [pid for pid in set(pids) if pid > 1 and pid != self_pid]
    for pid in safe_pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    deadline = time.monotonic() + 0.4
    for pid in safe_pids:
        while _eso_pid_alive(pid) and time.monotonic() < deadline:
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass
            time.sleep(0.02)


def _start_live_bridge(monkeypatch: pytest.MonkeyPatch, *, token: str = _TEST_BRIDGE_TOKEN):
    import contextlib
    import threading
    from typing import Any

    @contextlib.contextmanager
    def _ctx():
        monkeypatch.setenv("ESO_BRIDGE_TOKEN", token)
        orig_cls = eso_bridge.HTTPServer
        servers: list[Any] = []
        bound = threading.Event()

        def _capturing_server(addr: tuple[str, int], handler_cls: Any) -> Any:
            srv = orig_cls(addr, handler_cls)
            servers.append(srv)
            bound.set()
            return srv

        monkeypatch.setattr(eso_bridge, "HTTPServer", _capturing_server)
        thread = threading.Thread(
            target=eso_bridge.run_bridge,
            kwargs={"port": 0, "host": "127.0.0.1"},
            daemon=True,
        )
        thread.start()
        assert bound.wait(timeout=2.0), "run_bridge did not bind HTTPServer within 2s"
        srv = servers[0]
        host, port = srv.server_address[:2]
        try:
            yield str(host), int(port)
        finally:
            try:
                srv.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                srv.server_close()
            except Exception:  # noqa: BLE001
                pass
            thread.join(timeout=2.0)

    return _ctx()


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    token: str | None = _TEST_BRIDGE_TOKEN,
    timeout: float = 2.0,
) -> tuple[int, dict[str, str], dict[str, str]]:
    import http.client

    headers: dict[str, str] = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        body = json.loads(raw.decode("utf-8")) if raw else {}
        return resp.status, hdrs, body
    finally:
        conn.close()


def test_km25_live_bridge_sets_no_store_headers_and_rejects_non_get_405(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        eso_bridge,
        "_resolve_uid_ref",
        lambda uid: {"password": "pw-ok"} if uid == "rec-ok" else None,  # pragma: allowlist secret
    )
    with _start_live_bridge(monkeypatch) as (_host, port):
        for verb in ("POST", "PUT", "DELETE"):
            status, hdrs, _body = _http_request(port, verb, "/secrets/rec-ok")
            assert status == 405, f"expected 405 for {verb}, got {status}"
            assert "no-store" in hdrs.get("cache-control", "").lower()

        for path, tok, expected in (
            ("/secrets/rec-ok", _TEST_BRIDGE_TOKEN, 200),
            ("/secrets/rec-ok", "wrong-token", 401),
            ("/secrets/rec-missing", _TEST_BRIDGE_TOKEN, 404),
            ("/secrets/-badflag", _TEST_BRIDGE_TOKEN, 400),
        ):
            status, hdrs, _body = _http_request(port, "GET", path, token=tok)
            assert status == expected
            assert "no-store" in hdrs.get("cache-control", "").lower()


def test_km25_bounded_concurrency_caps_active_fetches_returns_503_and_bounds_slowloris(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket
    import threading
    import time

    monkeypatch.setenv("ESO_BRIDGE_MAX_CONCURRENT_REQUESTS", "2")
    monkeypatch.setenv("ESO_BRIDGE_REQUEST_QUEUE_SIZE", "1")
    monkeypatch.setenv("ESO_BRIDGE_SOCKET_TIMEOUT_SECONDS", "0.3")

    lock = threading.Lock()
    active = 0
    peak_active = 0
    two_active = threading.Event()
    release_gate = threading.Event()

    def _controlled_resolve(uid: str) -> dict[str, str]:
        nonlocal active, peak_active
        if uid == "fast-rec":
            return {"password": "fast-value"}  # pragma: allowlist secret
        with lock:
            active += 1
            if active > peak_active:
                peak_active = active
            if active >= 2:
                two_active.set()
        try:
            release_gate.wait(timeout=0.9)
            return {"password": "gated-value"}  # pragma: allowlist secret
        finally:
            with lock:
                active -= 1

    monkeypatch.setattr(eso_bridge, "_resolve_uid_ref", _controlled_resolve)

    with _start_live_bridge(monkeypatch) as (_host, port):
        statuses: list[int] = []
        headers_seen: list[dict[str, str]] = []

        def _client_call(target_path: str) -> None:
            try:
                st, hdrs, _ = _http_request(port, "GET", target_path, timeout=1.8)
                with lock:
                    statuses.append(st)
                    headers_seen.append(hdrs)
            except OSError:
                with lock:
                    statuses.append(503)

        holders = [
            threading.Thread(target=_client_call, args=("/secrets/slow-rec",)) for _ in range(2)
        ]
        for t in holders:
            t.start()
        # Give the 2 worker slots up to 0.25s to become simultaneously occupied.
        two_active.wait(timeout=0.25)

        burst = [
            threading.Thread(target=_client_call, args=("/secrets/slow-rec",)) for _ in range(4)
        ]
        for t in burst:
            t.start()
        time.sleep(0.12)
        release_gate.set()
        for t in holders + burst:
            t.join(timeout=2.5)

        assert peak_active == 2, f"expected peak concurrent fetches == 2, got {peak_active}"
        assert 503 in statuses, (
            f"expected bounded 503 overload rejection under N+1 burst, got {statuses}"
        )
        for st, hdrs in zip(statuses, headers_seen):
            if st in (200, 503):
                assert "no-store" in hdrs.get("cache-control", "").lower()

        # Slowloris stalled-header client must time out via socket_timeout_seconds (0.3s)
        # without starving sibling requests.
        stalled = socket.create_connection(("127.0.0.1", port), timeout=1.5)
        try:
            stalled.sendall(b"GET /secrets/fast-rec HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            started = time.monotonic()
            sibling_status, _, sibling_body = _http_request(
                port, "GET", "/secrets/fast-rec", timeout=0.8
            )
            sibling_elapsed = time.monotonic() - started
            assert sibling_status == 200
            assert sibling_body == {"value": "fast-value"}
            assert sibling_elapsed < 0.6

            stalled.settimeout(0.8)
            stalled_closed_or_timed_out = False
            try:
                chunk = stalled.recv(1024)
                stalled_closed_or_timed_out = chunk == b"" or b"408" in chunk or b"400" in chunk
            except OSError:
                stalled_closed_or_timed_out = True
            assert stalled_closed_or_timed_out, (
                "stalled header connection was not bounded by socket timeout"
            )
        finally:
            stalled.close()


def test_km25_auth_invalid_segments_and_client_scopes_perform_zero_backend_calls(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import threading

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    token_alpha = "alpha-client-bridge-token-0123456789abcd"  # pragma: allowlist secret
    token_beta = "beta-client-bridge-token-0123456789abcde"  # pragma: allowlist secret
    bad_canary = "bad-bearer-canary-token-9876543210abcdef"  # pragma: allowlist secret

    scopes = {
        token_alpha: {"rec-alpha": ["username"]},
        token_beta: {"rec-beta": ["password"]},
    }
    monkeypatch.setenv("ESO_BRIDGE_CLIENT_SCOPES", json.dumps(scopes))
    monkeypatch.setenv("ESO_BRIDGE_MAX_CONCURRENT_REQUESTS", "2")

    backend_calls: list[str] = []
    hold_slot = threading.Event()
    slot_entered = threading.Event()

    def _spy_resolve(uid: str) -> dict[str, str]:
        backend_calls.append(uid)
        if uid == "rec-hold":
            slot_entered.set()
            hold_slot.wait(timeout=0.8)
        return {"username": "alice", "password": "secret-password"}  # pragma: allowlist secret

    monkeypatch.setattr(eso_bridge, "_resolve_uid_ref", _spy_resolve)
    scopes[token_alpha]["rec-hold"] = ["username"]
    monkeypatch.setenv("ESO_BRIDGE_CLIENT_SCOPES", json.dumps(scopes))

    with _start_live_bridge(monkeypatch, token=token_alpha) as (_host, port):
        bg = threading.Thread(
            target=lambda: _http_request(
                port, "GET", "/secrets/rec-hold/username", token=token_alpha, timeout=1.5
            )
        )
        bg.start()
        slot_entered.wait(timeout=0.3)

        try:
            # 1. Missing and invalid Bearer tokens -> 401, zero backend calls, zero token echo.
            st, _, body = _http_request(port, "GET", "/secrets/rec-alpha/username", token=None)
            assert st == 401
            st, _, body = _http_request(
                port, "GET", "/secrets/rec-alpha/username", token=bad_canary
            )
            assert st == 401
            assert bad_canary not in json.dumps(body)

            # 2. Encoded traversal, flags, and invalid ?field= query -> 400, zero backend calls.
            for bad_path in (
                "/secrets/..%2fsecret/username",
                "/secrets/..",
                "/secrets/-flag",
                "/secrets/rec-alpha?field=",
                "/secrets/rec-alpha?field=-flag",
                "/secrets/rec-alpha?field=..%2fpasswd",
            ):
                st, _, _ = _http_request(port, "GET", bad_path, token=token_alpha)
                assert st == 400, f"expected 400 for {bad_path!r}, got {st}"

            # 3. Configured ESO_BRIDGE_CLIENT_SCOPES cross-client UID & field denial -> 403.
            st, _, _ = _http_request(port, "GET", "/secrets/rec-beta/password", token=token_alpha)
            assert st == 403
            st, _, _ = _http_request(port, "GET", "/secrets/rec-alpha/password", token=token_alpha)
            assert st == 403
            st, _, _ = _http_request(
                port, "GET", "/secrets/rec-alpha?field=password", token=token_alpha
            )
            assert st == 403

            assert backend_calls == ["rec-hold"], (
                f"401/400/403 requests must make 0 backend calls; saw {backend_calls}"
            )

            # 4. Authorized scoped requests succeed for each configured client.
            st_b, _, body_b = _http_request(
                port, "GET", "/secrets/rec-beta?field=password", token=token_beta
            )
            assert st_b == 200
            assert body_b == {"value": "secret-password"}
        finally:
            hold_slot.set()
            bg.join(timeout=2.0)

    assert bad_canary not in caplog.text


def test_km25_request_deadline_reaps_stdin_ksm_worker_and_shares_fallback_budget(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import os
    import stat
    import time

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    cred_canary = "ksm-credential-canary-secret-555555"  # pragma: allowlist secret
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setenv("ESO_BRIDGE_REQUEST_TIMEOUT_SECONDS", "1.20")
    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.setenv("KEEPER_CREDENTIAL", cred_canary)
    monkeypatch.delenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", raising=False)

    # Create a disk-backed fake `keeper_secrets_manager_core` package (`__file__` present)
    # so Stage 2 spawns the owned stdin-piped KSM worker subprocess.
    ksm_site = tmp_path / "ksm_site"
    ksm_pkg_dir = ksm_site / "keeper_secrets_manager_core"
    ksm_pkg_dir.mkdir(parents=True)
    ksm_meta_file = tmp_path / "ksm_worker_meta.json"
    (ksm_pkg_dir / "__init__.py").write_text(
        "import json, os, pathlib, sys, time\n"
        "class SecretsManager:\n"
        "    def __init__(self, **kwargs):\n"
        "        self.kwargs = kwargs\n"
        "    def get_secrets(self, uids):\n"
        f"        meta = pathlib.Path({str(ksm_meta_file)!r})\n"
        "        mode = os.environ.get('FAKE_KSM_BEHAVIOR', 'hang')\n"
        "        meta.write_text(json.dumps({'pid': os.getpid(), 'argv': list(sys.argv)}))\n"
        "        if mode == 'hang':\n"
        "            time.sleep(2.2)\n"
        "            return []\n"
        "        if mode == 'fast_fail':\n"
        "            time.sleep(0.25)\n"
        "            raise RuntimeError('upstream KSM API HTTP 500')\n"
        "        time.sleep(0.25)\n"
        "        return []\n",
        encoding="utf-8",
    )
    (ksm_pkg_dir / "storage.py").write_text(
        "class FileKeyValueStorage:\n    def __init__(self, path):\n        self.path = path\n",
        encoding="utf-8",
    )

    existing_pp = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv(
        "PYTHONPATH", f"{ksm_site}{os.pathsep}{existing_pp}" if existing_pp else str(ksm_site)
    )
    monkeypatch.syspath_prepend(str(ksm_site))
    for mod_name in list(sys.modules):
        if mod_name == "keeper_secrets_manager_core" or mod_name.startswith(
            "keeper_secrets_manager_core."
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    # Install a synthetic `keeper` CLI binary on PATH to observe fallback & reap.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    cmd_pid_file = tmp_path / "commander.pid"
    keeper_bin = bin_dir / "keeper"
    keeper_bin.write_text(
        f"#!/bin/sh\necho $$ > {str(cmd_pid_file)!r}\nexec sleep 2.0\n",
        encoding="utf-8",
    )
    keeper_bin.chmod(keeper_bin.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    worker_pids: list[int] = []
    try:
        with _start_live_bridge(monkeypatch) as (_host, port):
            # 1. Hanging KSM worker is killed/reaped at 1.20s -> 504, 0 argv secrets, 0 fallback.
            monkeypatch.setenv("FAKE_KSM_BEHAVIOR", "hang")
            started = time.monotonic()
            st1, hdrs1, body1 = _http_request(
                port, "GET", "/secrets/UID22CHARACTERS0000001", timeout=2.8
            )
            elapsed1 = time.monotonic() - started
            assert st1 == 504, f"expected 504 on KSM deadline expiry, got {st1} ({body1})"
            assert "no-store" in hdrs1.get("cache-control", "").lower()
            assert elapsed1 < 1.8, (
                f"KSM timeout was not bounded by request deadline ({elapsed1:.2f}s)"
            )
            assert not cmd_pid_file.exists(), "must NOT fall back to Commander when opt-in is unset"
            assert cred_canary not in json.dumps(body1)

            assert ksm_meta_file.exists(), "disk KSM worker metadata was not written"
            meta = json.loads(ksm_meta_file.read_text(encoding="utf-8"))
            ksm_pid = int(meta["pid"])
            worker_pids.append(ksm_pid)
            assert ksm_pid != os.getpid(), "disk KSM fetch must run in an owned worker subprocess"
            assert all(cred_canary not in arg for arg in meta["argv"]), (
                "credential leaked in worker argv"
            )
            assert not _eso_pid_alive(ksm_pid), "timed-out KSM worker subprocess was not reaped"

            # 2. Opted-in Commander fallback shares the remaining monotonic request budget
            #    when KSM backend actually fails AND ESO_BRIDGE_CLIENT_SCOPES is configured.
            monkeypatch.setenv("FAKE_KSM_BEHAVIOR", "fast_fail")
            monkeypatch.setenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", "1")
            monkeypatch.setenv(
                "ESO_BRIDGE_CLIENT_SCOPES",
                json.dumps({_TEST_BRIDGE_TOKEN: {"EEEEEEEEEEEEEEEEEEEEEA": ["password"]}}),
            )
            started2 = time.monotonic()
            st2, _, body2 = _http_request(
                port, "GET", "/secrets/EEEEEEEEEEEEEEEEEEEEEA", timeout=2.8
            )
            elapsed2 = time.monotonic() - started2
            assert st2 == 504, (
                f"expected 504 when fallback exhausts remaining budget, got {st2} ({body2})"
            )
            assert elapsed2 < 1.8, (
                f"Commander fallback got a fresh timeout instead of remaining budget ({elapsed2:.2f}s)"
            )
            assert cmd_pid_file.exists(), "opted-in Commander fallback should have been invoked"
            cmd_pid = int(cmd_pid_file.read_text(encoding="utf-8").strip())
            worker_pids.append(cmd_pid)
            assert not _eso_pid_alive(cmd_pid), "timed-out Commander child was not reaped"
    finally:
        if ksm_meta_file.exists():
            worker_pids.append(int(json.loads(ksm_meta_file.read_text(encoding="utf-8"))["pid"]))
        if cmd_pid_file.exists():
            worker_pids.append(int(cmd_pid_file.read_text(encoding="utf-8").strip() or "-1"))
        _eso_reap_pids(worker_pids)

    assert cred_canary not in caplog.text


def test_km25_commander_v2_v3_and_ksm_fields_with_strict_missing_field_404(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging

    caplog.set_level(logging.DEBUG, logger="keeper_manifest.integrations.eso_bridge")
    secret_pw = "CommanderV2SecretCanary999!"  # pragma: allowlist secret

    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.delenv("KEEPER_CREDENTIAL", raising=False)

    v2_full = json.dumps(
        {
            "record_uid": "AAAAAAAAAAAAAAAAAAAAAA",
            "login": "db-admin",
            "password": secret_pw,
            "login_url": "https://vault.internal",
            "custom_fields": [{"name": "Api_Token", "value": "tok-v2"}],
        }
    )
    v2_pw_only = json.dumps({"record_uid": "BBBBBBBBBBBBBBBBBBBBBQ", "password": secret_pw})
    v3_record = json.dumps(
        {
            "record_uid": "CCCCCCCCCCCCCCCCCCCCCA",
            "fields": [
                {"type": "login", "value": ["v3-user"]},
                {"type": "password", "value": [secret_pw]},
            ],
            "custom": [{"type": "text", "label": "Env_Key", "value": ["prod-east"]}],
        }
    )

    def _fake_cmd_run(cmd: list[str], **_kwargs: object) -> MagicMock:
        uid = cmd[-1]
        mapping = {
            "AAAAAAAAAAAAAAAAAAAAAA": v2_full,
            "BBBBBBBBBBBBBBBBBBBBBQ": v2_pw_only,
            "CCCCCCCCCCCCCCCCCCCCCA": v3_record,
        }
        if uid not in mapping:
            return MagicMock(returncode=1, stdout="", stderr="not found")
        return MagicMock(returncode=0, stdout=mapping[uid], stderr="")

    monkeypatch.setattr(eso_bridge.subprocess, "run", _fake_cmd_run)

    with _start_live_bridge(monkeypatch) as (_host, port):
        # Commander v2 whole-record default password, username alias, custom_fields, and ?field= query.
        assert _http_request(port, "GET", "/secrets/AAAAAAAAAAAAAAAAAAAAAA")[::2] == (
            200,
            {"value": secret_pw},
        )
        assert _http_request(port, "GET", "/secrets/AAAAAAAAAAAAAAAAAAAAAA/username")[::2] == (
            200,
            {"value": "db-admin"},
        )
        assert _http_request(port, "GET", "/secrets/AAAAAAAAAAAAAAAAAAAAAA?field=username")[
            ::2
        ] == (
            200,
            {"value": "db-admin"},
        )
        assert _http_request(port, "GET", "/secrets/AAAAAAAAAAAAAAAAAAAAAA?field=api_token")[
            ::2
        ] == (
            200,
            {"value": "tok-v2"},
        )

        # Commander v3 fields + custom labels via path and ?field= query.
        assert _http_request(port, "GET", "/secrets/CCCCCCCCCCCCCCCCCCCCCA/login")[::2] == (
            200,
            {"value": "v3-user"},
        )
        assert _http_request(port, "GET", "/secrets/CCCCCCCCCCCCCCCCCCCCCA?field=env_key")[::2] == (
            200,
            {"value": "prod-east"},
        )

        # Missing explicit field via /<field> or ?field=<name> MUST return 404 (never password fallback).
        st_u1, _, body_u1 = _http_request(port, "GET", "/secrets/BBBBBBBBBBBBBBBBBBBBBQ/username")
        assert st_u1 == 404 and secret_pw not in json.dumps(body_u1)
        st_u2, _, body_u2 = _http_request(
            port, "GET", "/secrets/BBBBBBBBBBBBBBBBBBBBBQ?field=username"
        )
        assert st_u2 == 404 and secret_pw not in json.dumps(body_u2)
        st_m, _, body_m = _http_request(
            port, "GET", "/secrets/CCCCCCCCCCCCCCCCCCCCCA?field=nonexistent"
        )
        assert st_m == 404 and secret_pw not in json.dumps(body_m)

    assert secret_pw not in caplog.text


def test_km25_ksm_backend_failure_returns_502_while_empty_is_404_and_optin_falls_back(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import os
    import types

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    cred_canary = "ksm-502-credential-canary-777777"  # pragma: allowlist secret
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.delenv("KSM_CONFIG_FILE", raising=False)
    monkeypatch.setenv("KEEPER_CREDENTIAL", cred_canary)
    monkeypatch.delenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", raising=False)

    ksm_site = tmp_path / "ksm_site_502"
    ksm_pkg_dir = ksm_site / "keeper_secrets_manager_core"
    ksm_pkg_dir.mkdir(parents=True)
    (ksm_pkg_dir / "__init__.py").write_text(
        "import os\n"
        "class _Rec:\n"
        "    def __init__(self, raw_json):\n"
        "        self.raw_json = raw_json\n"
        "class SecretsManager:\n"
        "    def __init__(self, **kwargs):\n"
        "        self.kwargs = kwargs\n"
        "    def get_secrets(self, uids):\n"
        "        mode = os.environ.get('FAKE_KSM_502_MODE', 'raise')\n"
        "        if mode == 'raise':\n"
        "            raise RuntimeError('upstream KSM API HTTP 500')\n"
        "        if mode == 'bad_json':\n"
        "            return [_Rec('{malformed-json')]\n"
        "        return []\n",
        encoding="utf-8",
    )
    (ksm_pkg_dir / "storage.py").write_text(
        "class FileKeyValueStorage:\n    def __init__(self, path):\n        self.path = path\n",
        encoding="utf-8",
    )

    existing_pp = os.environ.get("PYTHONPATH", "")
    monkeypatch.setenv(
        "PYTHONPATH", f"{ksm_site}{os.pathsep}{existing_pp}" if existing_pp else str(ksm_site)
    )
    monkeypatch.syspath_prepend(str(ksm_site))
    for mod_name in list(sys.modules):
        if mod_name == "keeper_secrets_manager_core" or mod_name.startswith(
            "keeper_secrets_manager_core."
        ):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    cmd_calls: list[str] = []

    def _fake_cmd_run(cmd: list[str], **_kwargs: object) -> MagicMock:
        uid = cmd[-1]
        cmd_calls.append(uid)
        if uid == "DDDDDDDDDDDDDDDDDDDDDQ":
            return MagicMock(
                returncode=0,
                stdout=json.dumps({"record_uid": uid, "password": "cmd-fallback-value"}),
                stderr="",
            )
        return MagicMock(returncode=1, stdout="", stderr="not found")

    monkeypatch.setattr(eso_bridge.subprocess, "run", _fake_cmd_run)

    with _start_live_bridge(monkeypatch) as (_host, port):
        # 1. Subprocess KSM exception without fallback opt-in -> 502 + no-store + 0 Commander calls.
        monkeypatch.setenv("FAKE_KSM_502_MODE", "raise")
        st_err, hdrs_err, body_err = _http_request(port, "GET", "/secrets/uid-ksm-err")
        assert st_err == 502, f"expected 502 on KSM backend failure, got {st_err} ({body_err})"
        assert body_err == {"error": "upstream secret backend error"}
        assert "no-store" in hdrs_err.get("cache-control", "").lower()
        assert cmd_calls == []
        assert cred_canary not in json.dumps(body_err)

        # 2. Malformed KSM record JSON without fallback opt-in -> 502 + 0 Commander calls.
        monkeypatch.setenv("FAKE_KSM_502_MODE", "bad_json")
        st_bad, hdrs_bad, body_bad = _http_request(port, "GET", "/secrets/uid-ksm-badjson")
        assert st_bad == 502
        assert body_bad == {"error": "upstream secret backend error"}
        assert "no-store" in hdrs_bad.get("cache-control", "").lower()
        assert cmd_calls == []

        # 3. Genuine empty KSM lookup (`[]`) -> 404 (never conflated with 502).
        monkeypatch.setenv("FAKE_KSM_502_MODE", "empty")
        st_empty, hdrs_empty, body_empty = _http_request(port, "GET", "/secrets/uid-ksm-missing")
        assert st_empty == 404, f"expected 404 on empty KSM result, got {st_empty} ({body_empty})"
        assert "not found" in body_empty.get("error", "").lower()
        assert "no-store" in hdrs_empty.get("cache-control", "").lower()
        assert cmd_calls == []

        # 4. Explicit fallback opt-in (`ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK=1`) recovers via Commander
        #    ONLY when KSM fails AND ESO_BRIDGE_CLIENT_SCOPES is configured
        #    (200 on Commander hit, 404 on Commander miss rather than stale 502).
        monkeypatch.setenv("FAKE_KSM_502_MODE", "raise")
        monkeypatch.setenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", "1")
        monkeypatch.setenv(
            "ESO_BRIDGE_CLIENT_SCOPES",
            json.dumps(
                {
                    _TEST_BRIDGE_TOKEN: {
                        "DDDDDDDDDDDDDDDDDDDDDQ": ["password"],
                        "FFFFFFFFFFFFFFFFFFFFFQ": ["password"],
                    }
                }
            ),
        )
        st_fb_ok, _, body_fb_ok = _http_request(port, "GET", "/secrets/DDDDDDDDDDDDDDDDDDDDDQ")
        assert st_fb_ok == 200
        assert body_fb_ok == {"value": "cmd-fallback-value"}
        st_fb_miss, _, _ = _http_request(port, "GET", "/secrets/FFFFFFFFFFFFFFFFFFFFFQ")
        assert st_fb_miss == 404
        assert cmd_calls == ["DDDDDDDDDDDDDDDDDDDDDQ", "FFFFFFFFFFFFFFFFFFFFFQ"]
        monkeypatch.delenv("ESO_BRIDGE_CLIENT_SCOPES", raising=False)

        # 5. In-process KSM failure (`__file__` absent) without fallback opt-in -> 502.
        monkeypatch.delenv("ESO_BRIDGE_ALLOW_COMMANDER_FALLBACK", raising=False)
        inproc_pkg = types.ModuleType("keeper_secrets_manager_core")
        inproc_storage = types.ModuleType("keeper_secrets_manager_core.storage")
        inproc_pkg.SecretsManager = MagicMock(side_effect=RuntimeError("inproc KSM boom"))
        inproc_storage.FileKeyValueStorage = MagicMock()
        with patch.dict(
            sys.modules,
            {
                "keeper_secrets_manager_core": inproc_pkg,
                "keeper_secrets_manager_core.storage": inproc_storage,
            },
        ):
            st_inproc, _, body_inproc = _http_request(port, "GET", "/secrets/uid-inproc-err")
        assert st_inproc == 502
        assert body_inproc == {"error": "upstream secret backend error"}

    assert cred_canary not in caplog.text


def test_km25_fetch_gate_prevents_barge_in_and_preserves_wakeup_on_waiter_timeout() -> None:
    import threading
    import time

    gate = eso_bridge._FetchGate(max_concurrent=1, queue_size=2)
    assert gate.try_acquire(deadline=time.monotonic() + 1.0) == "acquired"

    w1_result: list[str] = []
    w2_result: list[str] = []

    def _waiter_long() -> None:
        w1_result.append(gate.try_acquire(deadline=time.monotonic() + 1.5))

    def _waiter_short_timeout() -> None:
        w2_result.append(gate.try_acquire(deadline=time.monotonic() + 0.05))

    t_w2 = threading.Thread(target=_waiter_short_timeout, daemon=True)
    t_w1 = threading.Thread(target=_waiter_long, daemon=True)
    t_w2.start()
    t_w1.start()

    t_w2.join(timeout=1.0)
    assert w2_result == ["timeout"]

    # Wait until t_w1 is actively queued (`_waiting >= 1`), then release and immediately
    # attempt a fast-path acquire from a single-queue gate (`queue_size=1` check below).
    deadline_spin = time.monotonic() + 0.5
    while gate._waiting < 1 and time.monotonic() < deadline_spin:
        time.sleep(0.005)
    assert gate._waiting == 1

    gate.release()
    t_w1.join(timeout=1.0)
    assert w1_result == ["acquired"], "queued waiter lost wakeup after peer waiter timeout"
    gate.release()

    # Deterministic barge-in check: with queue_size=1 and 1 queued waiter, a newcomer arriving
    # immediately after release (before the woken waiter runs) must NOT steal the slot via fast-path.
    gate_strict = eso_bridge._FetchGate(max_concurrent=1, queue_size=1)
    assert gate_strict.try_acquire(deadline=time.monotonic() + 1.0) == "acquired"
    strict_waiter_res: list[str] = []

    def _strict_waiter() -> None:
        strict_waiter_res.append(gate_strict.try_acquire(deadline=time.monotonic() + 1.5))

    t_sw = threading.Thread(target=_strict_waiter, daemon=True)
    t_sw.start()
    deadline_sw = time.monotonic() + 0.5
    while gate_strict._waiting < 1 and time.monotonic() < deadline_sw:
        time.sleep(0.005)
    assert gate_strict._waiting == 1

    # Simulate _active dropping to 0 while _waiting == 1 before t_sw reacquires _cond:
    with gate_strict._cond:
        gate_strict._active = 0
        # While _waiting == 1, fast-path is closed and queue_size=1 is full -> newcomer gets "busy"!
        assert gate_strict.try_acquire(deadline=time.monotonic() + 0.2) == "busy"
        gate_strict._cond.notify_all()

    t_sw.join(timeout=1.0)
    assert strict_waiter_res == ["acquired"]
    gate_strict.release()


def test_km25_prefetch_401_and_403_do_not_read_backend_credential_env_vars(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging
    import os
    from types import SimpleNamespace
    from typing import Any

    caplog.set_level(logging.WARNING, logger="keeper_manifest.integrations.eso_bridge")
    scoped_tok = "scoped-prefetch-bridge-token-0123456789ab"  # pragma: allowlist secret
    monkeypatch.setenv(
        "ESO_BRIDGE_CLIENT_SCOPES",
        json.dumps({scoped_tok: {"allowed-rec": ["username"]}}),
    )
    monkeypatch.setenv("KEEPER_CREDENTIAL", "backend-ksm-cred-canary-9999")
    monkeypatch.setenv("KEEPER_PASSWORD", "backend-cmd-pass-canary-9999")
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "backend-totp-canary-9999")

    real_env = os.environ
    backend_secret_reads: list[str] = []

    class _EnvProxy:
        def get(self, key: str, default: Any = None) -> Any:
            if key in {"KEEPER_CREDENTIAL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET"}:
                backend_secret_reads.append(key)
            return real_env.get(key, default)

        def __getitem__(self, key: str) -> str:
            if key in {"KEEPER_CREDENTIAL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET"}:
                backend_secret_reads.append(key)
            return real_env[key]

        def __contains__(self, key: object) -> bool:
            return key in real_env

        def copy(self) -> dict[str, str]:
            return real_env.copy()

    with _start_live_bridge(monkeypatch, token=scoped_tok) as (_host, port):
        os_attrs = {name: getattr(os, name) for name in dir(os) if not name.startswith("__")}
        os_attrs["environ"] = _EnvProxy()
        fake_os = SimpleNamespace(**os_attrs)
        with pytest.MonkeyPatch.context() as env_mp:
            env_mp.setattr(eso_bridge, "os", fake_os)
            backend_secret_reads.clear()

            st_401, _, _ = _http_request(
                port,
                "GET",
                f"/secrets/{scoped_tok}%0d%0ainjected",
                token="invalid-token",
            )
            assert st_401 == 401

            st_403, _, _ = _http_request(
                port,
                "GET",
                "/secrets/forbidden-rec/password",
                token=scoped_tok,
            )
            assert st_403 == 403
            assert backend_secret_reads == [], (
                f"pre-fetch 401/403 must perform 0 backend credential env reads, saw {backend_secret_reads}"
            )

    assert scoped_tok not in caplog.text


@pytest.mark.parametrize("returned_uid", [None, "", "BBBBBBBBBBBBBBBBBBBBBQ", 42, True])
def test_commander_rejects_wrong_native_record_before_extracting_fields(
    returned_uid: object, caplog: pytest.LogCaptureFixture
) -> None:
    requested_uid = "AAAAAAAAAAAAAAAAAAAAAA"
    payload = {
        "record_uid": returned_uid,
        "password": "wrong-record-secret-canary",  # pragma: allowlist secret
    }
    with (
        patch.object(
            eso_bridge.subprocess,
            "run",
            return_value=MagicMock(returncode=0, stdout=json.dumps(payload), stderr=""),
        ),
        patch.object(eso_bridge, "_extract_record_fields") as extract,
    ):
        assert eso_bridge._resolve_via_commander(requested_uid) is None
    extract.assert_not_called()
    assert "wrong-record-secret-canary" not in caplog.text


def test_commander_rejects_logical_title_without_subprocess() -> None:
    with patch.object(eso_bridge.subprocess, "run") as run:
        assert eso_bridge._resolve_via_commander("database_password") is None
    run.assert_not_called()


def test_commander_accepts_exact_native_record_uid() -> None:
    uid = "AAAAAAAAAAAAAAAAAAAAAA"
    payload = {"record_uid": uid, "fields": [{"type": "password", "value": ["expected"]}]}
    with patch.object(
        eso_bridge.subprocess,
        "run",
        return_value=MagicMock(returncode=0, stdout=json.dumps(payload), stderr=""),
    ):
        assert eso_bridge._resolve_via_commander(uid) == {
            "password": "expected",  # pragma: allowlist secret
        }


@pytest.mark.parametrize("foreign", [True, False])
def test_commander_sdk_projection_cannot_forge_native_identity(
    monkeypatch: pytest.MonkeyPatch, foreign: bool
) -> None:
    """Run the actual SDK get/title fallback with attacker-controlled typed JSON."""
    from contextlib import redirect_stdout
    from io import StringIO

    from keepercommander import api, vault
    from keepercommander.commands.record import RecordGetUidCommand
    from keepercommander.params import KeeperParams

    requested = "AAAAAAAAAAAAAAAAAAAAAA"
    actual = "BBBBBBBBBBBBBBBBBBBBBQ" if foreign else requested
    params = KeeperParams()
    params.available_team_cache = []
    params.record_cache[actual] = {
        "record_uid": actual,
        "record_key_unencrypted": b"x" * 32,
        "version": 3,
        "revision": 1,
        "data_unencrypted": json.dumps(
            {
                "title": requested,
                "type": "login",
                "record_uid": requested,  # Editable typed data must not overwrite native identity.
                "fields": [{"type": "password", "value": ["sdk-secret-canary"]}],
                "custom": [{"type": "text", "label": "Env_Key", "value": ["prod"]}],
            }
        ).encode(),
    }
    monkeypatch.setattr(api, "get_record_shares", lambda *_a, **_kw: None)
    monkeypatch.setattr(api, "get_share_admins_for_record", lambda *_a, **_kw: None)
    monkeypatch.setattr(api, "resolve_record_view_path", lambda *_a, **_kw: True)
    monkeypatch.setattr(RecordGetUidCommand, "_resolve_path_target", staticmethod(lambda *_a: None))
    # Native cache loading and SDK JSON rendering remain real; there is no network.
    assert vault.KeeperRecord.load(params, actual).record_uid == actual

    def run_sdk(cmd: list[str], **_kwargs: object) -> MagicMock:
        parsed = vars(RecordGetUidCommand().get_parser().parse_args(cmd[2:]))
        output = StringIO()
        with redirect_stdout(output):
            RecordGetUidCommand().execute(params, **parsed)
        return MagicMock(returncode=0, stdout=output.getvalue(), stderr="")

    monkeypatch.setattr(eso_bridge.subprocess, "run", run_sdk)
    result = eso_bridge._resolve_via_commander(requested)
    if foreign:
        assert result is None
    else:
        assert result is not None
        assert result["password"] == "sdk-secret-canary"  # pragma: allowlist secret
        assert result["text:env_key"] == "prod"


@pytest.mark.parametrize("returned_uid", [None, "BBBBBBBBBBBBBBBBBBBBBQ", "AAAAAAAAAAAAAAAAAAAAAA"])
def test_commander_native_identity_checked_on_owned_subprocess(
    tmp_path, monkeypatch: pytest.MonkeyPatch, returned_uid: str | None
) -> None:
    import stat

    uid = "AAAAAAAAAAAAAAAAAAAAAA"
    keeper = tmp_path / "keeper"
    argv_file = tmp_path / "argv.json"
    payload = {
        "record_uid": returned_uid,
        "password": "subprocess-canary",  # pragma: allowlist secret
    }
    keeper.write_text(
        "#!/usr/bin/env python3\n"
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(argv_file)!r}).write_text(json.dumps(sys.argv[1:]))\n"
        f"print({json.dumps(payload)!r})\n",
        encoding="utf-8",
    )
    keeper.chmod(keeper.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(eso_bridge.shutil, "which", lambda *_a, **_kw: str(keeper))
    result = eso_bridge._resolve_via_commander(uid)
    expected = {"password": "subprocess-canary"}  # pragma: allowlist secret
    assert result == (expected if returned_uid == uid else None)
    assert json.loads(argv_file.read_text()) == ["get", "--format", "json", "--legacy", "--", uid]


def test_commander_subprocess_env_preserves_keeper_ssl_cert_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.integrations import langchain

    monkeypatch.setenv("KEEPER_SSL_CERT_FILE", "/etc/ssl/certs/custom-ca.pem")
    assert eso_bridge._commander_subprocess_env()["KEEPER_SSL_CERT_FILE"] == (
        "/etc/ssl/certs/custom-ca.pem"
    )
    assert langchain._sanitized_env()["KEEPER_SSL_CERT_FILE"] == "/etc/ssl/certs/custom-ca.pem"
