"""Tests for the split Service Mode transport mixin."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider(monkeypatch: pytest.MonkeyPatch, **kwargs: object) -> CommanderCliProvider:
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    return CommanderCliProvider(folder_uid="MARKERS", **kwargs)


def test_service_mode_requires_api_key_without_injected_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch, service_mode=True, service_api_key=None)

    with pytest.raises(CapabilityError, match="API key"):
        provider._get_service_mode_client(require_api_key=True)


def test_service_mode_unknown_status_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeClient:
        def _request_json(self, _method: str, _path: str) -> dict[str, str]:
            return {"status": "ok"}

        def _post_async(self, _command: str, _filedata: object) -> str:
            return "REQ1"

        def _poll_status(self, _request_id: str, _timeout: int) -> dict[str, str]:
            return {"status": "mystery"}

    provider = _provider(
        monkeypatch,
        service_mode=True,
        service_api_key="api-key",
        service_client=FakeClient(),
    )

    with pytest.raises(CapabilityError, match="unknown status"):
        provider._run_service_mode_cmd(["enterprise-info"])


def test_service_start_without_keeper_binary_is_structured_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch, service_mode=True)
    provider._service_autostart = True
    provider._bin_path = None

    with pytest.raises(CapabilityError) as exc:
        provider._start_service_mode()

    assert "keeper CLI is not on PATH" in exc.value.reason
    assert "set KEEPER_SERVICE_URL" in (exc.value.next_action or "")


def test_service_start_failure_preserves_tail_context(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch, service_mode=True)
    provider._service_autostart = True
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport_service_mode.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1,
            stdout="out" * 2000,
            stderr="err" * 2000,
        ),
    )

    with pytest.raises(CapabilityError) as exc:
        provider._start_service_mode()

    assert "service-start failed" in exc.value.reason
    assert len(exc.value.context["stdout"]) <= 4000
    assert len(exc.value.context["stderr"]) <= 4000


def test_b2_03_service_mode_transport_scrubs_known_secrets_from_reason_and_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    low_entropy_pw = "correct-horse-battery-staple-battery-staple"  # pragma: allowlist secret
    svc_api_key = "a" * 32  # pragma: allowlist secret
    safe_uid = "AbCdEfGhIjKlMnOpQrStUv"

    class FailingServiceClient:
        def _request_json(self, _method: str, _path: str) -> dict[str, str]:
            return {"status": "ok"}

        def _post_async(self, _command: str, _filedata: object) -> str:
            return "REQ_FAIL_1"

        def _poll_status(self, _request_id: str, _timeout: int) -> dict[str, str]:
            return {"status": "completed"}

        def _get_result(self, _request_id: str) -> dict[str, object]:
            return {
                "status": "failed",
                "message": f"record {safe_uid} failed for {low_entropy_pw} and {svc_api_key}",
            }

    provider = _provider(
        monkeypatch,
        service_mode=True,
        service_api_key=svc_api_key,
        service_client=FailingServiceClient(),
    )
    provider._password = low_entropy_pw
    with pytest.raises(CapabilityError) as cmd_exc:
        provider._run_service_mode_cmd(
            ["record-update", "--record", safe_uid, f"f.password={low_entropy_pw}"]
        )

    cmd_dump = json.dumps(
        {"reason": cmd_exc.value.reason, "context": cmd_exc.value.context},
        default=str,
    )
    assert low_entropy_pw not in cmd_dump
    assert svc_api_key not in cmd_dump
    assert safe_uid in cmd_dump

    # _start_service_mode failure must also scrub _password and _service_api_key from stdout/stderr.
    provider._service_autostart = True
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport_service_mode.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1,
            stdout=f"autostart stdout leaked {svc_api_key}",
            stderr=f"autostart stderr leaked {low_entropy_pw}",
        ),
    )
    with pytest.raises(CapabilityError) as start_exc:
        provider._start_service_mode()
    start_dump = json.dumps(
        {"reason": start_exc.value.reason, "context": start_exc.value.context},
        default=str,
    )
    assert low_entropy_pw not in start_dump
    assert svc_api_key not in start_dump


@pytest.mark.parametrize("stage", ["post", "poll", "result"])
def test_c1b_01_transport_service_mode_scrubs_http_400_echo_across_all_client_stages(
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
) -> None:
    import io
    import json
    import urllib.error

    from keeper_manifest.providers import service_client as sc

    low_entropy_canary = (
        "synthetic-low-entropy-secret-for-offline-review"  # pragma: allowlist secret
    )
    high_entropy_secret = "Kp9vXm2Qw8Lz4Rt7Yn1Bc6Df3Gh5Jk0M"  # pragma: allowlist secret
    svc_api_key = "synthetic-service-key-for-offline-review"  # pragma: allowlist secret
    safe_uid = "AbCdEfGhIjKlMnOpQrStUv"

    client = sc.CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key=svc_api_key,
    )
    original_request = client._request_json

    def _http_400() -> urllib.error.HTTPError:
        payload = {
            "message": (
                f"record {safe_uid} rejected {low_entropy_canary} "
                f"and {high_entropy_secret} via {svc_api_key}"
            )
        }
        return urllib.error.HTTPError(
            url="http://127.0.0.1:4020/api/v2/executecommand-async",
            code=400,
            msg="Bad Request",
            hdrs={},  # type: ignore[arg-type]
            fp=io.BytesIO(json.dumps(payload).encode("utf-8")),
        )

    def _routed_request(
        method: str, path: str, body: dict[str, object] | None = None
    ) -> dict[str, object]:
        if path == "/health":
            return {"status": "ok"}
        if stage == "post" and method == "POST":
            return original_request(method, path, body)
        if stage == "poll" and "/status/" in path:
            return original_request(method, path, body)
        if stage == "result" and "/result/" in path:
            return original_request(method, path, body)
        if method == "POST":
            return {"request_id": "OFFLINE_REQ_C1B01"}
        return {"status": "completed"}

    monkeypatch.setattr(client, "_request_json", _routed_request)
    monkeypatch.setattr(
        sc,
        "safe_urlopen",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(_http_400()),
    )

    provider = _provider(
        monkeypatch,
        service_mode=True,
        service_api_key=svc_api_key,
        service_client=client,
    )
    provider._password = low_entropy_canary

    with pytest.raises(CapabilityError) as exc_info:
        provider._run_service_mode_cmd(
            [
                "record-update",
                "--record",
                safe_uid,
                f"f.password={low_entropy_canary}",
                f"c.secret={high_entropy_secret}",
            ]
        )

    exc = exc_info.value
    assert isinstance(exc.__cause__, urllib.error.HTTPError)
    assert exc.context.get("http_status") == 400
    context_dump = json.dumps(exc.context, default=str)
    for secret in (low_entropy_canary, high_entropy_secret, svc_api_key):
        assert secret not in exc.reason
        assert secret not in context_dump
        assert secret not in (exc.next_action or "")
        assert secret not in str(exc)
    assert safe_uid in context_dump or safe_uid in (exc.next_action or "")


# ── KM-23: Transport shared command deadline & separate readiness budget ────


def test_km23_transport_run_service_mode_cmd_enforces_shared_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_run_service_mode_cmd uses one shared deadline across submit/poll/result and scrubs timeout errors."""
    import json

    from keeper_manifest.providers import service_client as sc
    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    now = [200.0]
    seen_timeouts: list[tuple[str, float]] = []
    secret_pw = "transport-deadline-canary-password"  # pragma: allowlist secret
    svc_key = "transport-deadline-service-key-32"  # pragma: allowlist secret

    class _Resp:
        def __init__(self, raw: bytes) -> None:
            self._raw = raw

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def read(self, _size: int = -1) -> bytes:
            return self._raw

    def fake_urlopen(request: object, *, timeout: float, **_kw: object) -> _Resp:
        url = getattr(request, "full_url", "")
        seen_timeouts.append((url, float(timeout)))
        if url.endswith("/health"):
            return _Resp(b'{"status":"ok"}')
        if url.endswith("/executecommand-async"):
            now[0] += 3.0
            return _Resp(b'{"request_id":"REQ-TR-1"}')
        if "/status/" in url:
            now[0] += 4.0
            return _Resp(b'{"status":"completed"}')
        now[0] += 1.0
        return _Resp(b'{"status":"success","stdout":"{\\"ok\\":true}"}')

    monkeypatch.setattr(sc, "safe_urlopen", fake_urlopen)
    # Simulate a freshly booted VM (low monotonic uptime << fake clock 200.0) so
    # readiness probing must honor the injected client clock rather than VM uptime.
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport_service_mode.time.monotonic",
        lambda: 10.0,
    )
    client = sc.CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key=svc_key,
        timeout=10,
        poll_interval=0.5,
        clock=lambda: now[0],
        sleep_fn=lambda dt: now.__setitem__(0, now[0] + max(0.0, dt)),
    )
    provider = _provider(
        monkeypatch,
        service_mode=True,
        service_api_key=svc_key,
        service_client=client,
    )
    provider._service_timeout = 10
    provider._password = secret_pw

    out = provider._run_service_mode_cmd(["enterprise-info"])
    assert json.loads(out) == {"ok": True}
    op_calls = [(u, t) for u, t in seen_timeouts if not u.endswith("/health")]
    assert op_calls[0][1] == pytest.approx(10.0)
    assert op_calls[1][1] == pytest.approx(7.0)
    assert op_calls[2][1] <= 3.0 + 1e-6

    # Expiry right after poll starts 0 /result/ calls and scrubs secrets.
    seen_timeouts.clear()

    def expiring_urlopen(request: object, *, timeout: float, **_kw: object) -> _Resp:
        url = getattr(request, "full_url", "")
        seen_timeouts.append((url, float(timeout)))
        if url.endswith("/executecommand-async"):
            now[0] += 4.0
            return _Resp(b'{"request_id":"REQ-TR-EXP"}')
        if "/status/" in url:
            now[0] += 6.5
            return _Resp(b'{"status":"completed"}')
        raise AssertionError("result must not be fetched after deadline")

    monkeypatch.setattr(sc, "safe_urlopen", expiring_urlopen)
    with pytest.raises(ServiceOperationTimeoutError) as exc_info:
        provider._run_service_mode_cmd(
            ["record-update", "--record", "UID1", f"f.password={secret_pw}"]
        )

    dump = json.dumps(
        {
            "reason": exc_info.value.reason,
            "next_action": exc_info.value.next_action,
            "context": exc_info.value.context,
        },
        default=str,
    )
    assert secret_pw not in dump
    assert svc_key not in dump
    assert not any("/result/" in u for u, _ in seen_timeouts)


def test_km23_transport_readiness_budget_is_separate_from_command_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_ensure_service_mode_ready uses _service_start_timeout without consuming _service_timeout."""
    from keeper_manifest.providers import service_client as sc

    now = [500.0]
    health_attempts = 0
    op_timeouts: list[float] = []

    class _Resp:
        def __init__(self, raw: bytes) -> None:
            self._raw = raw

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def read(self, _size: int = -1) -> bytes:
            return self._raw

    def fake_urlopen(request: object, *, timeout: float, **_kw: object) -> _Resp:
        nonlocal health_attempts
        url = getattr(request, "full_url", "")
        if url.endswith("/health"):
            health_attempts += 1
            now[0] += 1.0
            if health_attempts < 3:
                return _Resp(b'{"status":"starting"}')
            return _Resp(b'{"status":"ok"}')
        op_timeouts.append(float(timeout))
        if url.endswith("/executecommand-async"):
            now[0] += 5.0
            return _Resp(b'{"request_id":"REQ-READY-1"}')
        if "/status/" in url:
            now[0] += 3.0
            return _Resp(b'{"status":"completed"}')
        now[0] += 1.0
        return _Resp(b'{"status":"success","stdout":"ready-ok"}')

    monkeypatch.setattr(sc, "safe_urlopen", fake_urlopen)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport_service_mode.time.monotonic",
        lambda: now[0],
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport_service_mode.time.sleep",
        lambda dt: now.__setitem__(0, now[0] + max(0.0, dt)),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.transport.subprocess.run",
        lambda *_a, **_k: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )

    client = sc.CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="svc-ready-key",  # pragma: allowlist secret
        timeout=10,
        poll_interval=0.5,
        clock=lambda: now[0],
        sleep_fn=lambda dt: now.__setitem__(0, now[0] + max(0.0, dt)),
    )
    provider = _provider(
        monkeypatch,
        service_mode=True,
        service_api_key="svc-ready-key",  # pragma: allowlist secret
        service_client=client,
    )
    provider._service_autostart = True
    provider._service_start_timeout = 4.0
    provider._service_timeout = 10

    # Readiness spends >3s, then command still receives its full 10s budget (spends 9s and succeeds).
    assert provider._run_service_mode_cmd(["enterprise-info"]) == "ready-ok"
    assert op_timeouts[0] == pytest.approx(10.0)


def test_km23_transport_readiness_unclamped_by_smaller_service_timeout_and_survives_tcp_stall(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Readiness probe uses full _service_start_timeout (unclamped by _service_timeout) and handles real TCP stalls."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from keeper_manifest.providers import service_client as sc

    # 1. Verify _service_start_timeout=15.0 with _service_timeout=3 passes ~15.0s (never clamped to 3.0s).
    health_timeouts: list[float] = []

    class _OkResp:
        def __enter__(self) -> _OkResp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def read(self, _size: int = -1) -> bytes:
            return b'{"status":"ok"}'

    def spy_urlopen(request: object, *, timeout: float, **_kw: object) -> _OkResp:
        if getattr(request, "full_url", "").endswith("/health"):
            health_timeouts.append(float(timeout))
        return _OkResp()

    monkeypatch.setattr(sc, "safe_urlopen", spy_urlopen)
    small_timeout_client = sc.CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="svc-key",  # pragma: allowlist secret
        timeout=3,
    )
    p_unclamped = _provider(
        monkeypatch,
        service_mode=True,
        service_api_key="svc-key",  # pragma: allowlist secret
        service_client=small_timeout_client,
    )
    p_unclamped._service_start_timeout = 15.0
    p_unclamped._service_timeout = 3
    p_unclamped._ensure_service_mode_ready()
    assert p_unclamped._service_ready is True
    assert len(health_timeouts) == 1
    assert health_timeouts[0] > 14.0, (
        f"readiness timeout was clamped to {health_timeouts[0]}s instead of ~15.0s"
    )

    # 2. Real loopback TCP stall on /health during autostart polling recovers cleanly once healthy.
    monkeypatch.undo()
    release_stall = threading.Event()
    health_calls = [0]

    class _HealthStallThenOkHandler(BaseHTTPRequestHandler):
        def log_message(self, _fmt: str, *_args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                health_calls[0] += 1
                if health_calls[0] == 1:
                    release_stall.wait(timeout=0.50)
                    return
                body = b'{"status":"ok"}'
            elif self.path.startswith("/api/v2/status/"):
                body = b'{"status":"completed"}'
            else:
                body = b'{"status":"success","stdout":"tcp-ready-ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            n = int(self.headers.get("Content-Length") or "0")
            if n:
                self.rfile.read(n)
            body = json.dumps({"request_id": "REQ-TCP-HEALTH"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _HealthStallThenOkHandler)
    server.daemon_threads = True
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    try:
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(
                "keeper_manifest.providers._commander_mixins.transport.subprocess.run",
                lambda *_a, **_k: SimpleNamespace(returncode=0, stdout="", stderr=""),
            )
            live_client = sc.CommanderServiceClient(
                base_url=f"http://127.0.0.1:{port}",
                api_key="live-svc-key",  # pragma: allowlist secret
                timeout=0.12,  # type: ignore[arg-type]
                poll_interval=0.02,
            )
            p_live = _provider(
                mp,
                service_mode=True,
                service_url=f"http://127.0.0.1:{port}",
                service_api_key="live-svc-key",  # pragma: allowlist secret
                service_client=live_client,
            )
            p_live._service_autostart = True
            p_live._service_start_timeout = 0.20
            p_live._service_timeout = 2
            assert p_live._run_service_mode_cmd(["enterprise-info"]) == "tcp-ready-ok"
            assert health_calls[0] == 2
    finally:
        release_stall.set()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=1.5)
