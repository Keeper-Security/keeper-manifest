"""Service-mode JSON 429 next_action (Commander release tip #2226)."""

from __future__ import annotations

import json
from io import BytesIO
from typing import Any
from urllib.error import HTTPError

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers import service_client as sc


def _http_error(code: int, body: dict[str, Any]) -> HTTPError:
    raw = json.dumps(body).encode("utf-8")
    return HTTPError(
        url="http://localhost:4020/api/v2/status/x",
        code=code,
        msg="Too Many Requests",
        hdrs={},  # type: ignore[arg-type]
        fp=BytesIO(raw),
    )


def test_service_mode_next_action_uses_error_and_result_code() -> None:
    action = sc._service_mode_next_action(
        429,
        {"error": "Try again in 1 minute.", "result_code": "throttled"},
    )
    assert "Try again in 1 minute." in action
    assert "throttled" in action
    assert "backoff" in action


def test_request_json_429_surfaces_json_body(monkeypatch: pytest.MonkeyPatch) -> None:
    # Use a realistic API key length (>= 3 chars); 1-char explicit secrets intentionally
    # redact any field containing that character under redact_command_output (C307).
    client = sc.CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key="synthetic-service-key-429",  # pragma: allowlist secret
    )

    def boom(*_a: Any, **_k: Any) -> Any:
        raise _http_error(
            429,
            {"error": "Due to repeated attempts, throttled.", "result_code": "throttled"},
        )

    monkeypatch.setattr(sc, "safe_urlopen", boom)
    # Exhaust retries quickly
    monkeypatch.setattr(sc, "SERVICE_MODE_MAX_RETRIES", 1)
    monkeypatch.setattr(sc.time, "sleep", lambda *_a, **_k: None)

    with pytest.raises(CapabilityError) as excinfo:
        client._request_json("GET", "/api/v2/status/x")
    assert "throttled" in excinfo.value.next_action
    assert excinfo.value.context.get("http_status") == 429


def test_c1b_01_c1b_02_429_retry_guidance_preserved_while_scrubbing_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import shlex

    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.providers.commander_cli import CommanderCliProvider
    from keeper_manifest.providers.commander_service import CommanderServiceProvider

    low_entropy_canary = (
        "synthetic-low-entropy-secret-for-offline-review"  # pragma: allowlist secret
    )
    svc_api_key = "synthetic-service-key-for-offline-review"  # pragma: allowlist secret
    safe_uid = "AbCdEfGhIjKlMnOpQrStUv"
    argv = ["record-update", "--record", safe_uid, f"f.password={low_entropy_canary}"]

    monkeypatch.setattr(sc, "SERVICE_MODE_MAX_RETRIES", 1)
    monkeypatch.setattr(sc.time, "sleep", lambda *_a, **_k: None)

    def _boom_429(*_a: Any, **_k: Any) -> Any:
        raise _http_error(
            429,
            {
                "error": f"Rate limit on {safe_uid} ({low_entropy_canary}); retry after 30s.",
                "result_code": "throttled",
            },
        )

    monkeypatch.setattr(sc, "safe_urlopen", _boom_429)

    # 1) Transport mixin path (C1B-01)
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    cli_client = sc.CommanderServiceClient(base_url="http://127.0.0.1:4020", api_key=svc_api_key)
    cli_provider = CommanderCliProvider(
        folder_uid="MARKERS",
        service_mode=True,
        service_api_key=svc_api_key,
        service_client=cli_client,
    )
    cli_provider._service_ready = True

    with pytest.raises(CapabilityError) as cli_exc_info:
        cli_provider._run_service_mode_cmd(argv)

    cli_exc = cli_exc_info.value
    assert isinstance(cli_exc.__cause__, HTTPError)
    assert cli_exc.context.get("http_status") == 429
    assert "throttled" in (cli_exc.next_action or "")
    assert "retry after 30s" in (cli_exc.next_action or "")
    assert "backoff" in (cli_exc.next_action or "")
    assert safe_uid in (cli_exc.next_action or "")
    for surface in (
        cli_exc.reason,
        json.dumps(cli_exc.context, default=str),
        cli_exc.next_action or "",
        str(cli_exc),
    ):
        assert low_entropy_canary not in surface
        assert svc_api_key not in surface

    # 2) CommanderServiceProvider path (C1B-02)
    svc_provider = CommanderServiceProvider(
        base_url="http://127.0.0.1:4020",
        api_key=svc_api_key,
    )
    with pytest.raises(CapabilityError) as svc_exc_info:
        svc_provider._execute(shlex.join(argv))

    svc_exc = svc_exc_info.value
    assert isinstance(svc_exc.__cause__, HTTPError)
    assert svc_exc.context.get("http_status") == 429
    assert "throttled" in (svc_exc.next_action or "")
    assert "retry after 30s" in (svc_exc.next_action or "")
    assert "backoff" in (svc_exc.next_action or "")
    assert safe_uid in (svc_exc.next_action or "")
    for surface in (
        svc_exc.reason,
        json.dumps(svc_exc.context, default=str),
        svc_exc.next_action or "",
        str(svc_exc),
    ):
        assert low_entropy_canary not in surface
        assert svc_api_key not in surface


# ── KM-23: 429 Retry-After vs remaining deadline & mutating-POST safety ─────


def test_km23_429_retry_after_exceeding_remaining_budget_fails_closed_without_secret_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """429 Retry-After=120 with 2s left sleeps <=2s, makes 0 follow-up calls, and scrubs secrets."""
    import shlex

    import keeper_manifest.providers.commander_cli as commander_cli
    from keeper_manifest.providers.commander_cli import CommanderCliProvider
    from keeper_manifest.providers.commander_service import CommanderServiceProvider
    from keeper_manifest.providers.service_client import ServiceOperationTimeoutError

    low_entropy_canary = "synthetic-429-deadline-secret-canary"  # pragma: allowlist secret
    filedata_secret = "synthetic-429-filedata-secret-canary"  # pragma: allowlist secret
    svc_api_key = "synthetic-429-service-key-canary"  # pragma: allowlist secret
    safe_uid = "AbCdEfGhIjKlMnOpQrStUv"

    now = [10.0]
    sleeps: list[float] = []
    status_calls = [0]

    class _Resp:
        def __init__(self, raw: bytes) -> None:
            self._raw = raw

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def read(self, _size: int = -1) -> bytes:
            return self._raw

    def fake_urlopen(request: Any, *, timeout: float, **_kw: object) -> Any:
        assert timeout > 0
        if request.full_url.endswith("/executecommand-async"):
            now[0] += 8.0
            return _Resp(b'{"request_id":"REQ-429-BUDGET"}')
        status_calls[0] += 1
        raw = json.dumps(
            {
                "error": (
                    f"Rate limit on {safe_uid} ({low_entropy_canary} / {filedata_secret} / "
                    f"{svc_api_key}); retry after 120s."
                ),
                "result_code": "rate_limited",
            }
        ).encode("utf-8")
        raise HTTPError(
            url=request.full_url,
            code=429,
            msg="Too Many Requests",
            hdrs={"Retry-After": "120"},  # type: ignore[arg-type]
            fp=BytesIO(raw),
        )

    monkeypatch.setattr(sc, "safe_urlopen", fake_urlopen)
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )

    for mode in ("transport", "provider"):
        now[0] = 10.0
        sleeps.clear()
        status_calls[0] = 0
        client = sc.CommanderServiceClient(
            base_url="http://127.0.0.1:4020",
            api_key=svc_api_key,
            timeout=10,
            clock=lambda: now[0],
            sleep_fn=lambda dt: (sleeps.append(dt), now.__setitem__(0, now[0] + max(0.0, dt)))[0],  # type: ignore[func-returns-value]
        )
        if mode == "transport":
            cli_provider = CommanderCliProvider(
                folder_uid="MARKERS",
                service_mode=True,
                service_api_key=svc_api_key,
                service_client=client,
            )
            cli_provider._service_ready = True
            cli_provider._service_timeout = 10
            cli_provider._password = low_entropy_canary
            with pytest.raises(ServiceOperationTimeoutError) as exc_info:
                cli_provider._run_service_mode_cmd(
                    ["ls", "--format=json", safe_uid, f"f.password={low_entropy_canary}"]
                )
        else:
            svc_provider = CommanderServiceProvider(
                base_url="http://127.0.0.1:4020",
                api_key=svc_api_key,
                timeout=10,
                client=client,
            )
            with pytest.raises(ServiceOperationTimeoutError) as exc_info:
                svc_provider._execute(
                    shlex.join(
                        ["ls", "--format=json", safe_uid, f"f.password={low_entropy_canary}"]
                    ),
                    filedata={"fields": [{"type": "password", "value": [filedata_secret]}]},
                )

        assert status_calls[0] == 1
        assert sum(sleeps) <= 2.0
        exc = exc_info.value
        assert exc.next_action
        for surface in (
            exc.reason,
            json.dumps(exc.context, default=str),
            exc.next_action or "",
            str(exc),
        ):
            assert low_entropy_canary not in surface
            assert filedata_secret not in surface
            assert svc_api_key not in surface


def test_km23_ambiguous_mutating_post_429_makes_single_attempt_and_scrubs_guidance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With SERVICE_MODE_MAX_RETRIES=3, throttled mutating POST makes 1 call and 0 retries."""
    import shlex

    from keeper_manifest.providers.commander_service import CommanderServiceProvider

    canary = "mutating-429-no-replay-canary"  # pragma: allowlist secret
    svc_key = "mutating-429-service-api-key-123"  # pragma: allowlist secret
    safe_uid = "AbCdEfGhIjKlMnOpQrStUv"
    calls = 0
    sleeps: list[float] = []

    def boom_429(*_a: Any, **_k: Any) -> Any:
        nonlocal calls
        calls += 1
        raise _http_error(
            429,
            {
                "error": f"Upstream throttled on {safe_uid} with {canary} and {svc_key}",
                "result_code": "throttled",
            },
        )

    monkeypatch.setattr(sc, "safe_urlopen", boom_429)
    client = sc.CommanderServiceClient(
        base_url="http://127.0.0.1:4020",
        api_key=svc_key,
        timeout=60,
        clock=lambda: 0.0,
        sleep_fn=sleeps.append,
    )
    provider = CommanderServiceProvider(
        base_url="http://127.0.0.1:4020",
        api_key=svc_key,
        timeout=60,
        client=client,
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider._execute(
            shlex.join(["record-update", "--record", safe_uid, f"f.password={canary}"])
        )

    assert calls == 1
    assert sleeps == []
    exc = exc_info.value
    assert "throttled" in (exc.next_action or "")
    assert "backoff" in (exc.next_action or "")
    for surface in (
        exc.reason,
        json.dumps(exc.context, default=str),
        exc.next_action or "",
        str(exc),
    ):
        assert canary not in surface
        assert svc_key not in surface
