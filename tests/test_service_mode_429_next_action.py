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
    client = sc.CommanderServiceClient(base_url="http://127.0.0.1:4020", api_key="k")

    def boom(*_a: Any, **_k: Any) -> Any:
        raise _http_error(
            429,
            {"error": "Due to repeated attempts, throttled.", "result_code": "throttled"},
        )

    monkeypatch.setattr(sc.urllib.request, "urlopen", boom)
    # Exhaust retries quickly
    monkeypatch.setattr(sc, "SERVICE_MODE_MAX_RETRIES", 1)
    monkeypatch.setattr(sc.time, "sleep", lambda *_a, **_k: None)

    with pytest.raises(CapabilityError) as excinfo:
        client._request_json("GET", "/api/v2/status/x")
    assert "throttled" in excinfo.value.next_action
    assert excinfo.value.context.get("http_status") == 429
