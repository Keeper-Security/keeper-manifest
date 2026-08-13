"""Tests for WebUI inbound request rate limiting."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient

AUTH = {"Authorization": "Bearer test-token"}


def _client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "test-token")
    from keeper_manifest_webui import server as srv

    def fake_run(args: list[str], **kwargs: Any) -> srv.CommandResult:  # noqa: ARG001
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout='{"ok": true}',
            stderr="",
            data=None,
            duration_ms=1,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    return TestClient(srv.create_app(), base_url="http://localhost")


def test_pre_auth_rate_limit_triggers_429(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch)

    responses = [client.get("/api/history") for _ in range(21)]

    assert [r.status_code for r in responses[:20]] == [401] * 20
    assert responses[20].status_code == 429
    assert responses[20].headers["Retry-After"] == "60"
    assert responses[20].json() == {"error": "rate limited"}


def test_post_auth_rate_limit_is_generous(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch)

    responses = [client.get("/api/history", headers=AUTH) for _ in range(50)]

    assert [r.status_code for r in responses] == [200] * 50
