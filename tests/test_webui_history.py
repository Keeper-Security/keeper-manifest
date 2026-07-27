"""Tests for WebUI history endpoint."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient

AUTH = {"Authorization": "Bearer test-token"}


def _client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> TestClient:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "test-token")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    from keeper_manifest_webui import server as srv

    return TestClient(srv.create_app(), base_url="http://localhost")


def test_history_endpoint_exists_and_returns_200(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest_webui import server as srv

    captured: dict[str, Any] = {}

    def fake_run(args, *, parse_json=False, cwd=None, timeout=120):  # noqa: ANN001, ARG001
        captured["args"] = list(args)
        captured["timeout"] = timeout
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=0,
            stdout='{"schema":"keeper-manifest.history.v1","events":[]}',
            stderr="",
            data=None,
            duration_ms=1,
        )

    manifest = tmp_path / "manifests" / "prod.yaml"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        """schema: keeper-vault.v1
records: []
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)
    client = _client(monkeypatch, tmp_path)

    res = client.get(
        "/api/history",
        params={"days": 7, "manifest": "manifests/prod.yaml"},
        headers=AUTH,
    )

    assert res.status_code == 200
    assert captured["args"] == [
        "history",
        "--json",
        "--days",
        "7",
        "--manifest",
        str(manifest.resolve()),
    ]
    assert captured["timeout"] > 0


def test_history_endpoint_requires_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client(monkeypatch, tmp_path)

    res = client.get("/api/history")

    assert res.status_code == 401
