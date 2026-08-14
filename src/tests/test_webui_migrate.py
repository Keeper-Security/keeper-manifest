"""Tests for /api/migrate/scan and /api/migrate/plan WebUI endpoints."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient

AUTH = {"Authorization": "Bearer test-token"}


def _client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "test-token")
    from keeper_manifest_webui.server import create_app

    return TestClient(create_app(), base_url="http://localhost")


def _workspace(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))


def test_migrate_scan_empty_dir(tmp_path, monkeypatch: pytest.MonkeyPatch):
    client = _client(monkeypatch)
    _workspace(monkeypatch, tmp_path)
    r = client.post("/api/migrate/scan", json={"path": "."}, headers=AUTH)
    assert r.status_code == 200


def test_migrate_scan_detects_credential(tmp_path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / ".env").write_text("API_KEY=sk_test_DEMO_FAKE_NOT_A_REAL_STRIPE_KEY_00000000\n")
    _workspace(monkeypatch, tmp_path)
    client = _client(monkeypatch)
    r = client.post("/api/migrate/scan", json={"path": "."}, headers=AUTH)
    assert r.status_code == 200
    result = r.json()
    assert result["exit_code"] == 0
    out = json.loads(result["stdout"])
    findings = out.get("findings", out) if isinstance(out, dict) else out
    assert len(findings) > 0


def test_migrate_scan_rejects_path_outside_workspace(tmp_path, monkeypatch: pytest.MonkeyPatch):
    _workspace(monkeypatch, tmp_path)
    client = _client(monkeypatch)
    r = client.post("/api/migrate/scan", json={"path": "/etc/passwd"}, headers=AUTH)
    assert r.status_code in (400, 404)


def test_migrate_scan_requires_auth(tmp_path, monkeypatch: pytest.MonkeyPatch):
    _workspace(monkeypatch, tmp_path)
    client = _client(monkeypatch)
    r = client.post("/api/migrate/scan", json={"path": "."})
    assert r.status_code == 401


def test_migrate_plan_endpoint_exists(tmp_path, monkeypatch: pytest.MonkeyPatch):
    _workspace(monkeypatch, tmp_path)
    client = _client(monkeypatch)
    r = client.post(
        "/api/migrate/plan",
        json={"path": ".", "output_dir": "./ksm-migration", "app_name": "test"},
        headers=AUTH,
    )
    # exits non-zero (nothing to migrate) but endpoint is wired
    assert r.status_code == 200


def test_migrate_apply_endpoint_rejects_missing_plan_dir(tmp_path, monkeypatch: pytest.MonkeyPatch):
    _workspace(monkeypatch, tmp_path)
    client = _client(monkeypatch)
    r = client.post("/api/migrate/apply", json={"plan_dir": "missing"}, headers=AUTH)
    assert r.status_code == 404


def test_migrate_inject_sdk_endpoint_rejects_missing_path(
    tmp_path, monkeypatch: pytest.MonkeyPatch
):
    _workspace(monkeypatch, tmp_path)
    client = _client(monkeypatch)
    r = client.post("/api/migrate/inject-sdk", json={"path": "missing"}, headers=AUTH)
    assert r.status_code == 404


def test_migrate_bridge_env_rejects_path_outside_workspace(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
):
    _workspace(monkeypatch, tmp_path)
    client = _client(monkeypatch)
    r = client.post(
        "/api/migrate/bridge",
        json={"source": "env", "path": "/etc/passwd"},
        headers=AUTH,
    )
    assert r.status_code in (400, 404)
