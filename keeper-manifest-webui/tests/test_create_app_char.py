"""Characterization tests for create_app() route surface."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from keeper_manifest_webui import server as srv  # noqa: E402

EXPECTED_API_ROUTES = {
    ("/api/health", ("GET",)),
    ("/api/providers", ("GET",)),
    ("/api/orient", ("GET",)),
    ("/api/doctor", ("GET",)),
    ("/api/history", ("GET",)),
    ("/api/assistant/status", ("GET",)),
    ("/api/assistant/chat", ("POST",)),
    ("/api/manifests", ("GET",)),
    ("/api/manifest", ("GET",)),
    ("/api/manifest", ("PUT",)),
    ("/api/validate", ("POST",)),
    ("/api/plan", ("POST",)),
    ("/api/diff", ("POST",)),
    ("/api/apply", ("POST",)),
    ("/api/import", ("POST",)),
    ("/api/report", ("POST",)),
    ("/api/blast-radius", ("POST",)),
    ("/api/graph", ("POST",)),
    ("/api/families", ("GET",)),
    ("/api/capability-dashboard", ("GET",)),
    ("/api/discover", ("POST",)),
    ("/api/export", ("POST",)),
    ("/api/adopt", ("POST",)),
    ("/api/capability-matrix", ("GET",)),
    ("/api/vault-spec/list", ("GET",)),
    ("/api/vault-spec/inspect", ("GET",)),
    ("/api/vault-spec/pull", ("POST",)),
    ("/api/migrate/scan", ("POST",)),
    ("/api/migrate/plan", ("POST",)),
    ("/api/migrate/apply", ("POST",)),
    ("/api/migrate/inject-sdk", ("POST",)),
    ("/api/migrate/bridge", ("POST",)),
    ("/api/cli/execute", ("POST",)),
    ("/api/run", ("POST",)),
    ("/api/run/{run_id}/stream", ("GET",)),
    ("/api/run/{run_id}/cancel", ("POST",)),
    ("/api/webui/history", ("GET",)),
    ("/api/webui/history/{run_id}", ("GET",)),
}


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_HOST_ALLOWLIST", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", raising=False)
    examples = tmp_path / "examples"
    examples.mkdir()
    (examples / "fake.yaml").write_text(
        "schema: pam-environment.v1\nname: fake\n",
        encoding="utf-8",
    )
    srv._plan_cache.clear()
    return tmp_path


@pytest.fixture
def client(workspace: Path) -> TestClient:
    return TestClient(srv.create_app(), base_url="http://localhost")


def test_create_app_current_api_route_surface(workspace: Path) -> None:
    app = srv.create_app()

    actual = {
        (route.path, tuple(sorted(route.methods or ())))
        for route in app.routes
        if route.path.startswith("/api/")
    }

    assert actual == EXPECTED_API_ROUTES


def test_key_metadata_endpoints_return_current_json_keys(
    client: TestClient,
    workspace: Path,
) -> None:
    health = client.get("/api/health")
    providers = client.get("/api/providers")
    doctor = client.get("/api/doctor")

    assert health.status_code == 200
    assert set(health.json()) == {
        "ok",
        "workspace",
        "keeper_manifest_cmd",
        "auth_required",
        "version",
        "inprocess",
    }
    assert health.json()["workspace"] == str(workspace)
    assert health.json()["auth_required"] is False

    assert providers.status_code == 200
    provider_rows = providers.json()["providers"]
    assert [row["name"] for row in provider_rows[:3]] == ["mock", "commander", "service"]
    assert all(set(row) == {"name", "label"} for row in provider_rows)

    assert doctor.status_code == 200
    doctor_payload = doctor.json()
    assert set(doctor_payload) == {"ok", "rows"}
    assert {"Python", "keepercommander", "keeper-manifest"} <= {
        row["check"] for row in doctor_payload["rows"]
    }
    assert all(set(row) == {"check", "status", "value", "notes"} for row in doctor_payload["rows"])


def test_lifecycle_endpoints_return_current_command_result_shape(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run_keeper_manifest(args: list[str], **kwargs: Any) -> srv.CommandResult:
        calls.append(list(args))
        is_json = bool(kwargs.get("parse_json"))
        data = {"summary": {"create": 1}} if "plan" in args else {"ok": True}
        return srv.CommandResult(
            command=["keeper-manifest", *args],
            exit_code=2 if "plan" in args else 0,
            stdout='{"ok": true}' if is_json else "Diff for fake\n",
            stderr="",
            data=data if is_json else None,
            duration_ms=7,
        )

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run_keeper_manifest)

    validate = client.post(
        "/api/validate",
        json={"manifest": "examples/fake.yaml", "provider": "mock"},
    )
    plan = client.post(
        "/api/plan",
        json={"manifest": "examples/fake.yaml", "provider": "mock"},
    )
    diff = client.post(
        "/api/diff",
        json={"manifest": "examples/fake.yaml", "provider": "mock"},
    )

    assert validate.status_code == 200
    assert plan.status_code == 200
    assert diff.status_code == 200
    assert set(validate.json()) == {
        "command",
        "exit_code",
        "stdout",
        "stderr",
        "data",
        "duration_ms",
        "cached",
    }
    assert validate.json()["data"] == {"ok": True}
    assert plan.json()["exit_code"] == 2
    assert plan.json()["data"] == {"summary": {"create": 1}}
    assert plan.json()["cached"] is False
    # Diff reuses the plan cache as structured field-level JSON.
    assert diff.json()["cached"] is True
    assert diff.json()["data"]["summary"] == {"create": 1}
    assert diff.json()["data"]["_webui_source"] == "plan_cache"
    assert calls == [
        [
            "--provider",
            "mock",
            "validate",
            str(Path(srv._resolve_workspace()) / "examples/fake.yaml"),
            "--json",
        ],
        [
            "--provider",
            "mock",
            "plan",
            str(Path(srv._resolve_workspace()) / "examples/fake.yaml"),
            "--json",
        ],
    ]


def test_host_header_allowlist_current_fail_closed_behavior(client: TestClient) -> None:
    rejected = client.get("/api/health", headers={"host": "attacker.example"})
    loopback = client.get("/api/health", headers={"host": "127.0.0.1:8765"})

    assert rejected.status_code == 421
    assert "DNS-rebinding" in rejected.json()["detail"]
    assert loopback.status_code == 200
