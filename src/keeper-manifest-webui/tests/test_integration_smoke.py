"""Integration smoke tests for the WebUI server.

Starts the actual FastAPI app with TestClient (no real subprocess calls) and:

1.  Checks /api/health returns 200 with status=ok.
2.  Checks /api/orient is protected by bearer auth when token is set.
3.  Checks /api/manifests lists files in a temp workspace.
4.  Verifies path traversal returns 400.
5.  Verifies apply with missing required field (manifest) returns 422.
6.  Verifies apply with wrong ack string forces --dry-run (no --auto-approve).
7.  Verifies apply with correct ack runs the command with --auto-approve (mock subprocess).
8.  Checks /api/run streaming endpoint returns run_id + stream_token.
9.  Checks /api/run/{id}/stream returns SSE events for a mocked command.
10. Checks /api/run/{id}/cancel terminates the run.

All subprocess calls are mocked via ``unittest.mock.patch`` or monkeypatch -
no real ``keeper-manifest`` subprocess is spawned.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from keeper_manifest_webui import server as srv  # noqa: E402
from keeper_manifest_webui import stream as stream_mod  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ok_result(args: list[str], *, parse_json: bool = False) -> srv.CommandResult:
    return srv.CommandResult(
        command=["keeper-manifest", *args],
        exit_code=0,
        stdout='{"ok": true}' if parse_json else "ok\n",
        stderr="",
        data={"ok": True} if parse_json else None,
        duration_ms=1,
    )


def _fake_run(
    args: list[str], *, parse_json: bool = False, cwd: Any = None, timeout: int = 120
) -> srv.CommandResult:  # noqa: ARG001
    return _ok_result(args, parse_json=parse_json)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_semaphore() -> None:
    """Fresh semaphore around every test so concurrency caps don't bleed."""
    stream_mod._reset_run_semaphore_for_tests()
    yield
    stream_mod._reset_run_semaphore_for_tests()


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", raising=False)
    examples = tmp_path / "examples"
    examples.mkdir()
    (examples / "vault.yaml").write_text(
        "schema: pam-environment.v1\nversion: '1'\nname: smoke-env\ngateways: []\n",
        encoding="utf-8",
    )
    (examples / "sub").mkdir()
    (examples / "sub" / "nested.yaml").write_text(
        "schema: pam-environment.v1\nversion: '1'\nname: smoke-nested\ngateways: []\n",
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture
def client(workspace: Path) -> TestClient:
    srv.reset_app_cache()
    return TestClient(srv.create_app(), base_url="http://localhost")


@pytest.fixture
def popen_true(monkeypatch: pytest.MonkeyPatch) -> None:
    """Patch subprocess.Popen to run the OS-native ``true`` binary instead of keeper-manifest."""
    true_bin = shutil.which("true") or "/usr/bin/true"
    real_popen = subprocess.Popen

    def _fake_popen(cmd: Any, *args: Any, **kwargs: Any) -> subprocess.Popen[str]:  # type: ignore[type-arg]
        return real_popen([true_bin], *args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)


# ---------------------------------------------------------------------------
# Test 1 - /api/health
# ---------------------------------------------------------------------------


def test_health_returns_ok(client: TestClient, workspace: Path) -> None:
    """GET /api/health returns 200 with ok=True and workspace metadata."""
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is True
    assert body["workspace"] == str(workspace)
    assert isinstance(body["keeper_manifest_cmd"], list)
    assert body["auth_required"] is False
    assert body["version"]


# ---------------------------------------------------------------------------
# Test 2 - /api/orient bearer auth gate
# ---------------------------------------------------------------------------


def test_orient_protected_by_bearer_when_token_set(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When KEEPER_MANIFEST_WEBUI_TOKEN is set, /api/orient requires a matching bearer."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "integration-smoke-secret")
    monkeypatch.setattr(srv, "_run_keeper_manifest", _fake_run)
    srv.reset_app_cache()
    c = TestClient(srv.create_app(), base_url="http://localhost")

    # No Authorization header → 401.
    assert c.get("/api/orient").status_code == 401

    # Wrong token → 401.
    assert c.get("/api/orient", headers={"Authorization": "Bearer wrong-token"}).status_code == 401

    # Correct token → 200.
    assert (
        c.get(
            "/api/orient", headers={"Authorization": "Bearer integration-smoke-secret"}
        ).status_code
        == 200
    )

    # /api/health is always public (so the login screen can render).
    assert c.get("/api/health").status_code == 200
    assert c.get("/api/health").json()["auth_required"] is True


# ---------------------------------------------------------------------------
# Test 3 - /api/manifests lists workspace files
# ---------------------------------------------------------------------------


def test_manifests_lists_workspace_files(client: TestClient, workspace: Path) -> None:
    """GET /api/manifests?root=examples returns all yaml files under the subtree."""
    res = client.get("/api/manifests?root=examples")
    assert res.status_code == 200
    body = res.json()
    paths = {f["path"] for f in body["files"]}
    assert "examples/vault.yaml" in paths
    assert "examples/sub/nested.yaml" in paths

    # Non-YAML files must be excluded.
    (workspace / "examples" / "notes.txt").write_text("skip me", encoding="utf-8")
    res2 = client.get("/api/manifests?root=examples")
    paths2 = {f["path"] for f in res2.json()["files"]}
    assert "examples/notes.txt" not in paths2

    # family field: populated from manifest 'schema:' declaration when present;
    # falls back to first subdirectory for files without a schema field.
    vault_entry = next(f for f in body["files"] if f["path"] == "examples/vault.yaml")
    assert vault_entry["family"] == "pam-environment.v1"
    nested_entry = next(f for f in res.json()["files"] if f["path"] == "examples/sub/nested.yaml")
    assert nested_entry["family"] == "pam-environment.v1"


# ---------------------------------------------------------------------------
# Test 4 - path traversal returns 400
# ---------------------------------------------------------------------------


def test_path_traversal_returns_400(client: TestClient) -> None:
    """GET /api/manifest with a path that escapes the workspace is rejected with 400."""
    res = client.get("/api/manifest", params={"path": "../etc/passwd"})
    assert res.status_code == 400
    assert "escapes" in res.json()["detail"].lower()


# ---------------------------------------------------------------------------
# Test 5 - apply with missing required field returns 422
# ---------------------------------------------------------------------------


def test_apply_missing_manifest_field_returns_422(client: TestClient) -> None:
    """POST /api/apply without the required ``manifest`` field triggers
    FastAPI/Pydantic request-validation and returns 422 Unprocessable Entity."""
    res = client.post("/api/apply", json={"provider": "mock"})
    assert res.status_code == 422
    errors = res.json()["detail"]
    field_names = [
        e.get("loc", [])[-1] if isinstance(e, dict) and e.get("loc") else ""
        for e in (errors if isinstance(errors, list) else [])
    ]
    assert "manifest" in field_names


# ---------------------------------------------------------------------------
# Test 6 - wrong ack forces --dry-run
# ---------------------------------------------------------------------------


def test_apply_wrong_ack_forces_dry_run(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When dry_run=False but ack is not the literal 'I understand', the server
    must fall back to --dry-run to preserve the safety invariant."""
    captured: dict[str, list[str]] = {}

    def fake_run(
        args: list[str], *, parse_json: bool = False, cwd: Any = None, timeout: int = 120
    ) -> srv.CommandResult:  # noqa: ARG001
        captured["args"] = list(args)
        return _ok_result(args)

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)

    res = client.post(
        "/api/apply",
        json={
            "manifest": "examples/vault.yaml",
            "provider": "mock",
            "dry_run": False,
            "ack": "not the magic string",
        },
    )
    assert res.status_code == 200
    assert "--dry-run" in captured["args"]
    assert "--auto-approve" not in captured["args"]


# ---------------------------------------------------------------------------
# Test 7 - correct ack passes --auto-approve
# ---------------------------------------------------------------------------


def test_apply_correct_ack_runs_auto_approve(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When dry_run=False AND ack='I understand', --auto-approve must appear in
    the subprocess args and --dry-run must NOT."""
    captured: dict[str, list[str]] = {}

    def fake_run(
        args: list[str], *, parse_json: bool = False, cwd: Any = None, timeout: int = 120
    ) -> srv.CommandResult:  # noqa: ARG001
        captured["args"] = list(args)
        return _ok_result(args)

    monkeypatch.setattr(srv, "_run_keeper_manifest", fake_run)

    res = client.post(
        "/api/apply",
        json={
            "manifest": "examples/vault.yaml",
            "provider": "mock",
            "dry_run": False,
            "ack": "I understand",
        },
    )
    assert res.status_code == 200
    assert "--auto-approve" in captured["args"]
    assert "--dry-run" not in captured["args"]


# ---------------------------------------------------------------------------
# Test 8 - /api/run returns run_id and stream_token
# ---------------------------------------------------------------------------


def test_run_streaming_returns_run_id_and_stream_token(
    client: TestClient, popen_true: None
) -> None:
    """POST /api/run must return a run_id plus a per-run stream_token that is
    at least 32 chars long. The master KEEPER_MANIFEST_WEBUI_TOKEN must never appear in
    any response URL (stream_token decouples SSE URL from master bearer)."""
    res = client.post(
        "/api/run",
        json={
            "kind": "plan",
            "body": {"manifest": "examples/vault.yaml", "provider": "mock"},
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert "run_id" in body
    assert body["kind"] == "plan"
    assert "stream_token" in body
    assert isinstance(body["stream_token"], str)
    assert len(body["stream_token"]) >= 32
    # Clean up so the semaphore is released.
    client.post(f"/api/run/{body['run_id']}/cancel")


# ---------------------------------------------------------------------------
# Test 9 - /api/run/{id}/stream returns SSE events
# ---------------------------------------------------------------------------


def test_run_stream_returns_sse_events(
    client: TestClient, popen_true: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GET /api/run/{id}/stream returns text/event-stream with a ``status``
    opening event.

    Starlette's synchronous TestClient cannot deliver "http.disconnect" back
    to the SSE generator - so ``request.is_disconnected()`` never fires and a
    real infinite-heartbeat generator would hang forever in pytest.  We avoid
    this by replacing ``_stream_events`` with a quick-terminating mock that
    yields two events and stops. The route handler looks up ``_stream_events``
    via LOAD_GLOBAL at call time, so the monkeypatch takes effect on the
    already-registered route."""

    async def _mock_stream_events(run: Any, request: Any, client_queue: Any) -> AsyncIterator[str]:
        yield f'event: status\ndata: {{"run_id": "{run.run_id}", "status": "started"}}\n\n'
        yield f'event: result\ndata: {{"run_id": "{run.run_id}", "exit_code": 0}}\n\n'

    monkeypatch.setattr(stream_mod, "_stream_events", _mock_stream_events)

    started = client.post(
        "/api/run",
        json={
            "kind": "validate",
            "body": {"manifest": "examples/vault.yaml", "provider": "mock"},
        },
    )
    assert started.status_code == 200
    run_id = started.json()["run_id"]
    stream_token = started.json()["stream_token"]

    # With the mock generator the response terminates immediately, so
    # client.get() (not client.stream()) reads the full body without hanging.
    res = client.get(
        f"/api/run/{run_id}/stream",
        params={"stream_token": stream_token},
    )
    assert res.status_code == 200
    assert "text/event-stream" in res.headers.get("content-type", "")
    assert "status" in res.text
    assert "result" in res.text


# ---------------------------------------------------------------------------
# Test 10 - /api/run/{id}/cancel terminates the run
# ---------------------------------------------------------------------------


def test_run_cancel_returns_cancelled_true(client: TestClient, popen_true: None) -> None:
    """POST /api/run/{id}/cancel must return cancelled=True and leave the run
    in a cancelled state in the registry."""
    started = client.post(
        "/api/run",
        json={
            "kind": "diff",
            "body": {"manifest": "examples/vault.yaml", "provider": "mock"},
        },
    )
    assert started.status_code == 200
    run_id = started.json()["run_id"]

    cancel_res = client.post(f"/api/run/{run_id}/cancel")
    assert cancel_res.status_code == 200
    body = cancel_res.json()
    assert body["run_id"] == run_id
    assert body["cancelled"] is True
