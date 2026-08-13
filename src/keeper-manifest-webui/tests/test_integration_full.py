"""Full integration tests: webui → keeper-manifest CLI → mock provider.

These tests use real ``subprocess.run`` calls against the actual
``keeper-manifest`` CLI (no mocking). They are skipped automatically if
``keeper-manifest`` is not importable in the current environment.

Run explicitly with::

    pytest -m integration keeper-manifest-webui/tests/test_integration_full.py -v

or as part of a CI job that has ``keeper-manifest`` installed:

    pytest -m integration -v --tb=short

The ``@pytest.mark.integration`` decoration keeps them out of the normal
``pytest`` run so the dev loop stays fast.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("fastapi.testclient")

from fastapi.testclient import TestClient  # noqa: E402

from keeper_manifest_webui import server as srv  # noqa: E402
from keeper_manifest_webui import stream as stream_mod  # noqa: E402

# ---------------------------------------------------------------------------
# Skip guard - entire module is skipped if keeper-manifest is not importable.
# ---------------------------------------------------------------------------

pytestmark = pytest.mark.integration


def _keeper_manifest_available() -> bool:
    """Return True if ``keeper-manifest`` CLI is runnable in this Python env."""
    result = subprocess.run(
        [sys.executable, "-m", "keeper_manifest", "--version"],
        capture_output=True,
        timeout=15,
        check=False,
    )
    return result.returncode == 0


_KM_AVAILABLE = _keeper_manifest_available()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_semaphore() -> None:
    stream_mod._reset_run_semaphore_for_tests()
    yield
    stream_mod._reset_run_semaphore_for_tests()


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Temp workspace with a minimal pam-environment manifest."""
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_CORS_ORIGINS", raising=False)
    examples = tmp_path / "examples"
    examples.mkdir()
    # Minimal pam-environment manifest - enough for mock-provider plan.
    (examples / "vault.yaml").write_text(
        "schema: pam-environment.v1\nversion: '1'\nname: integration-test-env\ngateways: []\n",
        encoding="utf-8",
    )
    return tmp_path


@pytest.fixture
def client(workspace: Path) -> TestClient:
    srv.reset_app_cache()
    return TestClient(srv.create_app(), base_url="http://localhost")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _skip_if_no_km() -> None:
    if not _KM_AVAILABLE:
        pytest.skip("keeper-manifest not available in test environment")


# ---------------------------------------------------------------------------
# Integration tests
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_webui_plan_via_mock_provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /api/plan with a minimal vault manifest against the mock provider.

    Uses a real ``keeper-manifest plan`` subprocess call (no mocking). The mock
    provider does not require Keeper Commander credentials, so this test runs in
    any environment where ``keeper-manifest`` is installed.
    """
    _skip_if_no_km()

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)

    examples = tmp_path / "examples"
    examples.mkdir()
    manifest_path = examples / "vault.yaml"
    manifest_path.write_text(
        "schema: pam-environment.v1\nversion: '1'\nname: integration-test-env\ngateways: []\n",
        encoding="utf-8",
    )

    srv.reset_app_cache()
    c = TestClient(srv.create_app(), base_url="http://localhost")

    res = c.post(
        "/api/plan",
        json={"manifest": "examples/vault.yaml", "provider": "mock"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert "exit_code" in body, f"unexpected response: {body}"
    # exit_code 0 = no changes (NOOP), 2 = changes pending.
    # Both are success outcomes; anything else is a real error.
    assert body["exit_code"] in (0, 2), (
        f"unexpected exit code {body['exit_code']}: stderr={body.get('stderr', '')}"
    )
    assert "command" in body
    assert any("plan" in str(arg) for arg in body["command"])


@pytest.mark.integration
def test_webui_validate_via_mock_provider(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /api/validate returns a structured CommandResult with exit_code 0
    for a well-formed manifest against the mock provider."""
    _skip_if_no_km()

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)

    examples = tmp_path / "examples"
    examples.mkdir()
    (examples / "vault.yaml").write_text(
        "schema: pam-environment.v1\nversion: '1'\nname: integration-validate\ngateways: []\n",
        encoding="utf-8",
    )

    srv.reset_app_cache()
    c = TestClient(srv.create_app(), base_url="http://localhost")

    res = c.post(
        "/api/validate",
        json={"manifest": "examples/vault.yaml", "provider": "mock"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["exit_code"] == 0, f"validate failed: {body.get('stderr', '')}"
    assert "command" in body
    assert any("validate" in str(arg) for arg in body["command"])


@pytest.mark.integration
def test_webui_apply_dry_run_via_mock_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POST /api/apply with dry_run=True (no ack) runs the CLI in dry-run
    mode and returns exit_code 0 or 2 (no real mutation)."""
    _skip_if_no_km()

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)

    examples = tmp_path / "examples"
    examples.mkdir()
    (examples / "vault.yaml").write_text(
        "schema: pam-environment.v1\nversion: '1'\nname: integration-apply\ngateways: []\n",
        encoding="utf-8",
    )

    srv.reset_app_cache()
    c = TestClient(srv.create_app(), base_url="http://localhost")

    res = c.post(
        "/api/apply",
        json={
            "manifest": "examples/vault.yaml",
            "provider": "mock",
            "dry_run": True,
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    # --dry-run must appear in the command; --auto-approve must not.
    assert "--dry-run" in body["command"], f"expected --dry-run in {body['command']}"
    assert "--auto-approve" not in body["command"], (
        f"--auto-approve must not appear in a dry-run: {body['command']}"
    )
    assert body["exit_code"] in (0, 2), f"unexpected exit code {body['exit_code']}"


@pytest.mark.integration
def test_webui_bearer_token_gates_real_cli_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When KEEPER_MANIFEST_WEBUI_TOKEN is set, /api/plan rejects unauthenticated
    requests even when keeper-manifest is available.  The Bearer auth gate must
    be enforced before the CLI subprocess is ever spawned."""
    _skip_if_no_km()

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_TOKEN", "integration-real-secret")

    examples = tmp_path / "examples"
    examples.mkdir()
    (examples / "vault.yaml").write_text(
        "schema: pam-environment.v1\nversion: '1'\nname: t\ngateways: []\n",
        encoding="utf-8",
    )

    srv.reset_app_cache()
    c = TestClient(srv.create_app(), base_url="http://localhost")

    # No bearer → 401 (no CLI subprocess is spawned).
    no_auth = c.post(
        "/api/plan",
        json={"manifest": "examples/vault.yaml", "provider": "mock"},
    )
    assert no_auth.status_code == 401

    # Correct bearer → CLI runs → 200.
    authed = c.post(
        "/api/plan",
        json={"manifest": "examples/vault.yaml", "provider": "mock"},
        headers={"Authorization": "Bearer integration-real-secret"},
    )
    assert authed.status_code == 200
    assert authed.json()["exit_code"] in (0, 2)


@pytest.mark.integration
def test_webui_manifests_workspace_root_real_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GET /api/manifests with real files in a temp workspace returns those
    files grouped by family and filtered to yaml/json only."""
    _skip_if_no_km()

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_WORKSPACE", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)

    examples = tmp_path / "examples"
    examples.mkdir()
    (examples / "pam").mkdir()
    (examples / "pam" / "env.yaml").write_text("schema: pam-environment.v1\n")
    (examples / "vault").mkdir()
    (examples / "vault" / "policy.yaml").write_text("schema: keeper-policy.v1\n")
    (examples / "README.txt").write_text("should be filtered out")

    srv.reset_app_cache()
    c = TestClient(srv.create_app(), base_url="http://localhost")

    res = c.get("/api/manifests?root=examples")
    assert res.status_code == 200

    files = res.json()["files"]
    paths = {f["path"] for f in files}
    assert "examples/pam/env.yaml" in paths
    assert "examples/vault/policy.yaml" in paths
    assert not any("README.txt" in p for p in paths)

    families = {f["family"] for f in files}
    assert "pam-environment.v1" in families
    assert "keeper-policy.v1" in families


# ---------------------------------------------------------------------------
# Running the integration suite stand-alone
# ---------------------------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        pytest.main(
            [
                __file__,
                "-v",
                "-m",
                "integration",
                "--tb=short",
            ]
        )
    )
