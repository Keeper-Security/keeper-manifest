"""Tests for the km_apply_dry MCP tool (dry-run only - never mutates)."""

import importlib
from types import SimpleNamespace


def test_km_apply_dry_importable():
    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    assert callable(km_apply_dry)


def test_km_apply_dry_returns_dict():
    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    result = km_apply_dry("/nonexistent/path.yaml")
    assert isinstance(result, dict)


def test_km_apply_dry_never_mutates():
    """km_apply_dry must always have dry_run=True hardcoded."""
    import inspect

    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    sig = inspect.signature(km_apply_dry)
    if "dry_run" in sig.parameters:
        assert sig.parameters["dry_run"].default is True


def test_km_apply_dry_result_has_applied_false():
    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    result = km_apply_dry("/nonexistent/path.yaml")
    if "applied" in result:
        assert result["applied"] is False


def test_km_apply_dry_no_live_calls_by_default():
    import inspect

    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    sig = inspect.signature(km_apply_dry)
    if "provider" in sig.parameters:
        assert sig.parameters["provider"].default == "mock"


def test_km_apply_dry_rejects_path_outside_workspace_root(monkeypatch, tmp_path):
    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.yaml"
    outside.write_text("schema: keeper-manifest.v1\n", encoding="utf-8")

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(workspace))

    result = km_apply_dry(str(outside), provider="mock")

    assert result["error"] == "path outside workspace root"
    assert result["manifest_path"] == "[redacted]"
    assert str(outside) not in str(result)


def test_km_apply_dry_rejects_non_manifest_suffix(monkeypatch, tmp_path):
    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    manifest = tmp_path / "manifest.txt"
    manifest.write_text("schema: keeper-manifest.v1\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))

    result = km_apply_dry(str(manifest), provider="mock")

    assert result["error"] == "unsupported manifest suffix"
    assert result["manifest_path"] == "[redacted]"
    assert str(manifest) not in str(result)


def test_km_apply_dry_rejects_live_provider_without_opt_in(monkeypatch, tmp_path):
    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("schema: keeper-manifest.v1\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", raising=False)

    result = km_apply_dry(str(manifest), provider="commander")

    assert result == {
        "error": "provider 'commander' not allowed; set KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS=1 to enable live providers",
        "redacted": True,
    }


def test_km_apply_dry_rejects_live_provider_with_falsey_opt_in(monkeypatch, tmp_path):
    from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("schema: keeper-manifest.v1\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", "0")

    result = km_apply_dry(str(manifest), provider="commander")

    assert result == {
        "error": "provider 'commander' not allowed; set KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS=1 to enable live providers",
        "redacted": True,
    }


def test_km_apply_dry_allows_mock_provider(monkeypatch, tmp_path):
    module = importlib.import_module("keeper_manifest_mcp_server.tools.km_apply_dry")

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("schema: keeper-manifest.v1\n", encoding="utf-8")
    captured: dict[str, list[str]] = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return SimpleNamespace(returncode=0, stdout="dry ok", stderr="")

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.delenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", raising=False)
    monkeypatch.setattr(module.subprocess, "run", fake_run)

    result = module.km_apply_dry(str(manifest), provider="mock")

    provider_index = captured["cmd"].index("--provider") + 1
    assert captured["cmd"][provider_index] == "mock"
    assert result["provider"] == "mock"
    assert result["manifest_filename"] == "manifest.yaml"
    assert "manifest_path" not in result


def test_km_apply_dry_allows_live_provider_with_opt_in(monkeypatch, tmp_path):
    module = importlib.import_module("keeper_manifest_mcp_server.tools.km_apply_dry")

    manifest = tmp_path / "manifest.yaml"
    manifest.write_text("schema: keeper-manifest.v1\n", encoding="utf-8")
    captured: dict[str, list[str]] = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return SimpleNamespace(returncode=0, stdout="dry ok", stderr="")

    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", "1")
    monkeypatch.setattr(module.subprocess, "run", fake_run)

    result = module.km_apply_dry(str(manifest), provider="commander")

    provider_index = captured["cmd"].index("--provider") + 1
    assert captured["cmd"][provider_index] == "commander"
    assert result["provider"] == "commander"


def test_mcp_sanitizes_subprocess_env_and_scrubs_manifest_secrets(monkeypatch, tmp_path):
    from keeper_manifest_mcp_server.providers_gate import _sanitized_subprocess_env

    km_validate = importlib.import_module("keeper_manifest_mcp_server.tools.km_validate")

    canary = "km-mcp-canary-secret-42"  # pragma: allowlist secret
    manifest = tmp_path / "secret.yaml"
    manifest.write_text(
        f"schema: keeper-vault.v1\nrecords:\n  - uid_ref: db\n    type: login\n    title: DB\n    password: {canary}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_SECRET", "mcp-secret")
    monkeypatch.setenv("KEEPER_MANIFEST_UNLOCK", "/tmp/unlock")
    monkeypatch.setenv("KEEPER_MANIFEST_PROVIDER", "commander")
    monkeypatch.setenv("KEEPER_PASSWORD", "keeper-pw")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")  # pragma: allowlist secret
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pw@host/db")  # pragma: allowlist secret
    monkeypatch.setenv("STRIPE_SECRET_KEY", "sk-stripe-test")  # pragma: allowlist secret
    monkeypatch.setenv("GITLAB_TOKEN", "glpat-test")  # pragma: allowlist secret
    monkeypatch.delenv("KEEPER_MANIFEST_MCP_ALLOW_LIVE_PROVIDERS", raising=False)

    env = _sanitized_subprocess_env()
    for blocked in (
        "KEEPER_MANIFEST_MCP_SECRET",
        "KEEPER_MANIFEST_UNLOCK",
        "KEEPER_MANIFEST_PROVIDER",
        "KEEPER_PASSWORD",
        "AWS_SECRET_ACCESS_KEY",
        "DATABASE_URL",
        "STRIPE_SECRET_KEY",
        "GITLAB_TOKEN",
    ):
        assert blocked not in env

    captured: dict[str, object] = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs.get("env")
        return SimpleNamespace(returncode=1, stdout=f"echoed {canary}", stderr=f"err {canary}")

    monkeypatch.setattr(km_validate.subprocess, "run", fake_run)
    res = km_validate.km_validate(str(manifest))
    assert "--provider" in captured["cmd"] and "mock" in captured["cmd"]
    assert isinstance(captured["env"], dict) and "KEEPER_PASSWORD" not in captured["env"]
    assert canary not in res["stdout"]
    assert canary not in res["stderr"]

    apply_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_apply_dry")
    monkeypatch.setattr(apply_mod.subprocess, "run", fake_run)
    apply_res = apply_mod.km_apply_dry(str(manifest), provider="mock")
    assert "--json" in captured["cmd"]
    assert canary not in apply_res["proposed_changes"]
    assert canary not in apply_res["stderr"]


def test_drain_pipes_windows_happy_quota_and_cancel():
    import asyncio
    import os
    import subprocess
    import sys
    import tempfile
    import threading
    import time

    import pytest
    from keeper_manifest.core.resource_limits import ResourceLimitError

    from keeper_manifest_mcp_server.providers_gate import (
        _decode_temp_output,
        _drain_pipes_windows,
        _terminate_and_reap_process_group,
    )

    session_kwargs = (
        {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
        if os.name == "nt"
        else {"start_new_session": True}
    )

    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdout.write('ok'); sys.stderr.write('warn')"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **session_kwargs,
        )
        try:
            _drain_pipes_windows(
                proc,
                out_f,
                err_f,
                deadline=time.monotonic() + 5.0,
                eff_timeout=5.0,
                eff_max_bytes=1024,
                eff_cancel=None,
            )
            proc.wait(timeout=5.0)
            assert _decode_temp_output(out_f, max_bytes=1024, label="stdout") == "ok"
            assert _decode_temp_output(err_f, max_bytes=1024, label="stderr") == "warn"
        finally:
            if proc.poll() is None:
                _terminate_and_reap_process_group(proc)

    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import sys, time; sys.stdout.write('x' * 4096); sys.stdout.flush(); time.sleep(2)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **session_kwargs,
        )
        try:
            started = time.monotonic()
            with pytest.raises(ResourceLimitError, match="stdout exceeded 128 bytes"):
                _drain_pipes_windows(
                    proc,
                    out_f,
                    err_f,
                    deadline=time.monotonic() + 5.0,
                    eff_timeout=5.0,
                    eff_max_bytes=128,
                    eff_cancel=None,
                )
            assert time.monotonic() - started < 1.0
        finally:
            if proc.poll() is None:
                _terminate_and_reap_process_group(proc)

    cancelled = threading.Event()
    cancelled.set()
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(2)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **session_kwargs,
        )
        try:
            with pytest.raises(asyncio.CancelledError):
                _drain_pipes_windows(
                    proc,
                    out_f,
                    err_f,
                    deadline=time.monotonic() + 5.0,
                    eff_timeout=5.0,
                    eff_max_bytes=1024,
                    eff_cancel=cancelled,
                )
        finally:
            if proc.poll() is None:
                _terminate_and_reap_process_group(proc)
