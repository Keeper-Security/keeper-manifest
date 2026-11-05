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
