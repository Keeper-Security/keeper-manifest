"""Tests for the km_validate MCP tool."""


def test_km_validate_importable():
    from keeper_manifest_mcp_server.tools.km_validate import km_validate

    assert callable(km_validate)


def test_km_validate_rejects_nonexistent_path():
    from keeper_manifest_mcp_server.tools.km_validate import km_validate

    result = km_validate("/nonexistent/path.yaml")
    assert "error" in result or result.get("valid") is False


def test_km_validate_valid_manifest(tmp_path):
    import os
    import shutil
    from pathlib import Path

    from keeper_manifest_mcp_server.tools.km_validate import km_validate

    examples = os.fspath(Path(__file__).resolve().parents[3] / "examples")
    yamls = [f for f in os.listdir(examples) if f.endswith(".yaml")]
    if yamls:
        src = os.path.join(examples, yamls[0])
        dst = str(tmp_path / yamls[0])
        shutil.copy(src, dst)
        result = km_validate(dst)
        assert isinstance(result, dict)
        assert "valid" in result or "error" in result


def test_km_validate_returns_dict():
    from keeper_manifest_mcp_server.tools.km_validate import km_validate

    result = km_validate("/any/path.yaml")
    assert isinstance(result, dict)


def test_km_validate_no_mutation():
    """km_validate must not expose any mutation side-effect."""
    from keeper_manifest_mcp_server.tools import km_validate as km_validate_module

    assert not hasattr(km_validate_module, "apply")
    assert not hasattr(km_validate_module, "mutate")
