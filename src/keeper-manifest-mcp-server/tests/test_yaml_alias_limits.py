"""MCP loaders reject expansive YAML before traversing alias graphs."""

from pathlib import Path

import pytest

from keeper_manifest_mcp_server.mock_provider import load_manifest
from keeper_manifest_mcp_server.tools.refusal_explain import _load_manifest


@pytest.mark.parametrize("loader", [load_manifest, _load_manifest])
def test_mcp_loader_rejects_cyclic_aliases_before_model_traversal(tmp_path: Path, monkeypatch, loader):
    manifest = tmp_path / "alias.yaml"
    manifest.write_text("records: &a [*a]\n")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    with pytest.raises(ValueError, match="cyclic|alias"):
        loader(str(manifest))


@pytest.mark.parametrize("loader", [load_manifest, _load_manifest])
def test_mcp_loader_preserves_benign_aliases(tmp_path: Path, monkeypatch, loader):
    manifest = tmp_path / "alias.yaml"
    manifest.write_text("x: &a [one, two]\ny: *a\n")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE_ROOT", str(tmp_path))
    result = loader(str(manifest))
    data = result[0] if isinstance(result, tuple) else result
    assert data["x"] == data["y"] == ["one", "two"]
