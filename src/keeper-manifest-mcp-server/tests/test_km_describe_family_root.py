"""Regression: km_describe_family must resolve monorepo root (G-001)."""

from __future__ import annotations

import importlib


def _km_describe_module():
    """Load the submodule; `keeper_manifest_mcp_server.tools` re-exports the same name."""
    return importlib.import_module("keeper_manifest_mcp_server.tools.km_describe_family")


def test_repo_root_contains_keeper_manifest_package() -> None:
    """`_REPO_ROOT` must be the keeper-manifest repo root (has `src/keeper_manifest/`)."""
    km_describe_mod = _km_describe_module()
    assert (km_describe_mod._REPO_ROOT / "src" / "keeper_manifest").is_dir()


def test_km_describe_family_example_path_known_family() -> None:
    """When examples mention the family, MCP must surface a non-null example_path."""
    km_describe_family = _km_describe_module().km_describe_family

    result = km_describe_family("keeper-vault.v1")
    assert result.get("found") is True
    assert result.get("example_path"), "example_path should not be null when examples/ exists"


def test_km30_root_describe_family_matches_core_capabilities_without_sdk_imports() -> None:
    """KM-30: km_describe_family and km_list_families derive from core.capabilities + core.schema only."""
    import inspect

    from keeper_manifest.core.capabilities import FAMILY_DESCRIPTORS

    desc_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_describe_family")
    list_mod = importlib.import_module("keeper_manifest_mcp_server.tools.km_list_families")

    for mod in (desc_mod, list_mod):
        src = inspect.getsource(mod)
        assert "keepercommander" not in src
        assert "commander_version" not in src

    families = list_mod.km_list_families()
    assert families == sorted(FAMILY_DESCRIPTORS)
    assert len(families) == 58
