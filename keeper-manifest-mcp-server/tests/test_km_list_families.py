"""Tests for the km_list_families MCP tool."""
import pytest


def test_km_list_families_importable():
    from keeper_manifest_mcp_server.tools.km_list_families import km_list_families
    assert callable(km_list_families)


def test_km_list_families_returns_list():
    from keeper_manifest_mcp_server.tools.km_list_families import km_list_families
    result = km_list_families()
    assert isinstance(result, list)


def test_km_list_families_has_known_families():
    from keeper_manifest_mcp_server.tools.km_list_families import km_list_families
    families = km_list_families()
    assert "keeper-vault.v1" in families
    assert "msp-environment.v1" in families
    assert "rotation-policy.v1" in families


def test_km_list_families_nonempty():
    from keeper_manifest_mcp_server.tools.km_list_families import km_list_families
    result = km_list_families()
    assert len(result) >= 50


def test_km_list_families_returns_strings():
    from keeper_manifest_mcp_server.tools.km_list_families import km_list_families
    result = km_list_families()
    assert all(isinstance(f, str) for f in result)
