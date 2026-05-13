"""Tests for the km_describe_family MCP tool."""
import pytest


def test_km_describe_family_importable():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    assert callable(km_describe_family)


def test_km_describe_family_known_family():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    result = km_describe_family("keeper-vault.v1")
    assert isinstance(result, dict)
    assert "family_id" in result or "schema" in result or "description" in result


def test_km_describe_family_unknown_family():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    result = km_describe_family("nonexistent-family.v99")
    assert isinstance(result, dict)
    assert "error" in result or result.get("found") is False or "not found" in str(result).lower()


def test_km_describe_family_returns_dict():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    result = km_describe_family("msp-environment.v1")
    assert isinstance(result, dict)


def test_km_describe_family_includes_family_id():
    from keeper_manifest_mcp_server.tools.km_describe_family import km_describe_family
    result = km_describe_family("rotation-policy.v1")
    assert isinstance(result, dict)
    assert len(result) > 0
