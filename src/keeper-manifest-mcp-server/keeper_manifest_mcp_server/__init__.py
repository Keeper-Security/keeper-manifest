"""Keeper Manifest MCP server package."""

from __future__ import annotations

from importlib import metadata


def _package_version() -> str:
    try:
        return metadata.version("keeper-manifest-mcp-server")
    except metadata.PackageNotFoundError:
        pass
    return "1.0.0-rc3"  # x-release-please-version


__version__ = _package_version()
