"""Blast-radius graph tools."""

from __future__ import annotations

from typing import Any

from keeper_manifest_mcp_server.mock_provider import MockProvider
from keeper_manifest_mcp_server.safety import tool_response


def blast_radius(record_uid: str, manifest_path: str | None = None) -> dict[str, Any]:
    """Return principals and nearby records affected by a record."""
    return tool_response(lambda: MockProvider.from_path(manifest_path).blast_radius(record_uid))
