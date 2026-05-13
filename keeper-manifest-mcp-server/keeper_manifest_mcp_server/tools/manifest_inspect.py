"""Manifest inspection tools."""

from __future__ import annotations

from typing import Any

from keeper_manifest_mcp_server.mock_provider import MockProvider
from keeper_manifest_mcp_server.safety import tool_response


def list_records(scope: str | None = None, kind: str | None = None) -> dict[str, Any]:
    """List manifest records without exposing secret values."""
    return tool_response(lambda: {"records": MockProvider.from_path().list_records(scope=scope, kind=kind)})


def inspect_record(record_uid: str) -> dict[str, Any]:
    """Inspect one manifest record with redacted fields."""
    return tool_response(lambda: MockProvider.from_path().inspect_record(record_uid))


def list_principals(kind: str | None = None) -> dict[str, Any]:
    """List principals and grant counts."""
    return tool_response(lambda: {"principals": MockProvider.from_path().list_principals(kind=kind)})
