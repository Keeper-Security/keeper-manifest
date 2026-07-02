"""Manifest inspection tools."""

from __future__ import annotations

from typing import Any

from keeper_manifest_mcp_server.mock_provider import MockProvider
from keeper_manifest_mcp_server.safety import tool_response


def list_records(
    scope: str | None = None,
    kind: str | None = None,
    limit: int = 50,
    offset: int = 0,
    manifest_path: str | None = None,
) -> dict[str, Any]:
    """List manifest records without exposing secret values with token-budget aware pagination."""
    if limit < 1 or limit > 1000:
        limit = 50
    if offset < 0:
        offset = 0

    def _run() -> dict[str, Any]:
        all_records = MockProvider.from_path(manifest_path).list_records(scope=scope, kind=kind)
        sliced = all_records[offset : offset + limit]
        return {
            "records": sliced,
            "pagination": {
                "total_records": len(all_records),
                "limit": limit,
                "offset": offset,
                "has_more": len(all_records) > offset + limit,
            },
        }

    return tool_response(_run)


def inspect_record(record_uid: str, manifest_path: str | None = None) -> dict[str, Any]:
    """Inspect one manifest record with redacted fields."""
    return tool_response(lambda: MockProvider.from_path(manifest_path).inspect_record(record_uid))


def list_principals(
    kind: str | None = None, limit: int = 50, offset: int = 0, manifest_path: str | None = None
) -> dict[str, Any]:
    """List principals and grant counts with token-budget aware pagination."""
    if limit < 1 or limit > 1000:
        limit = 50
    if offset < 0:
        offset = 0

    def _run() -> dict[str, Any]:
        all_principals = MockProvider.from_path(manifest_path).list_principals(kind=kind)
        sliced = all_principals[offset : offset + limit]
        return {
            "principals": sliced,
            "pagination": {
                "total_principals": len(all_principals),
                "limit": limit,
                "offset": offset,
                "has_more": len(all_principals) > offset + limit,
            },
        }

    return tool_response(_run)
