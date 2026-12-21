"""Manifest inspection tools."""

from __future__ import annotations

from typing import Any

from keeper_manifest_mcp_server.mock_provider import MockProvider
from keeper_manifest_mcp_server.providers_gate import validate_mcp_int, validate_mcp_string
from keeper_manifest_mcp_server.safety import tool_response


def list_records(
    scope: str | None = None,
    kind: str | None = None,
    limit: int = 50,
    offset: int = 0,
    manifest_path: str | None = None,
) -> dict[str, Any]:
    """List manifest records without exposing secret values (limit clamped 1-500)."""

    def _run() -> dict[str, Any]:
        checked_scope = validate_mcp_string(scope, field="scope", allow_none=True)
        checked_kind = validate_mcp_string(kind, field="kind", allow_none=True)
        checked_limit = validate_mcp_int(limit, field="limit")
        checked_offset = validate_mcp_int(offset, field="offset")
        clamped_limit = max(1, min(checked_limit, 500))
        clamped_offset = max(0, checked_offset)
        all_records = MockProvider.from_path(manifest_path).list_records(scope=checked_scope, kind=checked_kind)
        sliced = all_records[clamped_offset : clamped_offset + clamped_limit]
        return {
            "records": sliced,
            "pagination": {
                "total_records": len(all_records),
                "limit": clamped_limit,
                "offset": clamped_offset,
                "has_more": len(all_records) > clamped_offset + clamped_limit,
            },
        }

    return tool_response(_run)


def inspect_record(record_uid: str, manifest_path: str | None = None) -> dict[str, Any]:
    """Inspect one manifest record with redacted fields."""

    def _run() -> dict[str, Any]:
        checked_uid = validate_mcp_string(record_uid, field="record_uid")
        assert checked_uid is not None
        return MockProvider.from_path(manifest_path).inspect_record(checked_uid)

    return tool_response(_run)


def list_principals(
    kind: str | None = None,
    limit: int = 50,
    offset: int = 0,
    manifest_path: str | None = None,
    scope: str | None = None,
) -> dict[str, Any]:
    """List principals and grant counts (limit clamped 1-500)."""

    def _run() -> dict[str, Any]:
        checked_scope = validate_mcp_string(scope, field="scope", allow_none=True)
        if checked_scope is not None:
            raise ValueError("scope filtering is not supported for list_principals")
        checked_kind = validate_mcp_string(kind, field="kind", allow_none=True)
        checked_limit = validate_mcp_int(limit, field="limit")
        checked_offset = validate_mcp_int(offset, field="offset")
        clamped_limit = max(1, min(checked_limit, 500))
        clamped_offset = max(0, checked_offset)
        all_principals = MockProvider.from_path(manifest_path).list_principals(kind=checked_kind)
        sliced = all_principals[clamped_offset : clamped_offset + clamped_limit]
        return {
            "principals": sliced,
            "pagination": {
                "total_principals": len(all_principals),
                "limit": clamped_limit,
                "offset": clamped_offset,
                "has_more": len(all_principals) > clamped_offset + clamped_limit,
            },
        }

    return tool_response(_run)
