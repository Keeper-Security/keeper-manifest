"""Blast-radius graph tools."""

from __future__ import annotations

from typing import Any

from keeper_manifest_mcp_server.mock_provider import MockProvider
from keeper_manifest_mcp_server.providers_gate import validate_mcp_string
from keeper_manifest_mcp_server.redact import scrub_value_with_secrets
from keeper_manifest_mcp_server.safety import tool_response


def blast_radius(record_uid: str, manifest_path: str | None = None) -> dict[str, Any]:
    """Return principals and nearby records affected by a record."""

    def _run() -> dict[str, Any]:
        checked_uid = validate_mcp_string(record_uid, field="record_uid")
        assert checked_uid is not None
        provider = MockProvider.from_path(manifest_path)
        result: dict[str, Any] = scrub_value_with_secrets(
            provider.blast_radius(checked_uid),
            provider.manifest_secrets,
        )
        return result

    return tool_response(_run)
