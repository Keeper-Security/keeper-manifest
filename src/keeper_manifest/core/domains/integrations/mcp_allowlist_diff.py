"""Desired-vs-live diff for ``mcp-server-allowlist.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
    owned_artifact_orphan_changes,
)
from keeper_manifest.core.domains.integrations.models_mcp_allowlist import McpAllowlistManifest


def compute_mcp_allowlist_diff(
    manifest: McpAllowlistManifest,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for MCP server allowlist entries."""
    live_index = extract_live_collection(
        live,
        ("servers",),
        "mcp-server-allowlist.v1 live readback requires a Keeper MCP server "
        "registry/allowlist governance API - pass live=None",
    )

    name = manifest_name or "mcp-server-allowlist"
    changes: list[Change] = []

    for server in manifest.servers:
        payload = server.model_dump(mode="python", exclude_none=True)
        uid_ref = str(server.uid_ref)
        title = str(server.name)
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="mcp_server_allowlist",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    changes.extend(
        owned_artifact_orphan_changes(
            changes, live_index, manifest_name=name, allow_delete=allow_delete
        )
    )
    return changes


__all__ = ["compute_mcp_allowlist_diff"]
