"""Desired-vs-live diff for ``mcp-secrets-binding.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.integrations.models_mcp import McpSecretsBindingManifestV1


def compute_mcp_diff(
    manifest: McpSecretsBindingManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared MCP server binding."""
    live_index = extract_live_collection(
        live,
        ("servers",),
        "mcp-secrets-binding.v1 live readback requires Keeper MCP credential-binding "
        "policy APIs - pass live=None",
    )

    name = manifest_name or "mcp-secrets-binding"
    changes: list[Change] = []

    for idx, server in enumerate(manifest.servers):
        payload = server.model_dump(mode="python", exclude_none=True)
        uid_ref = str(getattr(server, "uid_ref", None) or f"{name}.servers.{idx}")
        title = str(
            getattr(server, "server_name", None) or getattr(server, "name", None) or uid_ref,
        )
        server_id = str(getattr(server, "mcp_server_id", "") or "")
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="mcp_server_binding",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
                match_keys=(server_id,) if server_id else (),
            ),
        )

    return changes


__all__ = ["compute_mcp_diff"]
