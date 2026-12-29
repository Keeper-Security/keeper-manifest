"""Desired-vs-live diff for ``mcp-server-allowlist.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.integrations.models_mcp_allowlist import McpAllowlistManifest

_SPEC = FamilyDiffSpec(
    live_keys=("servers",),
    live_unsupported_error=(
        "mcp-server-allowlist.v1 live readback requires a Keeper MCP server "
        "registry/allowlist governance API - pass live=None"
    ),
    default_manifest_name="mcp-server-allowlist",
    include_orphans=True,
    collections=(CollectionDiffSpec(attr="servers", resource_type="mcp_server_allowlist"),),
)

compute_mcp_allowlist_diff = make_family_diff(
    _SPEC,
    McpAllowlistManifest,
    name="compute_mcp_allowlist_diff",
    doc="Emit diff rows for MCP server allowlist entries.",
    module=__name__,
)

__all__ = ["compute_mcp_allowlist_diff"]
