"""MCP tool: km_list_families — list all 51 manifest families.

Read-only, static introspection. No tenant traffic.

Note: the family count stays at **51** even after locked-manifests (Option A)
shipped — the ``lock:`` field is a family-agnostic envelope stripped by the
pre-loader before family validation, not a new family entry in
``SCHEMA_RESOURCE_BY_FAMILY``. See ``.internal/proposals/locked-manifests.md``.
"""
from __future__ import annotations


def km_list_families() -> list[str]:
    """Return a sorted list of all registered manifest family IDs.

    Reads SCHEMA_RESOURCE_BY_FAMILY from the keeper-manifest core schema
    registry. No live tenant traffic. Returns all 51 families as strings.
    """
    from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY

    return sorted(SCHEMA_RESOURCE_BY_FAMILY.keys())
