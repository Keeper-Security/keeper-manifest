"""MCP tool: km_list_families - list all 58 manifest families.

Read-only, static introspection. No tenant traffic and no Commander SDK imports.

Note: the ``lock:`` field is a family-agnostic envelope stripped by the
pre-loader before family validation, not a separate family entry in
``FAMILY_DESCRIPTORS`` / ``SCHEMA_RESOURCE_BY_FAMILY``.
"""

from __future__ import annotations


def km_list_families() -> list[str]:
    """Return a sorted list of all registered manifest family IDs.

    Reads ``FAMILY_DESCRIPTORS`` from ``keeper_manifest.core.capabilities``.
    No live tenant traffic. Returns all 58 families as strings.
    """
    from keeper_manifest.core.capabilities import FAMILY_DESCRIPTORS

    return sorted(FAMILY_DESCRIPTORS.keys())
