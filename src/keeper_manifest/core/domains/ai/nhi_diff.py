"""Desired-vs-live diff for ``nhi-agent.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.ai.models_nhi import NhiAgentManifest


def compute_nhi_diff(
    manifest: NhiAgentManifest,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared NHI resource."""
    live_index = extract_live_collection(
        live,
        ("resources", "agents"),
        "nhi-agent.v1 live readback requires Commander NHI lifecycle/readback "
        "commands - pass live=None",
    )

    name = manifest_name or "nhi-agent"
    changes: list[Change] = []
    for resource in manifest.resources:
        payload = resource.model_dump(mode="python", exclude_none=True)
        changes.append(
            classify_live_item_change(
                uid_ref=resource.uid_ref,
                resource_type="nhi_agent",
                title=str(resource.name),
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )
    return changes


__all__ = ["compute_nhi_diff"]
