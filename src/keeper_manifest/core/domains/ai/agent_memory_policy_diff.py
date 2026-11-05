"""Desired-vs-live diff for ``agent-memory-policy.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.ai.models_agent_memory_policy import AgentMemoryPolicyManifest


def compute_agent_memory_policy_diff(
    manifest: AgentMemoryPolicyManifest,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for memory policy entries."""
    live_index = extract_live_collection(
        live,
        ("policies",),
        "agent-memory-policy.v1 live readback requires a Keeper memory-governance "
        "enforcement API - pass live=None",
    )

    name = manifest_name or "agent-memory-policy"
    changes: list[Change] = []

    for policy in manifest.policies:
        payload = policy.model_dump(mode="python", exclude_none=True)
        uid_ref = str(policy.uid_ref)
        title = str(policy.name)
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="agent_memory_policy",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    return changes


__all__ = ["compute_agent_memory_policy_diff"]
