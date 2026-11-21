"""Desired-vs-live diff for ``agentic-skill-policy.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
    owned_artifact_orphan_changes,
)
from keeper_manifest.core.domains.ai.models_agentic_skill_policy import AgenticSkillPolicyManifest


def compute_agentic_skill_policy_diff(
    manifest: AgenticSkillPolicyManifest,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for skills and role policies."""
    live_index = extract_live_collection(
        live,
        ("skills", "role_policies"),
        "agentic-skill-policy.v1 live readback requires a Keeper skill-governance "
        "allowlist API - pass live=None",
    )

    name = manifest_name or "agentic-skill-policy"
    changes: list[Change] = []

    for skill in manifest.skills:
        payload = skill.model_dump(mode="python", exclude_none=True)
        uid_ref = str(skill.uid_ref)
        title = str(skill.name)
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="agentic_skill",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    for role in manifest.role_policies:
        payload = role.model_dump(mode="python", exclude_none=True)
        uid_ref = str(role.uid_ref)
        title = str(role.role_name)
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="agentic_skill_role_policy",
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


__all__ = ["compute_agentic_skill_policy_diff"]
