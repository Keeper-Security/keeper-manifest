"""Desired-vs-live diff for ``pqc-policy.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.compliance.models_pqc import PqcPolicyManifestV1


def compute_pqc_diff(
    manifest: PqcPolicyManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared PQC requirement resource."""
    live_index = extract_live_collection(
        live,
        ("requirements",),
        "pqc-policy.v1 live readback requires a Commander tenant PQC policy "
        "writer/readback command - pass live=None",
    )

    name = manifest_name or "pqc-policy.v1"
    changes: list[Change] = []

    for idx, requirement in enumerate(manifest.requirements):
        payload = requirement.model_dump(mode="python", exclude_none=True)
        uid_ref = getattr(requirement, "uid_ref", None) or f"{name}.{idx}"
        resource_type = getattr(requirement, "resource_type", None)
        title = str(resource_type) if resource_type else f"{name}.req.{idx}"
        changes.append(
            classify_live_item_change(
                uid_ref=str(uid_ref),
                resource_type="pqc_requirement",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    return changes


__all__ = ["compute_pqc_diff"]
