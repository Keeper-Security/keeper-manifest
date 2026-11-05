"""Desired-vs-live diff for ``cloud-jit.v1`` (offline)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.jit.models_cloud_jit import CloudJitManifestV1


def compute_cloud_jit_diff(
    manifest: CloudJitManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared cloud JIT policy."""
    live_index = extract_live_collection(
        live,
        ("policies",),
        "cloud-jit.v1 live readback requires Vendor PAM cloud-JIT policy "
        "lifecycle APIs - pass live=None",
    )

    name = manifest_name or manifest.name
    changes: list[Change] = []

    for idx, policy in enumerate(manifest.policies):
        payload = policy.model_dump(mode="python", exclude_none=True)
        uid_ref_value = getattr(policy, "uid_ref", None)
        uid_ref = str(uid_ref_value) if uid_ref_value is not None else f"{name}.policies.{idx}"
        title_value = getattr(policy, "name", None)
        title = str(title_value) if title_value is not None else uid_ref
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="cloud_jit_policy",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    return changes


__all__ = ["compute_cloud_jit_diff"]
