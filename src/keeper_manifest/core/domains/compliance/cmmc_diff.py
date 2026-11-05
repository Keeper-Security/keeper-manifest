"""Diff for ``cmmc-profile.v1`` mapping reports (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.compliance.models_cmmc import CmmcProfileManifestV1


def compute_cmmc_diff(
    manifest: CmmcProfileManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared CMMC control resource."""
    live_index = extract_live_collection(
        live,
        ("controls",),
        "cmmc-profile.v1 live readback requires a Keeper compliance-profile "
        "writer/readback API - pass live=None",
    )

    name = manifest_name or "cmmc-profile.v1"
    changes: list[Change] = []

    for idx, control in enumerate(manifest.controls):
        payload = control.model_dump(mode="python", exclude_none=True)
        practice_id = getattr(control, "practice_id", None)
        uid_ref = str(practice_id or getattr(control, "uid_ref", None) or f"{name}.{idx}")
        payload["evidence_output_dir"] = manifest.evidence_output_dir
        payload["mode"] = "mapping-report-only"
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="cmmc_mapping_report",
                title=str(practice_id) if practice_id else uid_ref,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
            ),
        )

    return changes


__all__ = ["compute_cmmc_diff"]
