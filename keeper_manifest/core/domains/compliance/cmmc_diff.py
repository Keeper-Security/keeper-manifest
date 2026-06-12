"""Diff for ``cmmc-profile.v1`` mapping reports (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.compliance.models_cmmc import CmmcProfileManifestV1


def compute_cmmc_diff(
    manifest: CmmcProfileManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit CREATE rows for every declared CMMC control resource."""
    if live:
        raise NotImplementedError(
            "cmmc-profile.v1 live readback requires a Keeper compliance-profile "
            "writer/readback API - pass live=None",
        )

    name = manifest_name or "cmmc-profile.v1"
    changes: list[Change] = []

    for idx, control in enumerate(manifest.controls):
        payload = control.model_dump(mode="python", exclude_none=True)
        practice_id = getattr(control, "practice_id", None)
        uid_ref = practice_id or getattr(control, "uid_ref", None) or f"{name}.{idx}"
        payload["evidence_output_dir"] = manifest.evidence_output_dir
        payload["mode"] = "mapping-report-only"
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=str(uid_ref),
                resource_type="cmmc_mapping_report",
                title=str(practice_id) if practice_id else str(uid_ref),
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    return changes


__all__ = ["compute_cmmc_diff"]
