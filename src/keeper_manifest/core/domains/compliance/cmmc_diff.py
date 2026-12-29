"""Diff for ``cmmc-profile.v1`` mapping reports (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    compute_family_diff,
)
from keeper_manifest.core.diff import Change
from keeper_manifest.core.domains.compliance.models_cmmc import CmmcProfileManifestV1
from keeper_manifest.core.errors import CapabilityError


def _cmmc_payload(control: Any, manifest: Any) -> dict[str, Any]:
    payload = control.model_dump(mode="python", exclude_none=True)
    payload["evidence_output_dir"] = manifest.evidence_output_dir
    payload["target_level"] = str(manifest.target_level)
    if manifest.cage_code is not None:
        payload["cage_code"] = manifest.cage_code
    scope_payload = manifest.scope.model_dump(mode="python", exclude_none=True)
    if scope_payload.get("cui_systems") or len(scope_payload) > 1:
        payload["scope"] = scope_payload
    elif any(scope_payload.values()):
        payload["scope"] = scope_payload
    payload["mapping_report_only"] = bool(manifest.mapping_report_only)
    payload["mode"] = "mapping-report-only"
    return payload


_SPEC = FamilyDiffSpec(
    live_keys=("controls",),
    live_unsupported_error=(
        "cmmc-profile.v1 live readback requires a Keeper compliance-profile "
        "writer/readback API - pass live=None"
    ),
    default_manifest_name="cmmc-profile.v1",
    collections=(
        CollectionDiffSpec(
            attr="controls",
            resource_type="cmmc_mapping_report",
            uid_ref_fn=lambda ctrl, name, idx: str(
                getattr(ctrl, "practice_id", None)
                or getattr(ctrl, "uid_ref", None)
                or f"{name}.{idx}"
            ),
            title_fn=lambda ctrl, _name, _idx, uid_ref: str(
                getattr(ctrl, "practice_id", None) or uid_ref
            ),
            payload_fn=_cmmc_payload,
        ),
    ),
)


def compute_cmmc_diff(
    manifest: CmmcProfileManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Emit diff rows for every declared CMMC control resource."""
    if not manifest.mapping_report_only:
        raise CapabilityError(
            reason=(
                "cmmc-profile.v1 mapping_report_only=false is unsupported: "
                "Commander has no CMMC policy apply verb"
            ),
            next_action="set mapping_report_only: true on the cmmc-profile.v1 manifest",
        )
    return compute_family_diff(
        _SPEC, manifest, live, manifest_name=manifest_name, allow_delete=allow_delete
    )


__all__ = ["compute_cmmc_diff"]
