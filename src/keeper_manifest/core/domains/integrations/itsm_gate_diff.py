"""Desired-vs-live diff for ``itsm-approval-gate.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.integrations.models_itsm_gate import ItsmApprovalGateManifestV1

_SPEC = FamilyDiffSpec(
    live_keys=("gates",),
    live_unsupported_error=(
        "itsm-approval-gate.v1 live readback requires a Keeper-owned ServiceNow/Jira "
        "approval receipt API or supported bridge - pass live=None"
    ),
    default_manifest_name="itsm-approval-gate",
    collections=(CollectionDiffSpec(attr="gates", resource_type="itsm_gate"),),
)

compute_itsm_gate_diff = make_family_diff(
    _SPEC,
    ItsmApprovalGateManifestV1,
    name="compute_itsm_gate_diff",
    doc="Emit diff rows for every declared ITSM approval gate.",
    module=__name__,
)

__all__ = ["compute_itsm_gate_diff"]
