"""Desired-vs-live diff for ``pqc-policy.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.compliance.models_pqc import PqcPolicyManifestV1

_SPEC = FamilyDiffSpec(
    live_keys=("requirements",),
    live_unsupported_error=(
        "pqc-policy.v1 live readback requires a Commander tenant PQC policy "
        "writer/readback command - pass live=None"
    ),
    default_manifest_name="pqc-policy.v1",
    collections=(
        CollectionDiffSpec(
            attr="requirements",
            resource_type="pqc_requirement",
            uid_ref_fn=lambda req, name, idx: str(getattr(req, "uid_ref", None) or f"{name}.{idx}"),
            title_fn=lambda req, name, idx, _uid: str(
                getattr(req, "resource_type", None) or f"{name}.req.{idx}"
            ),
        ),
    ),
)

compute_pqc_diff = make_family_diff(
    _SPEC,
    PqcPolicyManifestV1,
    name="compute_pqc_diff",
    doc="Emit diff rows for every declared PQC requirement resource.",
    module=__name__,
)

__all__ = ["compute_pqc_diff"]
