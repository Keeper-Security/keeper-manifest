"""Desired-vs-live diff for ``cloud-jit.v1`` (offline)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.jit.models_cloud_jit import CloudJitManifestV1

_SPEC = FamilyDiffSpec(
    live_keys=("policies",),
    live_unsupported_error=(
        "cloud-jit.v1 live readback requires Vendor PAM cloud-JIT policy "
        "lifecycle APIs - pass live=None"
    ),
    collections=(CollectionDiffSpec(attr="policies", resource_type="cloud_jit_policy"),),
)

compute_cloud_jit_diff = make_family_diff(
    _SPEC,
    CloudJitManifestV1,
    name="compute_cloud_jit_diff",
    doc="Emit diff rows for every declared cloud JIT policy.",
    module=__name__,
)

__all__ = ["compute_cloud_jit_diff"]
