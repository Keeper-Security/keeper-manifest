"""Desired-vs-live diff for ``pipeline-ephemeral-environment.v1`` (offline)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.pam.models_pipeline_env import PipelineEphemeralManifestV1

_SPEC = FamilyDiffSpec(
    live_keys=("environments",),
    live_unsupported_error=(
        "pipeline-ephemeral-environment.v1 live readback requires a Keeper/Commander "
        "pipeline-environment lifecycle API - pass live=None"
    ),
    collections=(CollectionDiffSpec(attr="environments", resource_type="pipeline_ephemeral_env"),),
)

compute_pipeline_env_diff = make_family_diff(
    _SPEC,
    PipelineEphemeralManifestV1,
    name="compute_pipeline_env_diff",
    doc="Emit diff rows for every declared pipeline ephemeral environment.",
    module=__name__,
)

__all__ = ["compute_pipeline_env_diff"]
