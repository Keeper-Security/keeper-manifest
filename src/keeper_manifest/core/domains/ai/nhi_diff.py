"""Desired-vs-live diff for ``nhi-agent.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.ai.models_nhi import NhiAgentManifest

_SPEC = FamilyDiffSpec(
    live_keys=("resources", "agents"),
    live_unsupported_error=(
        "nhi-agent.v1 live readback requires Commander NHI lifecycle/readback "
        "commands - pass live=None"
    ),
    default_manifest_name="nhi-agent",
    collections=(CollectionDiffSpec(attr="resources", resource_type="nhi_agent"),),
)

compute_nhi_diff = make_family_diff(
    _SPEC,
    NhiAgentManifest,
    name="compute_nhi_diff",
    doc="Emit diff rows for every declared NHI resource.",
    module=__name__,
)

__all__ = ["compute_nhi_diff"]
