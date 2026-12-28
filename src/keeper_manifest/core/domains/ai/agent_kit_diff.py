"""Desired-vs-live diff for ``keeper-agent-kit.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.ai.models_agent_kit import AgentKitManifestV1

_SPEC = FamilyDiffSpec(
    live_keys=("policies",),
    live_unsupported_error=(
        "keeper-agent-kit.v1 live readback requires a product-owned Agent Kit "
        "governance API or supported CLI - pass live=None"
    ),
    collections=(
        CollectionDiffSpec(
            attr="policies",
            resource_type="agent_kit_policy",
            title_fn=lambda _item, _name, _idx, uid_ref: uid_ref,
        ),
    ),
)

compute_agent_kit_diff = make_family_diff(
    _SPEC,
    AgentKitManifestV1,
    name="compute_agent_kit_diff",
    doc="Emit diff rows for every declared Keeper Agent Kit resource.",
    module=__name__,
)

__all__ = ["compute_agent_kit_diff"]
