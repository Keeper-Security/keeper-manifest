"""Desired-vs-live diff for ``ai-agent-trust-chain.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.compliance.models_trust_chain import TrustChainManifestV1

_SPEC = FamilyDiffSpec(
    live_keys=("rules",),
    live_unsupported_error=(
        "ai-agent-trust-chain.v1 live readback requires Keeper trust-chain/delegation "
        "lifecycle APIs - pass live=None"
    ),
    default_manifest_name="ai-agent-trust-chain",
    collections=(CollectionDiffSpec(attr="rules", resource_type="trust_chain_rule"),),
)

compute_trust_chain_diff = make_family_diff(
    _SPEC,
    TrustChainManifestV1,
    name="compute_trust_chain_diff",
    doc="Emit diff rows for every declared AI agent trust-chain rule.",
    module=__name__,
)

__all__ = ["compute_trust_chain_diff"]
