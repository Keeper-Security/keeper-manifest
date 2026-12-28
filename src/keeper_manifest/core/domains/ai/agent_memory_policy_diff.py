"""Desired-vs-live diff for ``agent-memory-policy.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.ai.models_agent_memory_policy import AgentMemoryPolicyManifest

_SPEC = FamilyDiffSpec(
    live_keys=("policies",),
    live_unsupported_error=(
        "agent-memory-policy.v1 live readback requires a Keeper memory-governance "
        "enforcement API - pass live=None"
    ),
    default_manifest_name="agent-memory-policy",
    collections=(CollectionDiffSpec(attr="policies", resource_type="agent_memory_policy"),),
)

compute_agent_memory_policy_diff = make_family_diff(
    _SPEC,
    AgentMemoryPolicyManifest,
    name="compute_agent_memory_policy_diff",
    doc="Emit diff rows for memory policy entries.",
    module=__name__,
)

__all__ = ["compute_agent_memory_policy_diff"]
