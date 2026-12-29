"""Desired-vs-live diff for ``ai-agent.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.ai.models_ai_agent import AiAgentManifest

_SPEC = FamilyDiffSpec(
    live_keys=("resources", "agents"),
    live_unsupported_error=(
        "ai-agent.v1 live readback requires Keeper/Commander AI Agent lifecycle "
        "writer/readback commands - pass live=None"
    ),
    default_manifest_name="ai-agent",
    collections=(CollectionDiffSpec(attr="resources", resource_type="ai_agent"),),
)

compute_ai_agent_diff = make_family_diff(
    _SPEC,
    AiAgentManifest,
    name="compute_ai_agent_diff",
    doc="Emit diff rows for every declared AI agent resource.",
    module=__name__,
)

__all__ = ["compute_ai_agent_diff"]
