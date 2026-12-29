"""Desired-vs-live diff for ``agentic-skill-policy.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.ai.models_agentic_skill_policy import AgenticSkillPolicyManifest

_SPEC = FamilyDiffSpec(
    live_keys=("skills", "role_policies"),
    live_unsupported_error=(
        "agentic-skill-policy.v1 live readback requires a Keeper skill-governance "
        "allowlist API - pass live=None"
    ),
    default_manifest_name="agentic-skill-policy",
    include_orphans=True,
    collections=(
        CollectionDiffSpec(attr="skills", resource_type="agentic_skill"),
        CollectionDiffSpec(
            attr="role_policies",
            resource_type="agentic_skill_role_policy",
            title_fn=lambda item, _name, _idx, _uid_ref: str(item.role_name),
        ),
    ),
)

compute_agentic_skill_policy_diff = make_family_diff(
    _SPEC,
    AgenticSkillPolicyManifest,
    name="compute_agentic_skill_policy_diff",
    doc="Emit diff rows for skills and role policies.",
    module=__name__,
)

__all__ = ["compute_agentic_skill_policy_diff"]
