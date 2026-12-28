"""Desired-vs-live diff for ``slack-approval-gate.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.integrations.models_slack_gate import SlackApprovalGateManifestV1

_SPEC = FamilyDiffSpec(
    live_keys=("gates",),
    live_unsupported_error=(
        "slack-approval-gate.v1 live readback requires a Keeper-owned Slack "
        "approval receipt API or supported bridge - pass live=None"
    ),
    default_manifest_name="slack-approval-gate",
    collections=(CollectionDiffSpec(attr="gates", resource_type="slack_gate"),),
)

compute_slack_gate_diff = make_family_diff(
    _SPEC,
    SlackApprovalGateManifestV1,
    name="compute_slack_gate_diff",
    doc="Emit diff rows for every declared Slack approval gate.",
    module=__name__,
)

__all__ = ["compute_slack_gate_diff"]
