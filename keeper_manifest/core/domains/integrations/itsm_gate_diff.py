"""Desired-vs-live diff for ``itsm-approval-gate.v1`` (offline; no tenant readback)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.integrations.models_itsm_gate import ItsmApprovalGateManifestV1


def compute_itsm_gate_diff(
    manifest: ItsmApprovalGateManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit CREATE rows for every declared ITSM approval gate."""
    if live:
        raise NotImplementedError(
            "itsm-approval-gate.v1 live readback requires a Keeper-owned ServiceNow/Jira "
            "approval receipt API or supported bridge - pass live=None",
        )

    name = manifest_name or "itsm-approval-gate"
    changes: list[Change] = []

    for idx, gate in enumerate(manifest.gates):
        payload = gate.model_dump(mode="python", exclude_none=True)
        uid_ref = str(getattr(gate, "uid_ref", None) or f"{name}.gates.{idx}")
        title = str(getattr(gate, "name", None) or uid_ref)
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=uid_ref,
                resource_type="itsm_gate",
                title=title,
                before={},
                after=payload,
                manifest_name=name,
            ),
        )

    return changes


__all__ = ["compute_itsm_gate_diff"]
