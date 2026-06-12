"""Desired-vs-live diff for ``device-approval.v1``.

Device approvals are one-shot actions: Commander marks a device as approved and
the approval cannot be "undone" through the same API. The diff therefore always
emits CREATE for declared entries when no live approval record exists, and NOOP
once a uid_ref has been applied (tracked via live state dict).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.models_device_approval import DeviceApprovalManifestV1

_RESOURCE_TYPE = "device_approval"


def compute_device_approval_diff(
    manifest: DeviceApprovalManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 — approvals cannot be "deleted"
) -> list[Change]:
    """Emit CREATE rows for pending device approval entries.

    When *live* is provided it should be a mapping of ``uid_ref`` to the
    approval outcome previously returned by Commander
    (``{"uid_ref": ..., "approved": True}``).  Entries that already appear in
    *live* with ``approved=True`` are emitted as NOOP.
    """
    name = manifest_name or manifest.name
    live_map: Mapping[str, Any] = live or {}
    changes: list[Change] = []

    for entry in manifest.approvals:
        payload = entry.model_dump(mode="python", exclude_none=True)
        live_row = live_map.get(entry.uid_ref)
        live_payload: Mapping[str, Any] | None = live_row if isinstance(live_row, Mapping) else None
        already_approved = live_payload is not None and live_payload.get("approved") is True
        if already_approved:
            changes.append(
                Change(
                    kind=ChangeKind.NOOP,
                    uid_ref=entry.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=entry.email,
                    before=dict(live_payload or {}),
                    after=payload,
                    reason="device already approved",
                    manifest_name=name,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=entry.uid_ref,
                    resource_type=_RESOURCE_TYPE,
                    title=entry.email,
                    before={},
                    after=payload,
                    manifest_name=name,
                )
            )

    return changes


__all__ = ["compute_device_approval_diff"]
