"""Desired-vs-live diff for ``cspm-remediation.v1`` (wired to Commander ``pam cnapp``)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    classify_live_item_change,
    extract_live_collection,
)
from keeper_manifest.core.domains.compliance.models_cspm import CspmRemediationManifestV1


def compute_cspm_diff(
    manifest: CspmRemediationManifestV1,
    live: Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,  # noqa: ARG004 - reserved when live snapshots exist
) -> list[Change]:
    """Emit diff rows for every declared CSPM / CNAPP remediation resource."""
    live_index = extract_live_collection(
        live,
        ("cnapp", "cnapp_queue", "webhook", "policies"),
        "cspm-remediation.v1 live readback requires Keeper CSPM remediation "
        "writer/readback APIs - pass live=None",
    )

    name = manifest_name or manifest.name
    changes: list[Change] = []

    if manifest.cnapp is not None:
        uid_ref = manifest.cnapp.uid_ref or f"{name}.cnapp"
        payload = manifest.cnapp.model_dump(mode="python", exclude_none=True)
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="cspm_cnapp_config",
                title=f"cnapp:{manifest.cnapp.provider}:{manifest.cnapp.network_uid}",
                payload=payload,
                manifest_name=name,
                live_index=live_index,
                match_keys=(manifest.cnapp.network_uid, "cnapp"),
            ),
        )
        for item in manifest.cnapp.queue_items:
            q_uid_ref = f"{uid_ref}.queue.{item.queue_id}"
            q_payload = item.model_dump(mode="python", exclude_none=True)
            q_payload["network_uid"] = manifest.cnapp.network_uid
            q_payload["provider"] = str(manifest.cnapp.provider)
            if manifest.cnapp.cnapp_config_record_uid:
                q_payload.setdefault(
                    "cnapp_config_record_uid", manifest.cnapp.cnapp_config_record_uid
                )
            changes.append(
                classify_live_item_change(
                    uid_ref=q_uid_ref,
                    resource_type="cspm_cnapp_queue_item",
                    title=f"cnapp-queue:{item.queue_id}:{item.action}",
                    payload=q_payload,
                    manifest_name=name,
                    live_index=live_index,
                    match_keys=(str(item.queue_id), f"queue.{item.queue_id}"),
                ),
            )

    if manifest.webhook and (manifest.cnapp is None or manifest.webhook.finding_rules):
        uid_ref = f"{name}.webhook"
        payload = manifest.webhook.model_dump(mode="python", exclude_none=True)
        title = str(getattr(manifest.webhook, "name", uid_ref))
        changes.append(
            classify_live_item_change(
                uid_ref=uid_ref,
                resource_type="cspm_webhook",
                title=title,
                payload=payload,
                manifest_name=name,
                live_index=live_index,
                match_keys=("webhook",),
            ),
        )

    return changes


__all__ = ["compute_cspm_diff"]
