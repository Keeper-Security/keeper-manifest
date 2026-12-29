"""Generic record apply helpers for MockProvider.

This module owns the mock-side create/update/delete behavior for record-like
PAM, vault, and sharing resources. Family-specific mock state belongs in
separate modules such as ``mock_ksm`` and ``mock_family_apply``.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from copy import deepcopy
from dataclasses import replace
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    encode_marker,
    serialize_marker,
    utc_timestamp,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.vault_models import (
    VAULT_SUPPORTED_RECORD_TYPES,
    normalize_vault_record_type,
)
from keeper_manifest.providers._write_leases import (
    acquire_create_lease,
    acquire_write_lease,
    consume_create_lease,
    consume_write_lease,
)

_VAULT_SHARING_RESOURCE_TYPES = {
    "sharing_folder",
    "sharing_shared_folder",
    "sharing_record_share",
    "sharing_share_folder",
}
_SHARING_PERMISSION_FIELDS = (
    "manage_records",
    "manage_users",
    "can_edit",
    "can_share",
    "read_only",
)


def apply_plan_to_records(
    records: dict[str, LiveRecord],
    plan: Plan,
    *,
    dry_run: bool,
    pam_manifest_source: Any,
    discover: Callable[[], list[LiveRecord]],
) -> list[ApplyOutcome]:
    """Apply generic PAM/vault/sharing plan rows to mock vault records."""
    outcomes: list[ApplyOutcome] = []
    manifest_name = plan.manifest_name
    if not dry_run:
        _guard_vault_sharing_deletes(plan)

    for change in plan.ordered():
        if change.kind is ChangeKind.CREATE:
            outcomes.append(_apply_record_create(records, change, manifest_name, dry_run=dry_run))
        elif change.kind is ChangeKind.UPDATE:
            outcomes.append(_apply_record_update(records, change, manifest_name, dry_run=dry_run))
        elif change.kind is ChangeKind.DELETE:
            outcomes.append(_apply_record_delete(records, change, dry_run=dry_run))
        elif change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )

        else:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                )
            )
    if dry_run and pam_manifest_source:
        _append_pam_saas_dry_run_outcomes(outcomes, plan, pam_manifest_source, discover)
    return outcomes


def _apply_record_create(
    records: dict[str, LiveRecord],
    change: Change,
    manifest_name: str,
    *,
    dry_run: bool,
) -> ApplyOutcome:
    keeper_uid = _stable_uid(f"{manifest_name}:{change.uid_ref or change.title}")
    marker = encode_marker(
        uid_ref=change.uid_ref or change.title,
        manifest=manifest_name,
        resource_type=change.resource_type,
    )
    payload = _normalise_mock_payload(change.resource_type, deepcopy(change.after))
    custom_fields = payload.get("custom_fields") or {}
    custom_fields[MARKER_FIELD_LABEL] = serialize_marker(marker)
    payload["custom_fields"] = custom_fields
    if not dry_run:
        uid_ref = (change.uid_ref or change.title or keeper_uid).strip()
        create_lease = acquire_create_lease(
            tenant_id="mock-tenant",
            mc_context_id="mock-root",
            resource_type=change.resource_type,
            uid_ref=uid_ref,
            native_uid=keeper_uid,
            observed_revision="mock-create",
            owner_proof=True,
        )
        consume_create_lease(
            create_lease,
            resource_type=change.resource_type,
            uid_ref=uid_ref,
            tenant_id="mock-tenant",
            mc_context_id="mock-root",
        )
        records[keeper_uid] = LiveRecord(
            keeper_uid=keeper_uid,
            title=change.title,
            resource_type=change.resource_type,
            payload=payload,
            marker=marker,
        )
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=keeper_uid,
        action="create",
        details={"dry_run": dry_run},
    )


def _apply_record_update(
    records: dict[str, LiveRecord],
    change: Change,
    manifest_name: str,
    *,
    dry_run: bool,
) -> ApplyOutcome:
    keeper_uid = change.keeper_uid or ""
    existing = records.get(keeper_uid)
    if existing is None:
        return ApplyOutcome(
            uid_ref=change.uid_ref or "",
            keeper_uid=keeper_uid,
            action="update",
            details={"dry_run": dry_run, "skipped": "record_missing"},
        )
    new_payload = _normalise_mock_payload(
        change.resource_type,
        {**deepcopy(existing.payload), **deepcopy(change.after)},
    )
    marker = existing.marker or encode_marker(
        uid_ref=change.uid_ref or change.title,
        manifest=manifest_name,
        resource_type=change.resource_type,
    )
    marker = {
        **marker,
        "manifest": manifest_name,
        "resource_type": change.resource_type,
        "last_applied_at": utc_timestamp(),
    }
    existing_cf = new_payload.get("custom_fields") or {}
    existing_cf[MARKER_FIELD_LABEL] = serialize_marker(marker)
    new_payload["custom_fields"] = existing_cf
    if not dry_run:
        revision = str((existing.marker or {}).get("last_applied_at") or "mock-rev")
        _verified, write_lease = acquire_write_lease(
            list(records.values()),
            id_key=lambda item: item.keeper_uid,
            name_key=lambda item: item.title,
            action="update",
            tenant_id="mock-tenant",
            mc_context_id="mock-root",
            resource_type=change.resource_type,
            observed_revision=revision,
            owner_proof=True,
            target_id=keeper_uid,
            entity_label="mock record",
        )
        consume_write_lease(
            write_lease,
            target_id=keeper_uid,
            action="update",
            tenant_id="mock-tenant",
            mc_context_id="mock-root",
            observed_revision=revision,
        )
        records[keeper_uid] = replace(
            existing,
            payload=new_payload,
            marker=marker,
        )
    details = _record_update_details(existing, change, keeper_uid, dry_run=dry_run)
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=keeper_uid,
        action="update",
        details=details,
    )


def _record_update_details(
    existing: LiveRecord,
    change: Change,
    keeper_uid: str,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    details: dict[str, Any] = {"dry_run": dry_run}
    if not dry_run or change.resource_type not in ("pamMachine", "pamDatabase", "pamDirectory"):
        return details
    after = change.after or {}
    ws = after.get("workflow_settings")
    if not isinstance(ws, dict) or not any(v not in (None, [], {}) for v in ws.values()):
        return details

    from keeper_manifest.providers import pam_workflow_argv

    resource_shape = {
        **existing.payload,
        **after,
        "type": existing.resource_type,
    }
    details["workflow_argvs"] = pam_workflow_argv.build_pam_workflow_apply_argvs(
        keeper_uid,
        resource_shape,
        change_kind=change.kind,
        manifest=None,
    )
    return details


def _apply_record_delete(
    records: dict[str, LiveRecord],
    change: Change,
    *,
    dry_run: bool,
) -> ApplyOutcome:
    keeper_uid = change.keeper_uid or ""
    if not dry_run:
        existing = records.get(keeper_uid)
        if existing is not None:
            revision = str((existing.marker or {}).get("last_applied_at") or "mock-rev")
            _verified, write_lease = acquire_write_lease(
                list(records.values()),
                id_key=lambda item: item.keeper_uid,
                name_key=lambda item: item.title,
                action="delete",
                tenant_id="mock-tenant",
                mc_context_id="mock-root",
                resource_type=existing.resource_type,
                observed_revision=revision,
                owner_proof=True,
                target_id=keeper_uid,
                entity_label="mock record",
            )
            consume_write_lease(
                write_lease,
                target_id=keeper_uid,
                action="delete",
                tenant_id="mock-tenant",
                mc_context_id="mock-root",
                observed_revision=revision,
            )
        records.pop(keeper_uid, None)
    return ApplyOutcome(
        uid_ref=change.uid_ref or "",
        keeper_uid=keeper_uid,
        action="delete",
        details={"dry_run": dry_run},
    )


def _append_pam_saas_dry_run_outcomes(
    outcomes: list[ApplyOutcome],
    plan: Plan,
    pam_manifest_source: Any,
    discover: Callable[[], list[LiveRecord]],
) -> None:
    from keeper_manifest.providers.commander_cli import (
        build_pam_user_saas_plugin_remove_argvs,
        build_pam_user_saas_plugin_set_entries,
    )

    live = discover()
    for uid_ref_val, user_uid, argv in build_pam_user_saas_plugin_set_entries(
        pam_manifest_source, live
    ):
        outcomes.append(
            ApplyOutcome(
                uid_ref=uid_ref_val,
                keeper_uid=user_uid,
                action="would_apply",
                details={"dry_run": True, "would": "saas_plugin_set", "command": argv},
            )
        )
    for uid_ref_val, argv in build_pam_user_saas_plugin_remove_argvs(
        plan, pam_manifest_source, live
    ):
        outcomes.append(
            ApplyOutcome(
                uid_ref=uid_ref_val,
                keeper_uid="",
                action="would_apply",
                details={"dry_run": True, "would": "saas_plugin_remove", "command": argv},
            )
        )


def _guard_vault_sharing_deletes(plan: Plan) -> None:
    guarded_delete = next(
        (
            change
            for change in plan.deletes
            if change.resource_type in _VAULT_SHARING_RESOURCE_TYPES
        ),
        None,
    )
    if guarded_delete is None:
        return
    allow_delete = getattr(plan, "allow_delete", None)
    if allow_delete is None:
        return
    if allow_delete is True:
        return
    raise CapabilityError(
        reason="keeper-vault-sharing delete requires --allow-delete",
        uid_ref=guarded_delete.uid_ref,
        resource_type=guarded_delete.resource_type,
        next_action="rerun plan/apply with --allow-delete before deleting sharing rows",
    )


def _normalise_mock_payload(resource_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    normalized = normalize_vault_record_type(payload.get("type") or resource_type)
    if normalized in VAULT_SUPPORTED_RECORD_TYPES:
        payload["type"] = normalized
    if resource_type in {"sharing_record_share", "sharing_share_folder"}:
        payload = _normalise_mock_sharing_email(payload)
    if resource_type == "sharing_share_folder":
        payload = _sync_mock_sharing_permissions(payload)
    return payload


def _normalise_mock_sharing_email(payload: dict[str, Any]) -> dict[str, Any]:
    grantee = payload.get("grantee")
    if isinstance(grantee, dict) and grantee.get("kind") == "user":
        email = grantee.get("user_email")
        if email is not None:
            normalised = str(email).strip().casefold()
            payload["grantee"] = {**grantee, "user_email": normalised}
            payload["user_email"] = normalised
            return payload

    if payload.get("user_email") is not None:
        payload["user_email"] = str(payload["user_email"]).strip().casefold()
    return payload


def _sync_mock_sharing_permissions(payload: dict[str, Any]) -> dict[str, Any]:
    permissions = payload.get("permissions")
    permissions = dict(permissions) if isinstance(permissions, dict) else {}
    for field in _SHARING_PERMISSION_FIELDS:
        if field not in payload and field in permissions:
            payload[field] = permissions[field]
        if field in payload:
            permissions[field] = payload[field]
    if permissions:
        payload["permissions"] = permissions
    return payload


def _stable_uid(seed: str) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"keeper-declarative://{seed}").hex[:22]
