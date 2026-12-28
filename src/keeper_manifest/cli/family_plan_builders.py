"""Family-specific CLI plan builders that are shared by plan and apply paths."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core import Change, ChangeKind
from keeper_manifest.core.domains.jit.models_jit import JitManifestV1
from keeper_manifest.core.domains.pam.models_rotation import RotationPolicyManifestV1
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord


def _rotation_policy_apply_order(manifest: RotationPolicyManifestV1) -> list[str]:
    order: list[str] = []
    seen: set[str] = set()
    for policy in manifest.policies:
        for record_uid_ref in policy.applies_to:
            if record_uid_ref in seen:
                continue
            seen.add(record_uid_ref)
            order.append(record_uid_ref)
    return order


def _build_rotation_policy_changes(
    manifest: RotationPolicyManifestV1,
    live_records: list[LiveRecord] | dict[str, Any] | None = None,
) -> list[Change]:
    # Support two formats for live state:
    # - list[LiveRecord]: legacy vault-record format
    # - dict[str, Any]: compact {record_uid: rotation_info} from discover_rotation_policies
    live_discover: dict[str, Any] = {}
    if isinstance(live_records, dict):
        live_discover = live_records
        live_records = None
    live_by_ref = _rotation_live_by_ref(live_records or [])
    changes: list[Change] = []
    owners: dict[str, str] = {}
    for policy in manifest.policies:
        for record_uid_ref in policy.applies_to:
            if record_uid_ref in owners:
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=record_uid_ref,
                        resource_type="rotation_policy",
                        title=policy.name,
                        reason=(
                            f"rotation target {record_uid_ref!r} is claimed by both "
                            f"{owners[record_uid_ref]!r} and {policy.name!r}"
                        ),
                        manifest_name=manifest.name,
                    )
                )
                continue
            owners[record_uid_ref] = policy.name
            desired = _rotation_policy_payload(policy, record_uid_ref)
            live = live_by_ref.get(record_uid_ref)
            if live_discover and record_uid_ref in live_discover:
                live_row = live_discover[record_uid_ref]
                before, desired_subset = _rotation_policy_compare_payloads(live_row, desired)
                kind = ChangeKind.NOOP if before == desired_subset else ChangeKind.UPDATE
                changes.append(
                    Change(
                        kind=kind,
                        uid_ref=record_uid_ref,
                        resource_type="rotation_policy",
                        title=policy.name,
                        keeper_uid=str(live_row.get("record_uid_ref") or record_uid_ref),
                        before=before,
                        after=desired,
                        reason="no drift" if kind is ChangeKind.NOOP else None,
                        manifest_name=manifest.name,
                    )
                )
            else:
                changes.append(
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref=record_uid_ref,
                        resource_type="rotation_policy",
                        title=policy.name,
                        keeper_uid=live.keeper_uid if live else None,
                        before=dict(live.payload) if live else {},
                        after=desired,
                        manifest_name=manifest.name,
                    )
                )
    return changes


_ROTATION_SCHEDULE_ALIAS = {
    "MANUAL": "ON_DEMAND",
    "ON-DEMAND": "ON_DEMAND",
    "ON_DEMAND": "ON_DEMAND",
    "ON DEMAND": "ON_DEMAND",
    "ON_USE": "ON_DEMAND",
    "ON-USE": "ON_DEMAND",
}


def _rotation_policy_compare_payloads(
    live_row: dict[str, Any],
    desired: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    live_normal = dict(live_row)
    desired_normal = dict(desired)
    live_schedule = _rotation_policy_schedule_type(live_normal.get("schedule_type"))
    desired_schedule = _rotation_policy_schedule_type(desired_normal.get("schedule_type"))
    if live_schedule:
        live_normal["schedule_type"] = live_schedule
    if desired_schedule:
        desired_normal["schedule_type"] = desired_schedule

    if "enabled" not in live_normal:
        live_enabled = _rotation_policy_live_enabled(live_normal, live_schedule)
        if live_enabled is not None:
            live_normal["enabled"] = live_enabled

    fields = ("enabled", "schedule_type", "record_uid_ref")
    before = {field: live_normal[field] for field in fields if field in live_normal}
    desired_subset = {field: desired_normal[field] for field in fields if field in desired_normal}
    return before, desired_subset


def _rotation_policy_schedule_type(value: Any) -> str | None:
    if value in (None, ""):
        return None
    text = str(value).strip().replace("-", "_").replace(" ", "_").upper()
    return _ROTATION_SCHEDULE_ALIAS.get(text, text)


def _rotation_policy_live_enabled(
    live_row: dict[str, Any],
    schedule_type: str | None,
) -> bool | None:
    if schedule_type == "ON_DEMAND":
        return False
    disabled = live_row.get("disabled")
    if isinstance(disabled, bool):
        return not disabled
    return None


def _rotation_policy_payload(policy: Any, record_uid_ref: str) -> dict[str, Any]:
    schedule = policy.schedule
    schedule_type = str(getattr(schedule, "type", "") or "").lower()
    payload: dict[str, Any] = {
        "policy_name": policy.name,
        "record_uid_ref": record_uid_ref,
        "enabled": schedule_type != "manual",
    }
    if schedule_type == "cron":
        payload["schedule_type"] = "CRON"
        if getattr(schedule, "cron", None):
            payload["schedule_cron"] = schedule.cron
    elif schedule_type in {"on_use", "manual"}:
        payload["schedule_type"] = "ON_DEMAND"
    else:
        payload["schedule_type"] = "DAILY"
        interval_hours = getattr(schedule, "interval_hours", None)
        interval_count = 1
        if isinstance(interval_hours, int) and interval_hours > 0:
            interval_count = max(1, interval_hours // 24) if interval_hours % 24 == 0 else 1
        schedule_json: dict[str, Any] = {
            "type": "DAILY",
            "intervalCount": interval_count,
        }
        if getattr(schedule, "window_start", None):
            schedule_json["utcTime"] = schedule.window_start
        payload["schedule_json"] = schedule_json
    password = getattr(policy, "password", None)
    if password is not None:
        payload["password_policy"] = password.model_dump(mode="python", exclude_none=True)
    return payload


def _rotation_live_by_ref(live_records: list[LiveRecord]) -> dict[str, LiveRecord]:
    out: dict[str, LiveRecord] = {}
    for record in live_records:
        out.setdefault(record.keeper_uid, record)
        out.setdefault(record.title, record)
        marker = record.marker or {}
        uid_ref = marker.get("uid_ref")
        if isinstance(uid_ref, str) and uid_ref:
            out.setdefault(uid_ref, record)
    return out


def _rotation_policy_missing_targets(
    manifest: RotationPolicyManifestV1,
    live_records: list[LiveRecord],
) -> list[str]:
    live_by_ref = _rotation_live_by_ref(live_records)
    return [
        target for target in _rotation_policy_apply_order(manifest) if target not in live_by_ref
    ]


def _jit_apply_order(manifest: JitManifestV1) -> list[str]:
    order: list[str] = []
    seen: set[str] = set()
    for policy in manifest.policies:
        for resource in policy.resources:
            uid = resource.uid_ref
            if uid in seen:
                continue
            seen.add(uid)
            order.append(uid)
    return order


def _jit_binding_payload(policy: Any, resource: Any) -> dict[str, Any]:
    payload = {
        "policy_name": policy.name,
        "uid_ref": resource.uid_ref,
        "role": resource.role,
        "justification_required": resource.justification_required,
        "window": policy.window.model_dump(mode="python"),
        "approval": policy.approval.model_dump(mode="python"),
        "audit_log": policy.audit_log,
        "auto_revoke": policy.auto_revoke,
        "description": policy.description,
    }
    if policy.rotation_on_release is not None:
        payload["rotation_on_release"] = policy.rotation_on_release.model_dump(mode="python")

    policy_data = policy.model_dump(mode="python", exclude_none=True)
    resource_data = resource.model_dump(mode="python", exclude_none=True)
    for source in (policy_data, resource_data):
        for key in (
            "approval_required",
            "principal",
            "username",
            "user",
            "requester",
            "pam_config_uid",
            "pam_config_uid_ref",
            "pam_configuration_uid_ref",
            "save_record",
            "display_name",
            "domain",
            "folder_uid",
            "gateway",
            "rotation_on_revoke",
            "rotation_record_uid",
            "pam_user_record_uid",
        ):
            if key in source and source[key] not in (None, ""):
                payload[key] = source[key]
    return payload


def _build_jit_policy_changes(manifest: JitManifestV1, provider: Any) -> list[Change]:
    from keeper_manifest.core.preview import detect_jit_rotation_on_release, preview_is_enabled

    snap_fn = getattr(provider, "jit_bindings_snapshot", None)
    if not callable(snap_fn):
        raise CapabilityError(
            reason=(
                "jit-access.v1 native planning/apply has no verified live readback; "
                "refusing to assume empty live state"
            ),
            resource_type="jit-access.v1",
            next_action=(
                "use --provider mock for offline validation, or compose live JIT controls "
                "with keeper-workflow.v1 and keeper-privileged-access.v1"
            ),
        )
    snapshot: dict[str, dict[str, Any]] = dict(snap_fn())

    changes: list[Change] = []
    rotation_hits = detect_jit_rotation_on_release(manifest.model_dump(by_alias=True))
    if rotation_hits and not preview_is_enabled():
        for hit in rotation_hits:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref="",
                    resource_type="jit_access",
                    title=manifest.name,
                    reason=(
                        f"{hit}; set KEEPER_MANIFEST_PREVIEW=1 to explicitly opt in "
                        "to the preview-gated apply path"
                    ),
                    manifest_name=manifest.name,
                )
            )
    owners: dict[str, str] = {}
    for policy in manifest.policies:
        for resource in policy.resources:
            uid_ref = resource.uid_ref
            if uid_ref in owners:
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        reason=(
                            f"jit target {uid_ref!r} is claimed by both "
                            f"{owners[uid_ref]!r} and {policy.name!r}"
                        ),
                        manifest_name=manifest.name,
                    )
                )
                continue
            owners[uid_ref] = policy.name
            desired = _jit_binding_payload(policy, resource)
            before = snapshot.get(uid_ref)
            if before is None:
                changes.append(
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        after=desired,
                        manifest_name=manifest.name,
                    )
                )
            elif before == desired:
                changes.append(
                    Change(
                        kind=ChangeKind.NOOP,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        before=dict(before),
                        after=dict(desired),
                        reason="jit binding matches mock state",
                        manifest_name=manifest.name,
                    )
                )
            else:
                changes.append(
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        keeper_uid=None,
                        before=dict(before),
                        after=dict(desired),
                        manifest_name=manifest.name,
                    )
                )
    return changes
