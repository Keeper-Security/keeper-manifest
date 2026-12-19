"""Desired-vs-live diff for ``keeper-siem.v1`` audit-alert manifests."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import _field_delta, _normalise_value
from keeper_manifest.core.domains.integrations.models_siem import (
    SiemManifestV1,
    normalise_native_alert_id,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)

_BLOCK_ORDER = ("sinks", "routes", "alerts")
_RESOURCE_BY_BLOCK = {
    "sinks": "siem_sink",
    "routes": "siem_route",
    "alerts": "siem_alert",
}
_BLOCK_KEY_FIELD: dict[str, str] = {
    "sinks": "uid_ref",
    "routes": "uid_ref",
    "alerts": "uid_ref",
}
_DELETE_SKIP_REASON = "unmanaged SIEM object; pass allow_delete=True to remove"
_KIND_ORDER = {
    ChangeKind.CREATE: 0,
    ChangeKind.UPDATE: 1,
    ChangeKind.NOOP: 2,
    ChangeKind.DELETE: 3,
    ChangeKind.SKIP: 3,
    ChangeKind.CONFLICT: 4,
}


def compute_siem_diff(
    manifest: SiemManifestV1,
    live_siem: SiemManifestV1 | Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify desired SIEM state against an offline live snapshot."""
    desired = _index_objects(_payload_from_manifest(manifest))
    live, duplicate_live = _index_live(_payload_from_live(live_siem))
    manifest_name = manifest_name or manifest.name or "keeper-siem"
    native_live = [
        obj
        for obj in [
            *live.values(),
            *(obj for rows in duplicate_live.values() for obj in rows),
        ]
        if obj.is_native
    ]
    consumed_native: set[int] = set()

    changes: list[Change] = []
    for key, desired_obj in desired.items():
        if desired_obj.is_native:
            change, consumed = _diff_native_alert(desired_obj, native_live, manifest_name)
            changes.append(change)
            consumed_native.update(id(obj) for obj in consumed)
            continue
        if key in duplicate_live:
            continue
        live_obj = live.get(key)
        if live_obj is None:
            changes.append(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    before={},
                    after=desired_obj.payload,
                    manifest_name=manifest_name,
                )
            )
            continue

        before, after = _field_delta(live_obj.payload, desired_obj.payload, desired_obj.key_field)
        if before or after:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=desired_obj.uid_ref,
                    resource_type=desired_obj.resource_type,
                    title=desired_obj.title,
                    keeper_uid=live_obj.keeper_uid,
                    before=before,
                    after=after,
                    manifest_name=manifest_name,
                )
            )
            continue

        changes.append(
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=desired_obj.uid_ref,
                resource_type=desired_obj.resource_type,
                title=desired_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before=live_obj.payload,
                after=desired_obj.payload,
                reason="no drift",
                manifest_name=manifest_name,
            )
        )

    for key, live_obj in live.items():
        if live_obj.is_native:
            if id(live_obj) not in consumed_native:
                changes.append(
                    Change(
                        kind=ChangeKind.SKIP,
                        uid_ref=live_obj.uid_ref,
                        resource_type=live_obj.resource_type,
                        title=live_obj.title,
                        keeper_uid=live_obj.keeper_uid,
                        before=live_obj.payload,
                        reason=(
                            "unmanaged native SIEM orphan; deletion unsupported: "
                            "no durable ownership marker"
                        ),
                        manifest_name=manifest_name,
                    )
                )
            continue
        if key in desired or key in duplicate_live:
            continue
        owned = _owned_by_current_manifest(
            live_obj.marker,
            uid_ref=live_obj.uid_ref,
            manifest_name=manifest_name,
            resource_type=live_obj.resource_type,
        )
        if not owned:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=live_obj.uid_ref,
                    resource_type=live_obj.resource_type,
                    title=live_obj.title,
                    keeper_uid=live_obj.keeper_uid,
                    before=live_obj.payload,
                    reason=(
                        f"unmanaged {live_obj.resource_type} "
                        "(no keeper-manifest ownership marker); never deleted"
                    ),
                    manifest_name=manifest_name,
                )
            )
            continue
        kind = ChangeKind.DELETE if allow_delete else ChangeKind.SKIP
        changes.append(
            Change(
                kind=kind,
                uid_ref=live_obj.uid_ref,
                resource_type=live_obj.resource_type,
                title=live_obj.title,
                keeper_uid=live_obj.keeper_uid,
                before=live_obj.payload,
                reason=None if allow_delete else _DELETE_SKIP_REASON,
                manifest_name=manifest_name,
            )
        )

    for rows in duplicate_live.values():
        first = rows[0]
        changes.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=first.uid_ref,
                resource_type=first.resource_type,
                title=first.title,
                before={"key": first.key, "count": len(rows)},
                reason=f"duplicate live SIEM object key: {first.key}",
                manifest_name=manifest_name,
            )
        )

    return sorted(changes, key=_change_sort_key)


class _SiemObject:
    def __init__(self, *, block: str, payload: dict[str, Any]) -> None:
        self.block = block
        raw_keeper_uid = payload.get("id", payload.get("keeper_uid"))
        raw_marker = _extract_live_marker(payload)
        self.marker = dict(raw_marker) if raw_marker else None
        self.payload = _normalise_payload(block, payload)
        self.resource_type = _RESOURCE_BY_BLOCK[block]
        self.key_field = _BLOCK_KEY_FIELD.get(block, "uid_ref")
        key_value = self.payload.get(self.key_field) or self.payload.get("uid_ref") or ""
        self.key = f"{block}:{key_value}"
        self.uid_ref = str(key_value)
        self.title = str(self.payload.get("name") or self.uid_ref)
        self.is_native = block == "alerts" or (
            block == "sinks" and payload.get("type") == "webhook"
        )
        self.native_alert_id = payload.get("native_alert_id")
        if self.is_native:
            native_id = normalise_native_alert_id(raw_keeper_uid)
            self.keeper_uid = str(native_id) if native_id is not None else None
        else:
            self.keeper_uid = str(raw_keeper_uid) if raw_keeper_uid is not None else None


def _diff_native_alert(
    desired: _SiemObject,
    observed: list[_SiemObject],
    manifest_name: str,
) -> tuple[Change, list[_SiemObject]]:
    pin = desired.native_alert_id
    matches = (
        [obj for obj in observed if obj.keeper_uid == str(pin)]
        if pin is not None
        else [
            obj
            for obj in observed
            if obj.title.casefold() == desired.title.casefold() or obj.uid_ref == desired.uid_ref
        ]
    )
    reason: str | None = None
    if pin is None and matches:
        reason = (
            "existing SIEM alert requires explicit native_alert_id; name/uid_ref is not authority"
        )
    elif pin is not None and len(matches) != 1:
        reason = "native_alert_id target is missing or ambiguous; never adopt by name or recreate"
    elif pin is not None and any(
        obj not in matches and obj.title.casefold() == desired.title.casefold() for obj in observed
    ):
        reason = "native_alert_id rename would collide with another native alert name"
    if reason:
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=desired.uid_ref,
            resource_type=desired.resource_type,
            title=desired.title,
            keeper_uid=str(pin) if pin is not None else None,
            after={**desired.payload, **({"native_alert_id": pin} if pin is not None else {})},
            reason=reason,
            manifest_name=manifest_name,
        ), matches
    if not matches:
        return Change(
            kind=ChangeKind.CREATE,
            uid_ref=desired.uid_ref,
            resource_type=desired.resource_type,
            title=desired.title,
            after=desired.payload,
            manifest_name=manifest_name,
        ), []

    live_obj = matches[0]
    live_payload = live_obj.payload
    if desired.block == "sinks" and live_obj.block == "alerts":
        webhook = next(
            (
                row
                for row in live_payload.get("recipients", [])
                if isinstance(row, Mapping) and row.get("type") == "webhook"
            ),
            {},
        )
        live_payload = {
            "name": live_obj.title,
            "type": "webhook",
            "endpoint": webhook.get("endpoint", ""),
            "batch_size": 500,
            "flush_interval_sec": 30,
        }
        if "filter" in desired.payload:
            live_payload["filter"] = {"event_types": live_obj.payload.get("audit_events", [])}
    # Identity policy is not a server field and must not drift. Always carry
    # explicit desired intent through a delta-only Change into the write guard.
    before, after = _field_delta(live_payload, desired.payload, desired.key_field)
    has_drift = bool(before or after)
    after["native_alert_id"] = pin
    if desired.block == "sinks":
        after["type"] = "webhook"
    return Change(
        kind=ChangeKind.UPDATE if has_drift else ChangeKind.NOOP,
        uid_ref=desired.uid_ref,
        resource_type=desired.resource_type,
        title=desired.title,
        keeper_uid=str(pin),
        before=before,
        after=after,
        reason=None if has_drift else "no drift",
        manifest_name=manifest_name,
    ), matches


def _payload_from_manifest(manifest: SiemManifestV1) -> dict[str, Any]:
    return manifest.model_dump(mode="python", exclude_none=True, by_alias=True)


def _payload_from_live(live_siem: SiemManifestV1 | Mapping[str, Any] | None) -> dict[str, Any]:
    if live_siem is None:
        return {block: [] for block in _BLOCK_ORDER}
    if isinstance(live_siem, SiemManifestV1):
        return live_siem.model_dump(mode="python", exclude_none=True, by_alias=True)
    live_dict = dict(live_siem)
    if not any(block in live_dict for block in _BLOCK_ORDER) and live_dict:
        live_dict = {"alerts": list(live_dict.values())}
    return live_dict


def _index_objects(payload: Mapping[str, Any]) -> dict[str, _SiemObject]:
    out: dict[str, _SiemObject] = {}
    for block in _BLOCK_ORDER:
        for row in payload.get(block) or []:
            if not isinstance(row, Mapping):
                continue
            obj = _SiemObject(block=block, payload=dict(row))
            out[obj.key] = obj
    return out


def _index_live(
    payload: Mapping[str, Any],
) -> tuple[dict[str, _SiemObject], dict[str, list[_SiemObject]]]:
    grouped: dict[str, list[_SiemObject]] = defaultdict(list)
    for block in _BLOCK_ORDER:
        for row in payload.get(block) or []:
            if not isinstance(row, Mapping):
                continue
            obj = _SiemObject(block=block, payload=dict(row))
            grouped[obj.key].append(obj)

    live: dict[str, _SiemObject] = {}
    duplicate: dict[str, list[_SiemObject]] = {}
    for key, rows in grouped.items():
        if len(rows) > 1:
            duplicate[key] = rows
        else:
            live[key] = rows[0]
    return live, duplicate


def _normalise_payload(block: str, payload: dict[str, Any]) -> dict[str, Any]:
    out = {key: _normalise_value(value) for key, value in payload.items() if value is not None}
    out.pop("keeper_uid", None)
    out.pop("marker", None)
    out.pop("manager", None)
    out.pop("native_alert_id", None)
    if block == "sinks" and payload.get("type") == "webhook":
        out.pop("id", None)
    if block == "sinks":
        out.setdefault("batch_size", 500)
        out.setdefault("flush_interval_sec", 30)
    if block == "alerts":
        for live_only in (
            "id",
            "alertUid",
            "alert_uid",
            "events",
            "occurrences",
            "alerts_sent",
            "last_sent",
        ):
            out.pop(live_only, None)
        # Normalise active default to True for stable comparison.
        out.setdefault("active", True)
        out.setdefault("frequency", "1:event")
        out.setdefault("audit_events", [])
        out.setdefault("recipients", [])
    return out


def _change_sort_key(change: Change) -> tuple[int, int, str]:
    block_rank = {
        resource: index for index, resource in enumerate(_RESOURCE_BY_BLOCK.values())
    }.get(change.resource_type, len(_RESOURCE_BY_BLOCK))
    return (_KIND_ORDER[change.kind], block_rank, change.uid_ref or change.title)


__all__ = ["compute_siem_diff"]
