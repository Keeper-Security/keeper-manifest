"""Desired-vs-live diff for ``keeper-integrations-events.v1`` offline manifests."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.diff_helpers import (
    _block_rows,
    _field_delta,
    _normalise_value,
    _payload_for_delta,
    _roles_from_readback,
)
from keeper_manifest.core.domains.integrations.models_integrations_events import EventsManifestV1
from keeper_manifest.core.domains.vault._diff_helpers import (
    _extract_live_marker,
    _owned_by_current_manifest,
)

_BLOCK_ORDER = ("automation_rules", "audit_alerts", "api_keys", "event_routes")
_RESOURCE_BY_BLOCK = {
    "automation_rules": "events_automation_rule",
    "audit_alerts": "events_audit_alert",
    "api_keys": "events_api_key",
    "event_routes": "events_event_route",
}
_DELETE_SKIP_REASON = "unmanaged events object; pass allow_delete=True to remove"
_KIND_ORDER = {
    ChangeKind.CREATE: 0,
    ChangeKind.UPDATE: 1,
    ChangeKind.NOOP: 2,
    ChangeKind.DELETE: 3,
    ChangeKind.SKIP: 3,
    ChangeKind.CONFLICT: 4,
}


def compute_events_diff(
    manifest: EventsManifestV1,
    live_events: EventsManifestV1 | Mapping[str, Any] | None = None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Classify desired events state against an offline live snapshot."""
    desired = _index_objects(_payload_from_manifest(manifest))
    live, duplicate_live = _index_live(_payload_from_live(live_events))
    manifest_name = manifest_name or manifest.name

    changes: list[Change] = []
    used_live_keys: set[str] = set()
    for key, desired_obj in desired.items():
        if key in duplicate_live:
            continue
        live_obj = live.get(key)
        if live_obj is None:
            live_obj = _find_live_match(desired_obj, live, used_live_keys)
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

        used_live_keys.add(live_obj.key)
        live_payload = _payload_for_delta(
            live_obj,
            desired_obj,
            normalise_payload=_normalise_payload,
            has_readback_only_fields=_has_readback_only_fields,
        )
        before, after = _field_delta(live_payload, desired_obj.payload, desired_obj.key_field)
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
                before=live_payload,
                after=desired_obj.payload,
                reason="no drift",
                manifest_name=manifest_name,
            )
        )

    resolved_manifest_name = manifest_name or "keeper-integrations-events"
    for key, live_obj in live.items():
        if key in desired or key in duplicate_live or key in used_live_keys:
            continue
        owned = _owned_by_current_manifest(
            live_obj.marker,
            uid_ref=live_obj.uid_ref,
            manifest_name=resolved_manifest_name,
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
                reason=f"duplicate live events object key: {first.key}",
                manifest_name=manifest_name,
            )
        )

    return sorted(changes, key=_change_sort_key)


class _EventsObject:
    def __init__(self, *, block: str, payload: dict[str, Any]) -> None:
        self.block = block
        keeper_uid = (
            payload.get("keeper_uid")
            or payload.get("id")
            or payload.get("alert_id")
            or payload.get("token_id")
        )
        raw_marker = _extract_live_marker(payload)
        self.marker = dict(raw_marker) if raw_marker else None
        self.payload = _normalise_payload(block, payload)
        self.resource_type = _RESOURCE_BY_BLOCK[block]
        self.key_field = "uid_ref"
        self.key = f"{block}:{self.payload['uid_ref']}"
        self.uid_ref = str(self.payload["uid_ref"])
        self.title = str(self.payload.get("name") or self.uid_ref)
        self.keeper_uid = str(keeper_uid) if keeper_uid is not None else None


def _payload_from_manifest(manifest: EventsManifestV1) -> dict[str, Any]:
    return manifest.model_dump(mode="python", exclude_none=True, by_alias=True)


def _payload_from_live(
    live_events: EventsManifestV1 | Mapping[str, Any] | None,
) -> dict[str, Any]:
    if live_events is None:
        return {block: [] for block in _BLOCK_ORDER}
    if isinstance(live_events, EventsManifestV1):
        return live_events.model_dump(mode="python", exclude_none=True, by_alias=True)
    return dict(live_events)


def _index_objects(payload: Mapping[str, Any]) -> dict[str, _EventsObject]:
    out: dict[str, _EventsObject] = {}
    for block in _BLOCK_ORDER:
        for row in _block_rows(payload, block):
            if not isinstance(row, Mapping):
                continue
            obj = _EventsObject(block=block, payload=dict(row))
            out[obj.key] = obj
    return out


def _index_live(
    payload: Mapping[str, Any],
) -> tuple[dict[str, _EventsObject], dict[str, list[_EventsObject]]]:
    grouped: dict[str, list[_EventsObject]] = defaultdict(list)
    for block in _BLOCK_ORDER:
        for row in _block_rows(payload, block):
            if not isinstance(row, Mapping):
                continue
            obj = _EventsObject(block=block, payload=dict(row))
            grouped[obj.key].append(obj)

    live: dict[str, _EventsObject] = {}
    duplicate: dict[str, list[_EventsObject]] = {}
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
    if "event_types" not in out and "events" in out:
        out["event_types"] = _event_types_from_readback(out["events"])
    if "roles" not in out and "integration" in out:
        out["roles"] = _roles_from_readback(out["integration"])
    if block == "automation_rules":
        out.setdefault("filter_tags", [])
    if block == "audit_alerts":
        out.setdefault("severity", "medium")
    if block == "api_keys":
        out.setdefault("scopes", [])
        out.setdefault("ip_allowlist", [])
        out.setdefault("roles", [{"name": "SIEM", "action": "read"}])
        out.setdefault("expires", "never")
    if block == "event_routes":
        out.setdefault("event_types", [])
        out.setdefault("cert_errors", "enforce")
        out.setdefault("frequency", "1:event")
        out.setdefault("active", True)
    return out


def _find_live_match(
    desired_obj: _EventsObject,
    live: Mapping[str, _EventsObject],
    used_live_keys: set[str],
) -> _EventsObject | None:
    desired_name = str(desired_obj.payload.get("name") or "").casefold()
    if not desired_name:
        return None
    candidate_blocks: tuple[str, ...] = (desired_obj.block,)
    if desired_obj.block == "event_routes":
        candidate_blocks = ("event_routes", "audit_alerts")
    for live_obj in live.values():
        if live_obj.key in used_live_keys or live_obj.block not in candidate_blocks:
            continue
        live_names = {
            str(live_obj.payload.get("name") or "").casefold(),
            str(live_obj.uid_ref or "").casefold(),
        }
        if desired_name in live_names:
            return live_obj
    return None


def _has_readback_only_fields(payload: Mapping[str, Any]) -> bool:
    return any(
        key in payload
        for key in (
            "id",
            "alert_id",
            "token_id",
            "status",
            "issued_date",
            "expiration_date",
            "occurrences",
            "alerts_sent",
            "last_sent",
            "events",
            "integration",
        )
    )


def _event_types_from_readback(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.replace("\n", ",").split(",") if part.strip()]
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return [str(part).strip() for part in value if str(part).strip()]
    return [str(value)]


def _change_sort_key(change: Change) -> tuple[int, int, str]:
    block_rank = {
        resource: index for index, resource in enumerate(_RESOURCE_BY_BLOCK.values())
    }.get(change.resource_type, len(_RESOURCE_BY_BLOCK))
    return (_KIND_ORDER[change.kind], block_rank, change.uid_ref or change.title)


__all__ = ["compute_events_diff"]
