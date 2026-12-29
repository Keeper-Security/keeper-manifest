"""Desired-vs-live diff for ``keeper-vault.v1`` (PR-V3).

Reuses the same matching and classification rules as :func:`compute_diff`
(marker ``uid_ref``, then ``(resource_type, title)``; orphan deletes) via
private helpers in :mod:`keeper_manifest.core.diff`. Desired rows are built from
:class:`~keeper_manifest.core.vault_models.VaultManifestV1` ``records[]`` only
(slice 1 / ``login``).

``MockProvider`` can apply vault plans: it writes the ownership marker into
``payload["custom_fields"]``, which :func:`keeper_manifest.core.diff._field_diff`
ignores, so re-plans stay clean when manifest records omit that key.

:func:`compute_vault_diff` uses a **vault login** diff: manifest ``fields[]`` is
compared to Commander-flattened top-level login scalars so benign shape drift
does not surface as ``UPDATE``. When providers pass ``live_record_type_defs``,
it also diffs the sibling ``record_types[]`` block by custom type ``$id``.
When providers pass ``live_attachments``, it diffs the sibling ``attachments[]``
block by ``(record_uid_ref, name)``. When providers pass ``live_keeper_fill``,
it diffs the singular ``keeper_fill`` tenant config block by per-setting
``domain``.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import PurePath
from typing import Any

from keeper_manifest.core.diff import (
    Change,
    ChangeKind,
    _classify_desired_records,
    _classify_orphans,
    _field_diff,
    _raise_live_record_collisions,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    MARKER_FIELD_LABEL as MARKER_FIELD_LABEL,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    _check_marker_supported,
    _extract_live_marker,
    _extract_uid_ref,
    _live_keeper_uid,
    _owned_by_current_manifest,
    _unwrap_row_payload,
    _with_encoded_marker,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    _marker_value as _marker_value,
)
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord, TrashObservation
from keeper_manifest.core.metadata import (
    MANAGER_NAME,
    MARKER_VERSION,
    is_accepted_manager,
)
from keeper_manifest.core.vault_models import (
    PROPERTY_FILE_RECORD_TYPE,
    VaultManifestV1,
    has_key_value_pairs_field,
    normalize_property_groups,
    normalize_vault_record_type,
    parse_property_groups_from_record_item,
    strip_key_value_pairs_fields,
)

_RECORD_TYPE_RESOURCE = "record_type"
_RECORD_TYPE_WRAPPER_KEYS = frozenset({"keeper_uid", "title", "resource_type", "payload", "marker"})
_ATTACHMENT_RESOURCE_TYPE = "attachment"
_ATTACHMENT_DIFF_FIELDS = ("content_hash", "size", "mime_type")
_ATTACHMENT_PROMOTED_KEYS = (
    "uid_ref",
    "record_uid_ref",
    "name",
    "title",
    "size",
    "mime_type",
    "content_hash",
    "content_sha256",
)
_ATTACHMENT_WRAPPER_KEYS = ("marker", "payload")
_MISSING = object()
_KEEPER_FILL_UID_REF = "keeper_fill:tenant"
_KEEPER_FILL_RESOURCE_TYPE = "keeper_fill"
_KEEPER_FILL_SETTING_RESOURCE_TYPE = "keeper_fill_setting"


def _desired_vault_records(
    manifest: VaultManifestV1,
) -> list[tuple[str, str, str, dict[str, Any]]]:
    """Yield ``(uid_ref, type, title, payload)`` for each manifest record."""
    out: list[tuple[str, str, str, dict[str, Any]]] = []
    for rec in manifest.records:
        payload = rec.model_dump(mode="python", exclude_none=True)
        fields_set: set[str] = set(getattr(rec, "model_fields_set", set()))
        if "fields" not in fields_set and not payload.get("fields"):
            payload.pop("fields", None)
        if "custom" not in fields_set and not payload.get("custom"):
            payload.pop("custom", None)
        record_type = normalize_vault_record_type(rec.type)
        payload["type"] = record_type
        if rec.property_groups is not None:
            payload["property_groups"] = normalize_property_groups(rec.property_groups)
        out.append((rec.uid_ref, record_type, rec.title, payload))
    return out


def _normalise_live_vault_record_types(live_records: list[LiveRecord]) -> list[LiveRecord]:
    out: list[LiveRecord] = []
    for live in live_records:
        resource_type = normalize_vault_record_type(live.resource_type)
        payload = live.payload
        next_payload = payload
        payload_type = payload.get("type")
        if payload_type is not None:
            normalized_payload_type = normalize_vault_record_type(payload_type)
            if normalized_payload_type != payload_type:
                next_payload = dict(payload)
                next_payload["type"] = normalized_payload_type
        if resource_type == PROPERTY_FILE_RECORD_TYPE:
            has_kv_fields = has_key_value_pairs_field(next_payload.get("fields"))
            has_kv_custom = has_key_value_pairs_field(next_payload.get("custom"))
            if (
                "property_groups" not in next_payload or next_payload.get("property_groups") is None
            ) and (has_kv_fields or has_kv_custom):
                next_payload = dict(next_payload)
                next_payload["property_groups"] = parse_property_groups_from_record_item(
                    next_payload
                )
            elif "property_groups" in next_payload and next_payload["property_groups"] is not None:
                next_payload = dict(next_payload)
                next_payload["property_groups"] = normalize_property_groups(
                    next_payload["property_groups"]
                )
            if has_kv_fields:
                if next_payload is payload:
                    next_payload = dict(next_payload)
                next_payload["fields"] = strip_key_value_pairs_fields(next_payload.get("fields"))
            if has_kv_custom:
                if next_payload is payload:
                    next_payload = dict(next_payload)
                next_payload["custom"] = strip_key_value_pairs_fields(next_payload.get("custom"))
        if resource_type != live.resource_type or next_payload is not payload:
            out.append(replace(live, resource_type=resource_type, payload=next_payload))
        else:
            out.append(live)
    return out


def _record_type_payload(record_type_def: dict[str, Any]) -> dict[str, Any]:
    """Return provider-normalised payload from a raw or LiveRecord-like dict."""
    return _unwrap_row_payload(record_type_def, wrapper_keys=_RECORD_TYPE_WRAPPER_KEYS)


def _record_type_marker(record_type_def: dict[str, Any]) -> dict[str, Any] | None:
    marker = record_type_def.get("marker")
    return marker if isinstance(marker, dict) else None


def _record_type_key(record_type_def: dict[str, Any]) -> str:
    payload = _record_type_payload(record_type_def)
    content = payload.get("content")
    content = content if isinstance(content, dict) else {}
    for candidate in (
        payload.get("$id"),
        content.get("$id"),
        payload.get("name"),
        content.get("name"),
    ):
        if candidate:
            return str(candidate)
    raise ValueError("record type definition missing '$id' or 'name'")


def _record_type_change_payload(
    payload: dict[str, Any],
    *,
    uid_ref: str | None,
    manifest_name: str,
) -> dict[str, Any]:
    return _with_encoded_marker(
        payload,
        uid_ref=uid_ref,
        manifest_name=manifest_name,
        resource_type=_RECORD_TYPE_RESOURCE,
    )


def _record_type_live_uid(live: dict[str, Any]) -> str | None:
    return _live_keeper_uid(live, ("record_type_id", "id"), fallback_keys=("uid",))


def _record_type_title(record_type_def: dict[str, Any]) -> str:
    return _record_type_key(record_type_def)


def _index_record_types(
    record_type_defs: list[dict[str, Any]],
    *,
    source: str,
) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for record_type_def in record_type_defs:
        key = _record_type_key(record_type_def)
        if key in indexed:
            raise ValueError(f"duplicate {source} record type key: {key}")
        indexed[key] = record_type_def
    return indexed


def _compute_record_types_changes(
    manifest: VaultManifestV1,
    live_record_type_defs: list[dict[str, Any]],
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    manifest_name = _require_vault_manifest_name(manifest_name, manifest)
    desired_by_key = _index_record_types(manifest.record_types, source="manifest")
    live_by_key = _index_record_types(live_record_type_defs, source="live")

    changes: list[Change] = []
    matched: set[str] = set()

    for key, desired in desired_by_key.items():
        desired_payload = _record_type_payload(desired)
        uid_ref = desired_payload.get("uid_ref")
        uid_ref = str(uid_ref) if uid_ref else key
        title = _record_type_title(desired)
        live = live_by_key.get(key)
        if live is None:
            changes.append(
                Change(
                    kind=ChangeKind.ADD,
                    uid_ref=uid_ref,
                    resource_type=_RECORD_TYPE_RESOURCE,
                    title=title,
                    after=_record_type_change_payload(
                        desired_payload,
                        uid_ref=uid_ref,
                        manifest_name=manifest_name,
                    ),
                )
            )
            continue

        marker = _record_type_marker(live) or {}
        keeper_uid = _record_type_live_uid(live)
        matched.add(key)
        if not is_accepted_manager(marker.get("manager")):
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type=_RECORD_TYPE_RESOURCE,
                    title=title,
                    keeper_uid=keeper_uid,
                    before=_record_type_payload(live),
                    reason="unmanaged record type",
                )
            )
            continue
        _check_marker_supported(marker, uid_ref=uid_ref, resource_type=_RECORD_TYPE_RESOURCE)

        live_payload = _record_type_payload(live)
        diff_fields = _field_diff(live_payload, desired_payload)
        if diff_fields:
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=uid_ref,
                    resource_type=_RECORD_TYPE_RESOURCE,
                    title=title,
                    keeper_uid=keeper_uid,
                    before={k: live_payload.get(k) for k in diff_fields},
                    after=_record_type_change_payload(
                        {k: desired_payload.get(k) for k in diff_fields},
                        uid_ref=uid_ref,
                        manifest_name=manifest_name,
                    ),
                )
            )

    for key, live in live_by_key.items():
        if key in matched or key in desired_by_key:
            continue
        marker = _record_type_marker(live) or {}
        uid_ref = marker.get("uid_ref") or _record_type_payload(live).get("uid_ref") or key
        uid_ref = str(uid_ref)
        keeper_uid = _record_type_live_uid(live)
        title = _record_type_title(live)
        before = _record_type_payload(live)
        if not is_accepted_manager(marker.get("manager")):
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type=_RECORD_TYPE_RESOURCE,
                    title=title,
                    keeper_uid=keeper_uid,
                    before=before,
                    reason="unmanaged record type",
                )
            )
            continue
        _check_marker_supported(marker, uid_ref=uid_ref, resource_type=_RECORD_TYPE_RESOURCE)
        if manifest_name and (
            not isinstance(marker.get("manifest"), str)
            or not str(marker.get("manifest")).strip()
            or marker.get("manifest") != manifest_name
        ):
            continue
        if allow_delete:
            changes.append(
                Change(
                    kind=ChangeKind.DELETE,
                    uid_ref=uid_ref,
                    resource_type=_RECORD_TYPE_RESOURCE,
                    title=title,
                    keeper_uid=keeper_uid,
                    before=before,
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type=_RECORD_TYPE_RESOURCE,
                    title=title,
                    keeper_uid=keeper_uid,
                    before=before,
                    reason="managed record type missing from manifest; pass --allow-delete to remove",
                )
            )
    return changes


def _attachment_name(payload: dict[str, Any]) -> str:
    name = payload.get("name")
    if name:
        return str(name)
    source_path = payload.get("source_path")
    if source_path:
        return PurePath(str(source_path)).name
    raise ValueError("attachment missing name")


def _attachment_key(payload: dict[str, Any]) -> tuple[str, str]:
    record_uid_ref = payload.get("record_uid_ref")
    if not record_uid_ref:
        raise ValueError("attachment missing record_uid_ref")
    return (str(record_uid_ref), _attachment_name(payload))


def _attachment_marker(payload: dict[str, Any]) -> dict[str, Any] | None:
    marker = payload.get("marker")
    return marker if isinstance(marker, dict) else None


def _attachment_payload(row: dict[str, Any]) -> dict[str, Any]:
    return _unwrap_row_payload(
        row,
        _ATTACHMENT_PROMOTED_KEYS,
        wrapper_keys=_ATTACHMENT_WRAPPER_KEYS,
    )


def _attachment_uid_ref(
    payload: dict[str, Any],
    marker: dict[str, Any] | None = None,
) -> str | None:
    return _extract_uid_ref(payload, marker)


def _attachment_keeper_uid(live: dict[str, Any]) -> str | None:
    return _live_keeper_uid(
        live,
        ("file_uid", "attachment_uid"),
        fallback_keys=(),
        truthy_only=True,
    )


def _attachment_title(payload: dict[str, Any]) -> str:
    title = payload.get("title") or payload.get("name")
    return str(title) if title else _attachment_name(payload)


def _attachment_field(payload: dict[str, Any], field: str) -> Any:
    if field == "content_hash":
        if "content_hash" in payload:
            return payload["content_hash"]
        if "content_sha256" in payload:
            return payload["content_sha256"]
        return _MISSING
    if field in payload:
        return payload[field]
    return _MISSING


def _attachment_diff_fields(live: dict[str, Any], desired: dict[str, Any]) -> list[str]:
    changed: list[str] = []
    for field in _ATTACHMENT_DIFF_FIELDS:
        desired_value = _attachment_field(desired, field)
        if desired_value is _MISSING:
            continue
        live_value = _attachment_field(live, field)
        if live_value is _MISSING:
            live_value = None
        if live_value != desired_value:
            changed.append(field)
    return changed


def _attachment_diff_payload(payload: dict[str, Any], fields: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for field in fields:
        value = _attachment_field(payload, field)
        out[field] = None if value is _MISSING else value
    return out


def _attachment_change_payload(payload: dict[str, Any], manifest_name: str) -> dict[str, Any]:
    out = dict(payload)
    out["manifest_name"] = manifest_name
    return out


def _attachment_desired_marker(payload: dict[str, Any], manifest_name: str) -> dict[str, Any]:
    return {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "uid_ref": _attachment_uid_ref(payload),
        "manifest": manifest_name,
        "resource_type": _ATTACHMENT_RESOURCE_TYPE,
        "parent_uid_ref": payload.get("record_uid_ref"),
    }


def _attachment_is_managed(marker: dict[str, Any] | None, uid_ref: str | None) -> bool:
    if not marker or not is_accepted_manager(marker.get("manager")):
        return False
    _check_marker_supported(marker, uid_ref=uid_ref, resource_type=_ATTACHMENT_RESOURCE_TYPE)
    return True


def _attachment_manifest_matches(marker: dict[str, Any] | None, manifest_name: str) -> bool:
    marker_manifest = (marker or {}).get("manifest")
    if not manifest_name:
        return True
    return (
        isinstance(marker_manifest, str)
        and bool(marker_manifest.strip())
        and marker_manifest == manifest_name
    )


def _compute_attachment_changes(
    manifest: VaultManifestV1,
    live_attachments: list[dict[str, Any]],
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    manifest_name = _require_vault_manifest_name(manifest_name, manifest)
    desired_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in manifest.attachments:
        payload = dict(raw)
        key = _attachment_key(payload)
        if key in desired_by_key:
            record_uid_ref, name = key
            raise ValueError(
                f"duplicate attachment for record_uid_ref={record_uid_ref!r}, name={name!r}"
            )
        payload["name"] = key[1]
        payload["marker"] = _attachment_desired_marker(payload, manifest_name)
        desired_by_key[key] = payload

    live_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    live_payload_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for live_row in live_attachments:
        payload = _attachment_payload(live_row)
        key = _attachment_key(payload)
        payload["name"] = key[1]
        live_by_key[key] = live_row
        live_payload_by_key[key] = payload

    changes: list[Change] = []
    matched: set[tuple[str, str]] = set()

    for key, desired in desired_by_key.items():
        matched_live = live_by_key.get(key)
        if matched_live is None:
            changes.append(
                Change(
                    kind=ChangeKind.ADD,
                    uid_ref=_attachment_uid_ref(desired),
                    resource_type=_ATTACHMENT_RESOURCE_TYPE,
                    title=_attachment_title(desired),
                    after=_attachment_change_payload(desired, manifest_name),
                )
            )
            continue

        matched.add(key)
        marker = _attachment_marker(matched_live)
        live_payload = live_payload_by_key[key]
        if not _attachment_is_managed(marker, uid_ref=_attachment_uid_ref(desired)):
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=_attachment_uid_ref(desired),
                    resource_type=_ATTACHMENT_RESOURCE_TYPE,
                    title=_attachment_title(desired),
                    keeper_uid=_attachment_keeper_uid(matched_live),
                    before=_attachment_change_payload(live_payload, manifest_name),
                    reason="unmanaged attachment",
                )
            )
            continue

        diff_fields = _attachment_diff_fields(live_payload, desired)
        if diff_fields:
            before = _attachment_diff_payload(live_payload, diff_fields)
            after = _attachment_diff_payload(desired, diff_fields)
            before["manifest_name"] = manifest_name
            after["manifest_name"] = manifest_name
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=_attachment_uid_ref(desired),
                    resource_type=_ATTACHMENT_RESOURCE_TYPE,
                    title=_attachment_title(desired),
                    keeper_uid=_attachment_keeper_uid(matched_live),
                    before=before,
                    after=after,
                )
            )
            continue

        changes.append(
            Change(
                kind=ChangeKind.NOOP,
                uid_ref=_attachment_uid_ref(desired),
                resource_type=_ATTACHMENT_RESOURCE_TYPE,
                title=_attachment_title(desired),
                keeper_uid=_attachment_keeper_uid(matched_live),
            )
        )

    for key, live in live_by_key.items():
        if key in matched:
            continue
        marker = _attachment_marker(live)
        live_payload = live_payload_by_key[key]
        uid_ref = _attachment_uid_ref(live_payload, marker)
        if not _attachment_is_managed(marker, uid_ref=uid_ref):
            changes.append(
                Change(
                    kind=ChangeKind.SKIP,
                    uid_ref=uid_ref,
                    resource_type=_ATTACHMENT_RESOURCE_TYPE,
                    title=_attachment_title(live_payload),
                    keeper_uid=_attachment_keeper_uid(live),
                    before=_attachment_change_payload(live_payload, manifest_name),
                    reason="unmanaged attachment",
                )
            )
            continue
        if not _attachment_manifest_matches(marker, manifest_name):
            continue
        if allow_delete:
            changes.append(
                Change(
                    kind=ChangeKind.DELETE,
                    uid_ref=_attachment_uid_ref(live_payload, marker),
                    resource_type=_ATTACHMENT_RESOURCE_TYPE,
                    title=_attachment_title(live_payload),
                    keeper_uid=_attachment_keeper_uid(live),
                    before=_attachment_change_payload(live_payload, manifest_name),
                )
            )

    return changes


def _defined_keeper_fill(block: dict[str, Any] | None) -> bool:
    return isinstance(block, dict) and bool(block)


def _keeper_fill_marker(live_keeper_fill: dict[str, Any]) -> dict[str, Any] | None:
    return _extract_live_marker(live_keeper_fill, include_custom_fields=False)


def _keeper_fill_keeper_uid(live_keeper_fill: dict[str, Any]) -> str | None:
    return _live_keeper_uid(live_keeper_fill, fallback_keys=("uid",), truthy_only=True)


def _keeper_fill_change(
    *,
    kind: ChangeKind,
    title: str,
    uid_ref: str,
    manifest_name: str,
    keeper_uid: str | None = None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    reason: str | None = None,
    resource_type: str = _KEEPER_FILL_RESOURCE_TYPE,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=title,
        keeper_uid=keeper_uid,
        before=before or {},
        after=after or {},
        reason=reason,
        manifest_name=manifest_name,
    )


def _keeper_fill_setting_key(setting: dict[str, Any]) -> str:
    for field in ("domain", "record_uid_ref"):
        value = setting.get(field)
        if value is not None:
            return str(value)
    return ""


def _keeper_fill_setting_uid_ref(key: str) -> str:
    return f"{_KEEPER_FILL_UID_REF}:{key}"


def _index_keeper_fill_settings(
    settings: Any,
    *,
    side: str,
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if not isinstance(settings, list):
        return out
    for setting in settings:
        if not isinstance(setting, dict):
            continue
        key = _keeper_fill_setting_key(setting)
        if key in out:
            raise ValueError(f"duplicate keeper_fill setting key in {side}: {key!r}")
        out[key] = setting
    return out


def _keeper_fill_setting_diff(
    live_setting: dict[str, Any],
    desired_setting: dict[str, Any],
) -> list[str]:
    changed: list[str] = []
    for key in sorted(set(live_setting) | set(desired_setting)):
        if key in ("domain", "record_uid_ref"):
            continue
        if key not in desired_setting:
            continue
        if live_setting.get(key) != desired_setting.get(key):
            changed.append(key)
    return changed


def _compute_keeper_fill_changes(
    manifest: VaultManifestV1,
    live_keeper_fill: dict[str, Any] | None,
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
) -> list[Change]:
    """Diff the singular tenant KeeperFill sibling block."""
    manifest_name = _require_vault_manifest_name(manifest_name, manifest)
    desired = manifest.keeper_fill
    desired_defined = _defined_keeper_fill(desired)
    live_defined = _defined_keeper_fill(live_keeper_fill)
    live_block = live_keeper_fill or {}

    if not desired_defined and not live_defined:
        return []

    if desired_defined and not live_defined:
        assert desired is not None
        return [
            _keeper_fill_change(
                kind=ChangeKind.CREATE,
                uid_ref=_KEEPER_FILL_UID_REF,
                title="tenant",
                after=desired,
                manifest_name=manifest_name,
            )
        ]

    marker = _keeper_fill_marker(live_block)
    if not desired_defined:
        owned = _owned_by_current_manifest(
            marker,
            uid_ref=_KEEPER_FILL_UID_REF,
            manifest_name=manifest_name,
            resource_type=_KEEPER_FILL_RESOURCE_TYPE,
        )
        if not owned:
            return [
                _keeper_fill_change(
                    kind=ChangeKind.SKIP,
                    uid_ref=_KEEPER_FILL_UID_REF,
                    title="tenant",
                    keeper_uid=_keeper_fill_keeper_uid(live_block),
                    before=live_block,
                    reason="unmanaged keeper_fill",
                    manifest_name=manifest_name,
                )
            ]
        if allow_delete:
            return [
                _keeper_fill_change(
                    kind=ChangeKind.DELETE,
                    uid_ref=_KEEPER_FILL_UID_REF,
                    title="tenant",
                    keeper_uid=_keeper_fill_keeper_uid(live_block),
                    before=live_block,
                    manifest_name=manifest_name,
                )
            ]
        return [
            _keeper_fill_change(
                kind=ChangeKind.CONFLICT,
                uid_ref=_KEEPER_FILL_UID_REF,
                title="tenant",
                keeper_uid=_keeper_fill_keeper_uid(live_block),
                before=live_block,
                reason="managed keeper_fill missing from manifest; pass --allow-delete to remove",
                manifest_name=manifest_name,
            )
        ]

    if marker is None:
        return [
            _keeper_fill_change(
                kind=ChangeKind.SKIP,
                uid_ref=_KEEPER_FILL_UID_REF,
                title="tenant",
                keeper_uid=_keeper_fill_keeper_uid(live_block),
                before=live_block,
                reason="unmanaged keeper_fill",
                manifest_name=manifest_name,
            )
        ]

    manager = marker.get("manager")
    if not isinstance(manager, str) or not manager.strip():
        return [
            _keeper_fill_change(
                kind=ChangeKind.SKIP,
                uid_ref=_KEEPER_FILL_UID_REF,
                title="tenant",
                keeper_uid=_keeper_fill_keeper_uid(live_block),
                before=live_block,
                reason="unmanaged keeper_fill",
                manifest_name=manifest_name,
            )
        ]
    if not is_accepted_manager(manager):
        return [
            _keeper_fill_change(
                kind=ChangeKind.CONFLICT,
                uid_ref=_KEEPER_FILL_UID_REF,
                title="tenant",
                keeper_uid=_keeper_fill_keeper_uid(live_block),
                reason=f"keeper_fill managed by '{manager}', refusing to touch",
                manifest_name=manifest_name,
            )
        ]
    _check_marker_supported(
        marker,
        uid_ref=_KEEPER_FILL_UID_REF,
        resource_type=_KEEPER_FILL_RESOURCE_TYPE,
        live_identifier=_keeper_fill_keeper_uid(live_block),
        require_manager=False,
    )
    marker_manifest = marker.get("manifest")
    if (
        not isinstance(marker_manifest, str)
        or not marker_manifest.strip()
        or (bool(manifest_name) and marker_manifest != manifest_name)
    ):
        return [
            _keeper_fill_change(
                kind=ChangeKind.CONFLICT,
                uid_ref=_KEEPER_FILL_UID_REF,
                title="tenant",
                keeper_uid=_keeper_fill_keeper_uid(live_block),
                reason=(
                    f"keeper_fill managed by manifest {marker_manifest!r}, not {manifest_name!r}"
                ),
                manifest_name=manifest_name,
            )
        ]

    assert desired is not None
    desired_settings = _index_keeper_fill_settings(desired.get("settings"), side="manifest")
    live_settings = _index_keeper_fill_settings(live_block.get("settings"), side="live")

    changes: list[Change] = []
    for key in sorted(desired_settings):
        desired_setting = desired_settings[key]
        live_setting = live_settings.get(key)
        if live_setting is None:
            changes.append(
                _keeper_fill_change(
                    kind=ChangeKind.CREATE,
                    uid_ref=_keeper_fill_setting_uid_ref(key),
                    title=key,
                    after=desired_setting,
                    manifest_name=manifest_name,
                    resource_type=_KEEPER_FILL_SETTING_RESOURCE_TYPE,
                )
            )
            continue
        diff_fields = _keeper_fill_setting_diff(live_setting, desired_setting)
        if diff_fields:
            changes.append(
                _keeper_fill_change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=_keeper_fill_setting_uid_ref(key),
                    title=key,
                    before={field: live_setting.get(field) for field in diff_fields},
                    after={field: desired_setting.get(field) for field in diff_fields},
                    manifest_name=manifest_name,
                    resource_type=_KEEPER_FILL_SETTING_RESOURCE_TYPE,
                )
            )

    for key in sorted(set(live_settings) - set(desired_settings)):
        live_setting = live_settings[key]
        if allow_delete:
            changes.append(
                _keeper_fill_change(
                    kind=ChangeKind.DELETE,
                    uid_ref=_keeper_fill_setting_uid_ref(key),
                    title=key,
                    before=live_setting,
                    manifest_name=manifest_name,
                    resource_type=_KEEPER_FILL_SETTING_RESOURCE_TYPE,
                )
            )
        else:
            changes.append(
                _keeper_fill_change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=_keeper_fill_setting_uid_ref(key),
                    title=key,
                    before=live_setting,
                    reason=(
                        "managed keeper_fill setting missing from manifest; "
                        "pass --allow-delete to remove"
                    ),
                    manifest_name=manifest_name,
                    resource_type=_KEEPER_FILL_SETTING_RESOURCE_TYPE,
                )
            )
    return changes


def _require_vault_manifest_name(manifest_name: str | None, manifest: Any) -> str:
    if isinstance(manifest_name, str) and manifest_name.strip():
        return manifest_name.strip()
    from_manifest = getattr(manifest, "name", None)
    if isinstance(from_manifest, str) and from_manifest.strip():
        return from_manifest.strip()
    raise ValueError(
        "explicit manifest_name is required for keeper-vault.v1 "
        "(unnamed manifests must not share a default owner name)"
    )


def compute_vault_diff(
    manifest: VaultManifestV1,
    live_records: list[LiveRecord],
    *,
    manifest_name: str | None = None,
    allow_delete: bool = False,
    adopt: bool = False,
    live_record_type_defs: list[dict[str, Any]] | None = None,
    live_attachments: list[dict[str, Any]] | None = None,
    live_keeper_fill: dict[str, Any] | None = None,
    trashed_records: list[dict[str, Any]] | None = None,
    trash_observation: TrashObservation | None = None,
) -> list[Change]:
    """Classify vault manifest records vs provider ``LiveRecord`` rows.

    Same semantics as :func:`keeper_manifest.core.diff.compute_diff` for the
    overlapping concerns (foreign marker, adoption, orphans).
    """
    manifest_name = _require_vault_manifest_name(manifest_name, manifest)
    if manifest.shared_folders:
        raise CapabilityError(
            reason="keeper-vault.v1 shared_folders is a Phase 7 feature not yet implemented",
            next_action=(
                "shared_folders support is planned for Phase 7; "
                "organize folders manually via Commander CLI"
            ),
        )
    live_records = _normalise_live_vault_record_types(live_records)
    _raise_live_record_collisions(
        live_records,
        named_uids=frozenset(rec.keeper_uid for rec in manifest.records if rec.keeper_uid),
    )
    changes, matched = _classify_desired_records(
        _desired_vault_records(manifest),
        live_records,
        manifest_name=manifest_name,
        adopt=adopt,
        vault_login_diff=True,
        trashed_records=trashed_records,
        trash_observation=trash_observation,
    )

    changes.extend(
        _classify_orphans(
            live_records,
            matched=matched,
            manifest_name=manifest_name,
            allow_delete=allow_delete,
        )
    )
    if live_record_type_defs is not None:
        changes.extend(
            _compute_record_types_changes(
                manifest,
                live_record_type_defs,
                manifest_name=manifest_name,
                allow_delete=allow_delete,
            )
        )
    if live_attachments is not None:
        changes.extend(
            _compute_attachment_changes(
                manifest,
                live_attachments,
                manifest_name=manifest_name,
                allow_delete=allow_delete,
            )
        )
    if manifest.keeper_fill is not None or live_keeper_fill is not None:
        changes.extend(
            _compute_keeper_fill_changes(
                manifest,
                live_keeper_fill,
                manifest_name=manifest_name,
                allow_delete=allow_delete,
            )
        )
    return changes
