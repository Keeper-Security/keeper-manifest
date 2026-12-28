"""Shared vault and sharing diff helpers for marker, UID, and payload handling."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from keeper_manifest.core.diff_helpers import _marker_value
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    MARKER_VERSION,
    encode_marker,
    is_accepted_manager,
    is_primary_marker_label,
)

_DEFAULT_WRAPPER_KEYS: frozenset[str] = frozenset(
    {
        "keeper_uid",
        "folder_uid",
        "shared_folder_uid",
        "share_uid",
        "record_uid",
        "uid",
        "resource_type",
        "title",
        "payload",
        "marker",
        "custom",
        "custom_fields",
    }
)


def _extract_live_marker(
    live_row: Mapping[str, Any],
    *,
    include_custom_fields: bool = True,
) -> dict[str, Any] | None:
    """Extract a decoded manifest ownership marker from *live_row*."""
    marker = _marker_value(live_row.get("marker"))
    if marker:
        return marker

    custom = live_row.get("custom")
    if not custom and include_custom_fields:
        custom = live_row.get("custom_fields")

    if isinstance(custom, Mapping):
        if custom.get("manager") or custom.get("uid_ref"):
            return dict(custom)
        marker = _marker_value(custom.get(MARKER_FIELD_LABEL))
        if marker:
            return marker
        for key, value in custom.items():
            if is_primary_marker_label(key):
                marker = _marker_value(value)
                if marker:
                    return marker
    elif isinstance(custom, list):
        for entry in custom:
            if not isinstance(entry, Mapping):
                continue
            if not is_primary_marker_label(entry.get("label")) and not is_primary_marker_label(
                entry.get("name")
            ):
                continue
            marker = _marker_value(entry.get("value"))
            if marker:
                return marker
    return None


def _check_marker_supported(
    marker: Mapping[str, Any],
    *,
    uid_ref: str | None,
    resource_type: str = "sharing_folder",
    live_identifier: str | None = None,
    require_manager: bool = True,
) -> None:
    """Raise :class:`OwnershipError` when *marker* uses an unsupported marker version."""
    if require_manager and not is_accepted_manager(marker.get("manager")):
        return
    if marker.get("version") not in (None, MARKER_VERSION):
        raise OwnershipError(
            reason=f"marker version {marker.get('version')} not supported by core v{MARKER_VERSION}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            live_identifier=live_identifier,
            next_action="upgrade the declarative core or rewrite the marker",
        )


def _managed_by_manifest(
    marker: Mapping[str, Any] | None,
    *,
    uid_ref: str | None,
    manifest_name: str,
    resource_type: str,
) -> bool:
    """Return ``True`` when *marker* is owned by this manager and matches *manifest_name*."""
    if not marker:
        return False
    _check_marker_supported(marker, uid_ref=uid_ref, resource_type=resource_type)
    if not is_accepted_manager(marker.get("manager")):
        return False
    marker_manifest = marker.get("manifest")
    if not manifest_name:
        return False
    return (
        isinstance(marker_manifest, str)
        and bool(marker_manifest.strip())
        and marker_manifest == manifest_name
    )


def _owned_by_current_manifest(
    marker: Mapping[str, Any] | None,
    *,
    uid_ref: str | None,
    manifest_name: str,
    resource_type: str,
) -> bool:
    """Return ``True`` only when *marker* proves ownership by this manager and *manifest_name*."""
    if not isinstance(marker, Mapping) or not marker:
        return False
    if not is_accepted_manager(marker.get("manager")):
        return False
    _check_marker_supported(marker, uid_ref=uid_ref, resource_type=resource_type)
    marker_manifest = marker.get("manifest")
    if not isinstance(marker_manifest, str) or not marker_manifest.strip():
        return False
    if manifest_name:
        return marker_manifest == manifest_name
    return False


def _live_keeper_uid(
    live_row: Mapping[str, Any],
    extra_keys: tuple[str, ...] = (),
    *,
    fallback_keys: tuple[str, ...] = ("share_uid", "uid"),
    truthy_only: bool = False,
) -> str | None:
    """Extract the live Keeper UID from *live_row* across candidate keys."""
    for key in ("keeper_uid", *extra_keys, *fallback_keys):
        value = live_row.get(key)
        if truthy_only:
            if value:
                return str(value)
        elif value is not None:
            return str(value)
    return None


def _unwrap_row_payload(
    live_row: Mapping[str, Any],
    promoted_keys: Iterable[str] = (),
    *,
    wrapper_keys: Iterable[str] = _DEFAULT_WRAPPER_KEYS,
) -> dict[str, Any]:
    """Unwrap ``live_row['payload']`` (promoting *promoted_keys*) or strip *wrapper_keys*."""
    nested = live_row.get("payload")
    if isinstance(nested, Mapping):
        payload = dict(nested)
        for key in promoted_keys:
            if key in live_row and key not in payload:
                payload[key] = live_row[key]
        return payload

    payload = dict(live_row)
    for key in wrapper_keys:
        payload.pop(key, None)
    return payload


def _extract_uid_ref(
    payload: Mapping[str, Any],
    marker: Mapping[str, Any] | None = None,
) -> str | None:
    """Resolve ``uid_ref`` from *payload* or fallback *marker*."""
    value = payload.get("uid_ref") or (marker or {}).get("uid_ref")
    return str(value) if value else None


def _with_encoded_marker(
    payload: Mapping[str, Any],
    *,
    uid_ref: str | None,
    manifest_name: str,
    resource_type: str,
    parent_uid_ref: str | None = None,
) -> dict[str, Any]:
    """Return a shallow copy of *payload* with an encoded ownership ``marker``."""
    out = dict(payload)
    if uid_ref:
        out["marker"] = encode_marker(
            uid_ref=str(uid_ref),
            manifest=manifest_name,
            resource_type=resource_type,
            parent_uid_ref=parent_uid_ref,
        )
    return out


__all__ = [
    "MARKER_FIELD_LABEL",
    "_DEFAULT_WRAPPER_KEYS",
    "_check_marker_supported",
    "_extract_live_marker",
    "_extract_uid_ref",
    "_live_keeper_uid",
    "_managed_by_manifest",
    "_marker_value",
    "_owned_by_current_manifest",
    "_unwrap_row_payload",
    "_with_encoded_marker",
]
