"""Shared low-level helpers used by multiple diff and model modules.

Extracted here to eliminate identical copies that were scattered across
``epm_diff``, ``integrations_events_diff``, ``integrations_identity_diff``,
``ksm_diff``, ``pam_extended_diff``, ``siem_diff`` (``_normalise_value``,
``_field_delta``), ``models_integrations_events``, ``models_k8s_eso``,
``models_ksm``, ``models_siem`` (``_duplicates``),
``saas_rotation_diff``, ``tunnel_diff``, ``connection_profile_diff``
(``_live_rows``), ``integrations_events_diff`` + ``integrations_identity_diff``
(``_block_rows``, ``_roles_from_readback``, ``_role_action_from_readback``), and
``sharing_diff`` + ``vault_diff`` (``_marker_value``).
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any


def _normalise_value(value: Any) -> Any:
    """Recursively sort lists and dict keys so comparisons are order-independent."""
    if isinstance(value, list):
        normalised = [_normalise_value(item) for item in value]
        if all(not isinstance(item, dict | list) for item in normalised):
            return sorted(normalised, key=lambda item: str(item))
        return sorted(normalised, key=lambda item: json.dumps(item, sort_keys=True))
    if isinstance(value, dict):
        return {key: _normalise_value(value[key]) for key in sorted(value)}
    return value


def _field_delta(
    live_payload: dict[str, Any],
    desired_payload: dict[str, Any],
    key_field: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (before, after) dicts containing only keys that changed."""
    keys = sorted(set(live_payload) | set(desired_payload))
    before: dict[str, Any] = {}
    after: dict[str, Any] = {}
    for key in keys:
        if key == key_field:
            continue
        if live_payload.get(key) == desired_payload.get(key):
            continue
        before[key] = live_payload.get(key)
        after[key] = desired_payload.get(key)
    return before, after


def _duplicates(values: list[str]) -> list[str]:
    """Return sorted list of values that appear more than once."""
    seen: set[str] = set()
    dup: set[str] = set()
    for value in values:
        if value in seen:
            dup.add(value)
        seen.add(value)
    return sorted(dup)


def _live_rows(live: Mapping[str, Any] | None) -> list[tuple[str, dict[str, Any]]]:
    """Flatten a live dict-of-dicts into a list of ``(key, row)`` pairs."""
    rows: list[tuple[str, dict[str, Any]]] = []
    if not live:
        return rows
    for key, value in live.items():
        if isinstance(value, Mapping):
            rows.append((str(key), dict(value)))
    return rows


def _block_rows(payload: Mapping[str, Any], block: str) -> list[Any]:
    """Return the rows list for *block* from *payload*, normalising dict/list shapes."""
    rows = payload.get(block) or []
    if isinstance(rows, Mapping):
        return list(rows.values())
    if isinstance(rows, Sequence) and not isinstance(rows, str | bytes | bytearray):
        return list(rows)
    return []


def _role_action_from_readback(value: Any) -> str:
    """Normalise a raw action value from the API to ``'read'`` or ``'read_write'``."""
    text = str(value or "read").strip().lower()
    if text in {"2", "read_write", "read-write", "readwrite", "rw"}:
        return "read_write"
    return "read"


def _roles_from_readback(value: Any) -> list[dict[str, str]]:
    """Parse a live roles field (string, list, or Mapping) into normalised role dicts."""
    if value is None:
        return []
    if isinstance(value, str):
        parts: list[Any] = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        parts = list(value)
    else:
        parts = [value]
    roles: list[dict[str, str]] = []
    for part in parts:
        if isinstance(part, Mapping):
            name = str(
                part.get("name")
                or part.get("role_name")
                or part.get("apiIntegrationTypeName")
                or part.get("api_integration_type_name")
                or ""
            ).upper()
            action = part.get("action", part.get("actionType", part.get("action_type", "read")))
        else:
            text = str(part)
            name, _, action = text.partition(":")
            name = name.upper()
        if not name:
            continue
        roles.append({"name": name, "action": _role_action_from_readback(action)})
    return sorted(roles, key=lambda item: (item["name"], item["action"]))


def _payload_for_delta(
    live_obj: Any,
    desired_obj: Any,
    *,
    normalise_payload: Callable[[str, dict[str, Any]], dict[str, Any]],
    has_readback_only_fields: Callable[[Mapping[str, Any]], bool],
) -> dict[str, Any]:
    """Return live payload trimmed to desired keys before field-delta comparison."""
    if live_obj.block == desired_obj.block and not has_readback_only_fields(live_obj.payload):
        return live_obj.payload
    keys = set(desired_obj.payload) | {"uid_ref", "name"}
    payload = {key: value for key, value in live_obj.payload.items() if key in keys}
    for key, value in desired_obj.payload.items():
        payload.setdefault(key, value)
    payload["uid_ref"] = desired_obj.uid_ref
    return normalise_payload(desired_obj.block, payload)


def _marker_value(value: Any) -> dict[str, Any] | None:
    """Decode a live marker field into a dict, handling str/list/dict shapes."""
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, str):
        from keeper_manifest.core.metadata import decode_marker  # noqa: PLC0415

        return decode_marker(value)
    return None


__all__ = [
    "_normalise_value",
    "_field_delta",
    "_duplicates",
    "_live_rows",
    "_block_rows",
    "_role_action_from_readback",
    "_roles_from_readback",
    "_payload_for_delta",
    "_marker_value",
]
