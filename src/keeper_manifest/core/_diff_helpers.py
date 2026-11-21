"""Compatibility shim aggregating core diff helpers and vault/sharing diff helpers."""

from __future__ import annotations

from keeper_manifest.core.diff_helpers import (
    _block_rows,
    _duplicates,
    _field_delta,
    _live_rows,
    _marker_value,
    _normalise_value,
    _payload_for_delta,
    _role_action_from_readback,
    _roles_from_readback,
)
from keeper_manifest.core.domains.vault._diff_helpers import (
    _DEFAULT_WRAPPER_KEYS,
    MARKER_FIELD_LABEL,
    _check_marker_supported,
    _extract_live_marker,
    _extract_uid_ref,
    _live_keeper_uid,
    _managed_by_manifest,
    _owned_by_current_manifest,
    _unwrap_row_payload,
    _with_encoded_marker,
)

__all__ = [
    "MARKER_FIELD_LABEL",
    "_DEFAULT_WRAPPER_KEYS",
    "_block_rows",
    "_check_marker_supported",
    "_duplicates",
    "_extract_live_marker",
    "_extract_uid_ref",
    "_field_delta",
    "_live_keeper_uid",
    "_live_rows",
    "_managed_by_manifest",
    "_marker_value",
    "_normalise_value",
    "_owned_by_current_manifest",
    "_payload_for_delta",
    "_role_action_from_readback",
    "_roles_from_readback",
    "_unwrap_row_payload",
    "_with_encoded_marker",
]
