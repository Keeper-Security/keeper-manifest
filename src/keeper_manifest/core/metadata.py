"""Ownership metadata encoded on Keeper records.

Canonical payload matches METADATA_OWNERSHIP.md:

    {
      "manager": "keeper-pam-declarative",
      "version": "1",
      "uid_ref": "pc.domain-local-admin",
      "manifest": "acme-prod",
      "resource_type": "pamUser",
      "parent_uid_ref": null,
      "first_applied_at": "2026-04-15T18:22:11Z",
      "last_applied_at": "2026-04-16T02:05:44Z",
      "applied_by": "commander/unknown"
    }

Stored as a JSON string in a custom record field labelled
``keeper_declarative_manager`` (single-line text).
"""

from __future__ import annotations

import datetime as _dt
import json
from typing import Any

from keeper_manifest.core.field_names import (
    _field_name_candidates,
    fold_reserved_marker_key,
)

_CANONICAL_MANAGER_NAME = "keeper-manifest"
MANAGER_NAME = _CANONICAL_MANAGER_NAME
LEGACY_MANAGER_NAME = "keeper-pam-declarative"
ACCEPTED_MANAGER_NAMES: frozenset[str] = frozenset({MANAGER_NAME, LEGACY_MANAGER_NAME})
MARKER_VERSION = "1"
MARKER_FIELD_LABEL = "keeper_declarative_manager"

OWNERSHIP_MARKER_LABELS: frozenset[str] = frozenset(
    {
        MARKER_FIELD_LABEL,
        "_keeper_manifest",
        "__keeper_manifest",
        "keeper_manifest",
    }
)

RESERVED_SYSTEM_FIELD_LABELS: frozenset[str] = frozenset(
    {
        *OWNERSHIP_MARKER_LABELS,
        "_keeper_manifest_owner",
        "keeper_declarative_payload",
        "keeper_manifest_policy",
        "keeper_manifest_email",
        "__email_config__",
        "km_policy_payload",
        "__km_mcp_agent_uid",
        "keeper_manifest_sha256",
    }
)
_RESERVED_SYSTEM_FIELD_KEYS: frozenset[str] = frozenset(
    fold_reserved_marker_key(label) for label in RESERVED_SYSTEM_FIELD_LABELS
)
_OWNERSHIP_MARKER_KEYS: frozenset[str] = frozenset(
    fold_reserved_marker_key(label) for label in OWNERSHIP_MARKER_LABELS
)
_PRIMARY_MARKER_KEYS: frozenset[str] = frozenset({fold_reserved_marker_key(MARKER_FIELD_LABEL)})


def _matches_folded_label_set(raw: object, folded_keys: frozenset[str]) -> bool:
    if not isinstance(raw, str):
        return False
    return any(
        fold_reserved_marker_key(candidate) in folded_keys
        for candidate in _field_name_candidates(raw)
    )


def is_reserved_system_label(raw: object) -> bool:
    """Return True when ``raw`` names a reserved system custom-field marker.

    Uses Unicode NFKC + UTS #39 Latin-confusable skeleton folding, trimming,
    full Unicode casefolding, and alphanumeric folding (without rejecting
    invisible/control chars), and recognizes ``$<type>:<label>`` / ``$<label>``
    lookalike forms (checking both sides of ``:``). User-field identity stays
    strictly NFC. Returns ``False`` for non-strings.
    """
    return _matches_folded_label_set(raw, _RESERVED_SYSTEM_FIELD_KEYS)


def is_ownership_marker_label(raw: object) -> bool:
    """Return True when ``raw`` folds to any ownership marker label."""
    return _matches_folded_label_set(raw, _OWNERSHIP_MARKER_KEYS)


def is_primary_marker_label(raw: object) -> bool:
    """Return True when ``raw`` folds to the primary ownership marker label."""
    return _matches_folded_label_set(raw, _PRIMARY_MARKER_KEYS)


def is_accepted_manager(manager: Any, *, expected: str | None = None) -> bool:
    """Return True for current ('keeper-manifest') or legacy ('keeper-pam-declarative') manager IDs.

    When callers or tests override ``MANAGER_NAME`` (e.g. multi-writer isolation with
    custom manager IDs like ``agent-1``), only that exact manager ID is accepted.
    """
    if not isinstance(manager, str) or not manager:
        return False
    active = expected if expected is not None else MANAGER_NAME
    if manager == active:
        return True
    if active == _CANONICAL_MANAGER_NAME and manager == LEGACY_MANAGER_NAME:
        return True
    return False


def encode_marker(
    *,
    uid_ref: str,
    manifest: str,
    resource_type: str,
    parent_uid_ref: str | None = None,
    first_applied_at: str | None = None,
    last_applied_at: str | None = None,
    applied_by: str = "commander/unknown",
) -> dict[str, Any]:
    now = _utc_now()
    first_seen = first_applied_at or now
    return {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "uid_ref": uid_ref,
        "manifest": manifest,
        "resource_type": resource_type,
        "parent_uid_ref": parent_uid_ref,
        "first_applied_at": first_seen,
        "last_applied_at": last_applied_at or first_seen,
        "applied_by": applied_by,
    }


def serialize_marker(marker: dict[str, Any]) -> str:
    return json.dumps(marker, separators=(",", ":"), sort_keys=True)


def decode_marker(raw: str | dict[str, Any] | None) -> dict[str, Any] | None:
    if not raw:
        return None
    if isinstance(raw, dict):
        data: Any = dict(raw)
    else:
        try:
            data = json.loads(raw)
        except (TypeError, ValueError):
            return None
    if not isinstance(data, dict):
        return None
    if not is_accepted_manager(data.get("manager")):
        return data  # still return so diff can flag as foreign-managed
    return data


def utc_timestamp() -> str:
    """Return the current UTC time as an ISO-8601 ``Z``-suffixed string.

    The format matches what :func:`encode_marker` writes into
    ``first_applied_at`` / ``last_applied_at``; exposed as a public
    helper so providers can stamp ``last_applied_at`` without
    round-tripping through :func:`encode_marker` just for the
    timestamp.
    """
    return _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# Backwards-compatible alias; internal-only, will be removed in a future release.
_utc_now = utc_timestamp


__all__ = [
    "ACCEPTED_MANAGER_NAMES",
    "LEGACY_MANAGER_NAME",
    "MANAGER_NAME",
    "MARKER_FIELD_LABEL",
    "MARKER_VERSION",
    "OWNERSHIP_MARKER_LABELS",
    "RESERVED_SYSTEM_FIELD_LABELS",
    "decode_marker",
    "encode_marker",
    "is_accepted_manager",
    "is_ownership_marker_label",
    "is_primary_marker_label",
    "is_reserved_system_label",
    "serialize_marker",
    "utc_timestamp",
]
