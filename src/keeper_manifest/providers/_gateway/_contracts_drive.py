"""Sealed contracts, intents, and readback verifiers for Keeper Drive v3 operations."""

from __future__ import annotations

import binascii
import json
import re
from base64 import urlsafe_b64decode, urlsafe_b64encode
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.core.safe_text import safe_text
from keeper_manifest.providers._gateway._contract_base import (
    _MISSING,
    EffectFieldProjection,
    FolderScopeMode,
    ResultContract,
    SealedIntent,
    SealedOperationContract,
    UncertainWriteEffectError,
    _assert_raw_tenant_matches_scope,
    _normalize_optional_non_empty_str,
    _verify_effect_projections,
    verify_contract_folder_scope,
)
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    _target_folder_arg,
    assert_scope_preserved,
)

_KEEPER_DRIVE_FAMILY = "keeper-drive.v1"
_CANONICAL_DRIVE_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
_VALID_DRIVE_SHARE_ACTIONS: frozenset[str] = frozenset({"grant", "update", "revoke"})
_VALID_DRIVE_OBJECT_ACTIONS: frozenset[str] = frozenset(
    {"create_folder", "create_file", "remove_folder", "remove_file"}
)
_SUCCESSFUL_SHARE_STATUSES: frozenset[str] = frozenset({"SUCCESS", "PENDING_ACCEPT"})
_REVOKE_SHARE_STATUSES: frozenset[str] = frozenset({"SUCCESS"})
_VALID_FOLDER_TYPES: frozenset[Any] = frozenset({None, 0, 1, "UT_NORMAL", "user_folder"})
_FOLDER_KEY_ENCRYPTED_BY_USER = 0
_FOLDER_KEY_ENCRYPTED_BY_PARENT = 1
_ROOT_SENTINEL_ZERO_PREFIX_BYTES = 12

DriveShareAction = Literal["grant", "update", "revoke"]
DriveObjectAction = Literal["create_folder", "create_file", "remove_folder", "remove_file"]


def _is_canonical_drive_uid(value: Any) -> bool:
    return (
        isinstance(value, str)
        and value == value.strip()
        and not value.startswith("-")
        and bool(_CANONICAL_DRIVE_UID_RE.fullmatch(value))
    )


def _require_canonical_drive_uid_strict(value: Any, *, field_name: str) -> str:
    """Require an exact 22-character Keeper Drive UID (no names, flags, spaces, or colons)."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a canonical 22-character Keeper Drive UID string")
    if not value or value != value.strip() or value.startswith("-"):
        raise ValueError(f"{field_name} rejected malformed or option-like UID {value!r}")
    if not _CANONICAL_DRIVE_UID_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a canonical 22-character Keeper Drive UID")
    return value


def _require_non_flag_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a non-empty string")
    if not value or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    cleaned = value.strip()
    if cleaned.startswith("-") or any(ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"{field_name} rejected option-like or control-containing value")
    return cleaned


def _require_grantee_strict(value: Any, *, field_name: str) -> str:
    cleaned = _require_non_flag_str(value, field_name=field_name)
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"{field_name} must not contain whitespace")
    return cleaned


def _assert_drive_scope_and_target_mc(
    scope: ImmutableStartupScope,
    params: Any,
    *,
    target_mc: str | None,
    target_folder_uid: Any = _MISSING,
    label: str,
) -> None:
    """Enforce tenant, MC context, target_mc, and folder-pinning invariants."""
    _ = label
    folder_arg: str | None = None
    if target_folder_uid is not _MISSING:
        folder_arg = _target_folder_arg(target_folder_uid, scope)
    assert_scope_preserved(
        scope,
        params=params,
        target_mc=target_mc,
        target_folder_uid=folder_arg,
    )


def _drive_record_is_owned(params: Any, record_uid: str) -> bool:
    owner_cache = getattr(params, "record_owner_cache", None)
    owner_entry = owner_cache.get(record_uid) if isinstance(owner_cache, Mapping) else None
    if getattr(owner_entry, "owner", None) is True:
        return True
    account = getattr(params, "account_uid_bytes", None)
    account_uid = (
        urlsafe_b64encode(account).rstrip(b"=").decode()
        if isinstance(account, bytes) and account
        else ""
    )
    if not account_uid:
        return False
    nsf_records = getattr(params, "nested_share_records", None)
    if isinstance(nsf_records, Mapping):
        rec_meta = nsf_records.get(record_uid)
        if isinstance(rec_meta, Mapping) and rec_meta.get("user_account_uid") == account_uid:
            return True
    nsf_record_data = getattr(params, "nested_share_record_data", None)
    if isinstance(nsf_record_data, Mapping):
        rec_data = nsf_record_data.get(record_uid)
        if isinstance(rec_data, Mapping) and rec_data.get("user_account_uid") == account_uid:
            return True
    return False


def _verify_drive_record_owned_strict(
    params: Any,
    record_uid: str,
    *,
    label: str,
    uid_ref: str | None = None,
    resource_type: str | None = None,
) -> None:
    """Fail closed with ``OwnershipError`` unless live params prove Drive record ownership."""
    _ = (uid_ref, resource_type)
    if not _is_canonical_drive_uid(record_uid):
        raise ValueError(f"{label}: requires a canonical 22-character Keeper Drive record UID")
    if params is None or not _drive_record_is_owned(params, record_uid):
        raise OwnershipError(
            reason=f"{label} refused: native record ownership is unverified for {record_uid!r}",
            live_identifier=record_uid,
            next_action="mutate only Keeper Drive records owned by the authenticated account",
        )


def _drive_folder_is_owned(params: Any, folder_uid: str) -> bool:
    nsf_folders = getattr(params, "nested_share_folders", None)
    if not isinstance(nsf_folders, Mapping):
        return False
    folder_meta = nsf_folders.get(folder_uid)
    if not isinstance(folder_meta, Mapping):
        return False
    if folder_meta.get("is_owner") is True:
        return True
    account = getattr(params, "account_uid_bytes", None)
    account_uid = (
        urlsafe_b64encode(account).rstrip(b"=").decode()
        if isinstance(account, bytes) and account
        else ""
    )
    if account_uid and folder_meta.get("owner_account_uid") == account_uid:
        return True
    current_user = str(getattr(params, "user", None) or "").strip().casefold()
    owner_user = str(folder_meta.get("owner_username") or "").strip().casefold()
    if current_user and owner_user and owner_user == current_user:
        return True
    return False


def _verify_drive_folder_owned_strict(
    params: Any,
    folder_uid: str,
    *,
    label: str,
    uid_ref: str | None = None,
    resource_type: str | None = None,
) -> None:
    """Fail closed with ``OwnershipError`` unless live params prove Drive folder ownership."""
    _ = (uid_ref, resource_type)
    if not _is_canonical_drive_uid(folder_uid):
        raise ValueError(f"{label}: requires a canonical 22-character Keeper Drive folder UID")
    if params is None or not _drive_folder_is_owned(params, folder_uid):
        raise OwnershipError(
            reason=f"{label} refused: native folder ownership is unverified for {folder_uid!r}",
            live_identifier=folder_uid,
            next_action="mutate only Keeper Drive folders owned by the authenticated account",
        )


def _is_verified_root_folder_sentinel(
    params: Any,
    folder_uid: str,
    actual_parent: str,
) -> bool:
    """Return True only when *actual_parent* is a verified Keeper Drive root sentinel."""
    if not _is_canonical_drive_uid(actual_parent):
        return False
    try:
        raw_parent = urlsafe_b64decode(actual_parent + "==")
    except (ValueError, binascii.Error):
        return False
    if (
        len(raw_parent) != 16
        or urlsafe_b64encode(raw_parent).rstrip(b"=").decode() != actual_parent
        or raw_parent[:_ROOT_SENTINEL_ZERO_PREFIX_BYTES]
        != b"\x00" * _ROOT_SENTINEL_ZERO_PREFIX_BYTES
        or raw_parent == b"\x00" * 16
    ):
        return False
    for cache_attr in (
        "nested_share_folders",
        "folder_cache",
        "subfolder_cache",
        "shared_folder_cache",
    ):
        cache = getattr(params, cache_attr, None)
        if isinstance(cache, Mapping) and actual_parent in cache:
            return False
    folder_keys_cache = getattr(params, "nested_share_folder_keys", None)
    if not isinstance(folder_keys_cache, Mapping) or actual_parent in folder_keys_cache:
        return False
    account = getattr(params, "account_uid_bytes", None)
    if not isinstance(account, bytes) or not account:
        return False
    account_uid = urlsafe_b64encode(account).rstrip(b"=").decode()
    folder_keys = folder_keys_cache.get(folder_uid)
    if not isinstance(folder_keys, (list, tuple)) or not folder_keys:
        return False
    has_user_key = False
    for fk in folder_keys:
        if not isinstance(fk, Mapping):
            return False
        key_type = fk.get("key_type")
        if not isinstance(key_type, int) or isinstance(key_type, bool):
            return False
        fk_parent = fk.get("parent_uid")
        if key_type == _FOLDER_KEY_ENCRYPTED_BY_PARENT or fk_parent == actual_parent:
            return False
        if key_type == _FOLDER_KEY_ENCRYPTED_BY_USER:
            if fk_parent != account_uid:
                return False
            has_user_key = True
    return has_user_key


def _share_result_message(result: Any) -> str:
    if isinstance(result, Mapping):
        if result.get("message"):
            return str(result["message"])
        statuses = result.get("results")
        if isinstance(statuses, list) and statuses:
            messages = [
                str(item.get("message"))
                for item in statuses
                if isinstance(item, Mapping) and item.get("message")
            ]
            if messages:
                return "; ".join(messages)
    return "Commander returned unsuccessful share status"


def _share_result_success(
    result: Any,
    *,
    expected_record_uid: str | None = None,
    allow_pending: bool = True,
) -> bool:
    if not isinstance(result, Mapping) or result.get("success") is not True:
        return False
    statuses = result.get("results")
    if not isinstance(statuses, list) or not statuses:
        return False
    expected_uid: str | None = None
    if expected_record_uid is not None:
        if not isinstance(expected_record_uid, str) or not expected_record_uid.strip():
            return False
        expected_uid = expected_record_uid.strip()
    allowed_statuses = _SUCCESSFUL_SHARE_STATUSES if allow_pending else _REVOKE_SHARE_STATUSES
    for item in statuses:
        if not isinstance(item, Mapping):
            return False
        if item.get("success") is not True:
            return False
        status = item.get("status")
        if not isinstance(status, str) or status.strip() not in allowed_statuses:
            return False
        row_uid = item.get("record_uid")
        if not isinstance(row_uid, str) or not row_uid.strip():
            return False
        if expected_uid is not None and row_uid.strip() != expected_uid:
            return False
    return True


def _validate_create_result_strict(
    result: Any,
    *,
    uid_key: str,
    expected_status: str,
    command: str,
    uid_ref: str | None,
    resource_type: str | None,
    label: str,
) -> str:
    if not isinstance(result, Mapping):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 {label} create returned unexpected non-mapping result "
                f"({type(result).__name__})"
            ),
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"inspect live Keeper Drive state before retrying {label} create",
        )
    if result.get("success") is not True:
        raw_status = str(result.get("status") or "unknown")
        safe_status = safe_text(redact_command_output(None, raw_status), mode="plain")
        raw_msg = str(result.get("message") or "").strip()
        msg_suffix = (
            f": {safe_text(redact_command_output(None, raw_msg), mode='plain')}" if raw_msg else ""
        )
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 {label} create failed with status {safe_status!r}{msg_suffix}",
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"verify permissions and destination before retrying {label} create",
        )
    status = result.get("status")
    if status != expected_status:
        safe_status = safe_text(redact_command_output(None, str(status or "missing")), mode="plain")
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 {label} create returned unexpected status {safe_status!r} "
                f"(expected {expected_status!r})"
            ),
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"inspect live Keeper Drive state before retrying {label} create",
        )
    results_list = result.get("results")
    if results_list is not None:
        if not isinstance(results_list, list) or len(results_list) != 1:
            raise UncertainWriteEffectError(
                reason=(
                    f"keeper-drive.v1 {label} create returned ambiguous results list "
                    f"(expected 1 entry)"
                ),
                uid_ref=uid_ref or "",
                resource_type=resource_type,
                next_action=f"inspect live Keeper Drive state before retrying {label} create",
            )
    raw_uid = result.get(uid_key)
    if not isinstance(raw_uid, str) or not _is_canonical_drive_uid(raw_uid):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 {label} create did not return a canonical 22-character {uid_key}"
            ),
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"inspect live Keeper Drive state before retrying {label} create",
        )
    return raw_uid


def _assert_remove_confirmed_strict(
    result: Any,
    *,
    command: str,
    target_uid: str,
    uid_ref: str | None,
    resource_type: str | None,
    label: str,
    uid_key: str,
) -> None:
    if not isinstance(result, Mapping) or result.get("confirmed") is not True:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 {label} delete for {target_uid!r} was not confirmed by Commander",
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"inspect Keeper Drive {label} removal preview status before retrying",
        )
    previews = result.get("preview_results")
    if not isinstance(previews, list) or not previews:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 {label} delete for {target_uid!r} returned empty "
                "or invalid preview_results"
            ),
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"inspect Keeper Drive {label} removal preview status before retrying",
        )
    if len(previews) != 1:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 {label} delete for {target_uid!r} returned "
                f"{len(previews)} preview_results entries (expected 1)"
            ),
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"inspect Keeper Drive {label} removal preview status before retrying",
        )
    entry = previews[0]
    if not isinstance(entry, Mapping):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 {label} delete for {target_uid!r} returned non-mapping "
                "preview_results entry"
            ),
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"inspect Keeper Drive {label} removal preview status before retrying",
        )
    status = entry.get("status")
    if status != "REMOVE_STATUS_SUCCESS":
        safe_status = safe_text(
            redact_command_output(None, str(status or "unknown")),
            mode="plain",
        )
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 {label} delete for {target_uid!r} failed "
                f"with status {safe_status!r}"
            ),
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=(
                f"verify ownership and Keeper Drive permissions before retrying {label} delete"
            ),
        )
    if entry.get(uid_key) != target_uid:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 {label} delete preview_results {uid_key} did not match "
                f"target {target_uid!r}"
            ),
            uid_ref=uid_ref or "",
            resource_type=resource_type,
            next_action=f"inspect Keeper Drive {label} removal preview status before retrying",
        )


def _drive_object_command_name(action: DriveObjectAction) -> str:
    return {
        "create_folder": "create_folder_v3",
        "create_file": "create_record_v3",
        "remove_folder": "remove_folder_v3",
        "remove_file": "remove_record_v3",
    }[action]


def _drive_share_command_name(action: DriveShareAction) -> str:
    return {
        "grant": "share_record_v3",
        "update": "update_record_share_v3",
        "revoke": "unshare_record_v3",
    }[action]


def _drive_object_lease_target(intent: DriveObjectMutateIntent) -> str:
    if intent.action in {"remove_folder", "remove_file"}:
        assert intent.target_uid is not None
        return intent.target_uid
    assert intent.name is not None
    return intent.uid_ref or intent.name


def _drive_canonical_bytes(intent: DriveShareMutateIntent | DriveObjectMutateIntent) -> bytes:
    if isinstance(intent, DriveShareMutateIntent):
        payload: dict[str, Any] = {
            "action": intent.action,
            "target_uid": intent.target_uid,
            "grantee": intent.grantee,
            "expected_role_type": intent.expected_role_type,
            "allow_pending": intent.allow_pending,
            "target_mc": intent.target_mc,
        }
    else:
        payload = {
            "action": intent.action,
            "target_uid": intent.target_uid,
            "name": intent.name,
            "folder_uid": intent.folder_uid,
            "target_mc": intent.target_mc,
        }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# Readback Snapshot Types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class DriveShareReadbackSnapshot:
    """Typed readback snapshot from ``get_record_accesses_v3`` after a Drive share mutation."""

    params: Any
    payload: Any


@dataclass(frozen=True, kw_only=True)
class DriveObjectReadbackSnapshot:
    """Typed readback snapshot from ``sync_down`` after a Drive folder/file mutation."""

    params: Any
    target_uid: str


# ---------------------------------------------------------------------------
# 1. DriveShareMutateIntent (drive.share.mutate)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class DriveShareMutateIntent(SealedIntent):
    """Typed intent for Keeper Drive v3 direct ``AT_USER`` share grant/update/revoke."""

    action: DriveShareAction
    target_uid: str
    grantee: str
    expected_role_type: int | None = None
    allow_pending: bool = True
    target_mc: str | None = None
    uid_ref: str | None = None
    resource_type: str = "keeper_drive_share"
    family: str = _KEEPER_DRIVE_FAMILY

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or self.action not in _VALID_DRIVE_SHARE_ACTIONS:
            raise ValueError(
                f"DriveShareMutateIntent.action must be one of {sorted(_VALID_DRIVE_SHARE_ACTIONS)}"
            )
        object.__setattr__(
            self,
            "target_uid",
            _require_canonical_drive_uid_strict(self.target_uid, field_name="target_uid"),
        )
        object.__setattr__(
            self,
            "grantee",
            _require_grantee_strict(self.grantee, field_name="grantee"),
        )
        if not isinstance(self.allow_pending, bool):
            raise TypeError("DriveShareMutateIntent.allow_pending must be a bool")
        if self.action == "revoke":
            if self.expected_role_type is not None:
                raise ValueError("DriveShareMutateIntent revoke requires expected_role_type=None")
            if self.allow_pending is not False:
                raise ValueError("DriveShareMutateIntent revoke requires allow_pending=False")
        else:
            if (
                isinstance(self.expected_role_type, bool)
                or not isinstance(self.expected_role_type, int)
                or self.expected_role_type <= 0
            ):
                raise ValueError(
                    "DriveShareMutateIntent grant/update requires positive int expected_role_type"
                )
        if self.target_mc is not None:
            object.__setattr__(
                self,
                "target_mc",
                _require_non_flag_str(self.target_mc, field_name="target_mc"),
            )
        object.__setattr__(
            self,
            "uid_ref",
            _normalize_optional_non_empty_str(self.uid_ref, field_name="uid_ref"),
        )
        object.__setattr__(
            self,
            "resource_type",
            _require_non_flag_str(self.resource_type, field_name="resource_type"),
        )
        object.__setattr__(
            self,
            "family",
            _require_non_flag_str(self.family, field_name="family"),
        )


def _build_drive_share_cmd(intent: DriveShareMutateIntent) -> tuple[str, ...]:
    return (
        _drive_share_command_name(intent.action),
        intent.target_uid,
        intent.grantee,
    )


def _precondition_drive_share(
    intent: DriveShareMutateIntent,
    scope: ImmutableStartupScope,
    params: Any,
) -> None:
    _assert_drive_scope_and_target_mc(
        scope,
        params,
        target_mc=intent.target_mc,
        label="drive.share.mutate",
    )
    _verify_drive_record_owned_strict(
        params,
        intent.target_uid,
        label=f"keeper-drive.v1 {_drive_share_command_name(intent.action)}",
        uid_ref=intent.uid_ref,
        resource_type=intent.resource_type,
    )
    verify_contract_folder_scope(DRIVE_SHARE_MUTATE_CONTRACT, intent, scope, params)


def _resolve_drive_share_target_id(intent: DriveShareMutateIntent, write_output: Any) -> str:
    cmd = _drive_share_command_name(intent.action)
    action_label = "delete" if intent.action == "revoke" else "apply"
    if write_output is None or (
        isinstance(write_output, (str, bytes, list, tuple, dict, set)) and len(write_output) == 0
    ):
        raise UncertainWriteEffectError(
            reason=f"keeper-drive.v1 share {action_label} returned missing or empty status",
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        )
    if not _share_result_success(
        write_output,
        expected_record_uid=intent.target_uid,
        allow_pending=intent.allow_pending,
    ):
        safe_msg = safe_text(
            redact_command_output(None, _share_result_message(write_output)),
            mode="plain",
        )
        raise CapabilityError.from_command(
            family=intent.family,
            command=cmd,
            reason=f"keeper-drive.v1 share {action_label} failed: {safe_msg}",
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="inspect Commander Keeper Drive share status for the grantee",
        )
    return intent.target_uid


def _extract_direct_user_matches(
    payload: Any,
    *,
    intent: DriveShareMutateIntent,
    record_uid: str,
) -> list[dict[str, Any]]:
    cmd = _drive_share_command_name(intent.action)
    expect_present = intent.action != "revoke"
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, Mapping):
        forbidden = payload.get("forbidden_records")
        if isinstance(forbidden, list) and record_uid in forbidden:
            raise UncertainWriteEffectError(
                reason=(
                    f"keeper-drive.v1 {cmd} post-write readback reported {record_uid!r} as "
                    "forbidden; state is uncertain (do not auto-retry)"
                ),
                uid_ref=intent.uid_ref or "",
                resource_type=intent.resource_type,
                next_action="inspect Keeper Drive record access state manually before retrying",
            )
        raw_rows = payload.get("record_accesses")
        if not isinstance(raw_rows, list):
            raise UncertainWriteEffectError(
                reason=(
                    f"keeper-drive.v1 {cmd} post-write readback missing record_accesses list; "
                    "state is uncertain (do not auto-retry)"
                ),
                uid_ref=intent.uid_ref or "",
                resource_type=intent.resource_type,
                next_action="inspect Keeper Drive record access state manually before retrying",
            )
        rows = raw_rows
    else:
        raise UncertainWriteEffectError(
            reason=(
                f"keeper-drive.v1 {cmd} post-write readback returned invalid payload; "
                "state is uncertain (do not auto-retry)"
            ),
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        )

    target = intent.grantee.strip().casefold()
    direct_matches: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            raise UncertainWriteEffectError(
                reason=(
                    f"keeper-drive.v1 {cmd} post-write readback contained malformed access "
                    "entry; state is uncertain (do not auto-retry)"
                ),
                uid_ref=intent.uid_ref or "",
                resource_type=intent.resource_type,
                next_action="inspect Keeper Drive record access state manually before retrying",
            )
        if str(row.get("record_uid") or "") != record_uid:
            continue
        if expect_present:
            if (
                row.get("owner") is not False
                or row.get("inherited") is not False
                or row.get("denied_access") is not False
            ):
                continue
        elif (
            row.get("owner") is True
            or row.get("inherited") is True
            or row.get("denied_access") is True
        ):
            continue
        accessor = str(row.get("accessor_name") or "").strip().casefold()
        access_type = row.get("access_type")
        if not expect_present and access_type == "AT_USER" and not accessor:
            raise UncertainWriteEffectError(
                reason=(
                    f"keeper-drive.v1 {cmd} post-write readback contained blank "
                    f"accessor_name on {record_uid!r}; state is uncertain (do not auto-retry)"
                ),
                uid_ref=intent.uid_ref or "",
                resource_type=intent.resource_type,
                next_action="inspect Keeper Drive record access state manually before retrying",
            )
        if accessor != target:
            continue
        if not expect_present and (not isinstance(access_type, str) or not access_type.strip()):
            raise UncertainWriteEffectError(
                reason=(
                    f"keeper-drive.v1 {cmd} post-write readback omitted access_type for "
                    f"grantee {intent.grantee!r} on {record_uid!r}; "
                    "state is uncertain (do not auto-retry)"
                ),
                uid_ref=intent.uid_ref or "",
                resource_type=intent.resource_type,
                next_action="inspect Keeper Drive record access state manually before retrying",
            )
        if access_type == "AT_USER":
            direct_matches.append(dict(row))
    return direct_matches


def _extract_drive_share_matches_projection(
    ctx: Mapping[str, Any],
    intent: DriveShareMutateIntent,
    target_id: str,
    raw: Any,
) -> Any:
    if not isinstance(raw, DriveShareReadbackSnapshot):
        return _MISSING
    matches = _extract_direct_user_matches(raw.payload, intent=intent, record_uid=target_id)
    if isinstance(ctx, dict):
        ctx["direct_matches"] = matches
    return matches


def _compare_drive_share_grantee(
    _requested_grantee: str,
    observed_matches: Any,
    intent: DriveShareMutateIntent,
    _ctx: Mapping[str, Any],
) -> bool:
    if not isinstance(observed_matches, list):
        return False
    if intent.action == "revoke":
        return len(observed_matches) == 0
    return len(observed_matches) == 1


def _extract_drive_share_role_projection(
    ctx: Mapping[str, Any],
    intent: DriveShareMutateIntent,
    target_id: str,
    raw: Any,
) -> Any:
    matches = ctx.get("direct_matches")
    if not isinstance(matches, list):
        if not isinstance(raw, DriveShareReadbackSnapshot):
            return _MISSING
        matches = _extract_direct_user_matches(raw.payload, intent=intent, record_uid=target_id)
    if len(matches) != 1:
        return _MISSING
    role = matches[0].get("access_role_type")
    if isinstance(role, bool) or not isinstance(role, int):
        return _MISSING
    return role


def _compare_drive_share_role(
    requested_role: int,
    observed_role: Any,
    _intent: DriveShareMutateIntent,
    _ctx: Mapping[str, Any],
) -> bool:
    return (
        not isinstance(observed_role, bool)
        and isinstance(observed_role, int)
        and observed_role == requested_role
    )


_DRIVE_SHARE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="grantee",
        readback_key="get_record_accesses_v3.record_accesses[AT_USER]",
        is_requested=lambda _intent: True,
        extract=_extract_drive_share_matches_projection,
        compare=_compare_drive_share_grantee,
        description=(
            "Exact single direct AT_USER share for grant/update or zero direct AT_USER "
            "shares for revoke"
        ),
    ),
    EffectFieldProjection(
        intent_field="expected_role_type",
        readback_key="get_record_accesses_v3.record_accesses[AT_USER].access_role_type",
        is_requested=lambda intent: intent.action in {"grant", "update"},
        extract=_extract_drive_share_role_projection,
        compare=_compare_drive_share_role,
        description="Exact integer access_role_type matching requested permission",
    ),
)


def _verify_drive_share_raw(
    intent: DriveShareMutateIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, DriveShareReadbackSnapshot):
        raise UncertainWriteEffectError(
            reason="drive.share.mutate: missing typed DriveShareReadbackSnapshot",
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        )
    if target_uid != intent.target_uid:
        raise UncertainWriteEffectError(
            reason=(
                f"drive.share.mutate: readback target {target_uid!r} did not match "
                f"intent target {intent.target_uid!r}"
            ),
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        )
    _assert_raw_tenant_matches_scope(raw.params, scope, label="drive.share.mutate")
    _assert_drive_scope_and_target_mc(
        scope,
        raw.params,
        target_mc=intent.target_mc,
        label="drive.share.mutate",
    )
    ctx: dict[str, Any] = {}
    _verify_effect_projections(
        DRIVE_SHARE_MUTATE_CONTRACT,
        intent,
        target_uid,
        ctx,
        raw,
    )


# ---------------------------------------------------------------------------
# 2. DriveObjectMutateIntent (drive.object.mutate)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class DriveObjectMutateIntent(SealedIntent):
    """Typed intent for Keeper Drive v3 folder/file create and remove operations."""

    action: DriveObjectAction
    target_uid: str | None = None
    name: str | None = None
    folder_uid: str | None = None
    target_mc: str | None = None
    uid_ref: str | None = None
    resource_type: str = "keeper_drive_object"
    family: str = _KEEPER_DRIVE_FAMILY

    def __post_init__(self) -> None:
        if not isinstance(self.action, str) or self.action not in _VALID_DRIVE_OBJECT_ACTIONS:
            raise ValueError(
                "DriveObjectMutateIntent.action must be one of "
                f"{sorted(_VALID_DRIVE_OBJECT_ACTIONS)}"
            )
        if self.action in {"remove_folder", "remove_file"}:
            if self.target_uid is None:
                raise ValueError(
                    f"DriveObjectMutateIntent {self.action} requires canonical target_uid"
                )
            object.__setattr__(
                self,
                "target_uid",
                _require_canonical_drive_uid_strict(self.target_uid, field_name="target_uid"),
            )
            if self.action == "remove_file":
                if self.folder_uid is None:
                    raise ValueError(
                        "DriveObjectMutateIntent remove_file requires exact parent folder_uid "
                        "(Commander owner-trash refuses record_uid alone)"
                    )
                object.__setattr__(
                    self,
                    "folder_uid",
                    _require_canonical_drive_uid_strict(self.folder_uid, field_name="folder_uid"),
                )
            elif self.folder_uid is not None:
                raise ValueError(
                    "DriveObjectMutateIntent remove_folder must not specify folder_uid"
                )
            if self.name is not None:
                object.__setattr__(
                    self,
                    "name",
                    _normalize_optional_non_empty_str(self.name, field_name="name"),
                )
        else:
            if self.target_uid is not None:
                raise ValueError(
                    f"DriveObjectMutateIntent {self.action} must not specify target_uid"
                )
            object.__setattr__(
                self,
                "name",
                _require_non_flag_str(self.name, field_name="name"),
            )
            if self.folder_uid is not None:
                if not isinstance(self.folder_uid, str):
                    raise TypeError("folder_uid must be a canonical 22-character Keeper Drive UID")
                # Preserve "" (empty string) verbatim so authority.py rejects it with
                # PermissionError on folder-pinned sessions rather than normalizing to None.
                if self.folder_uid != "":
                    object.__setattr__(
                        self,
                        "folder_uid",
                        _require_canonical_drive_uid_strict(
                            self.folder_uid, field_name="folder_uid"
                        ),
                    )
        if self.target_mc is not None:
            object.__setattr__(
                self,
                "target_mc",
                _require_non_flag_str(self.target_mc, field_name="target_mc"),
            )
        object.__setattr__(
            self,
            "uid_ref",
            _normalize_optional_non_empty_str(self.uid_ref, field_name="uid_ref"),
        )
        object.__setattr__(
            self,
            "resource_type",
            _require_non_flag_str(self.resource_type, field_name="resource_type"),
        )
        object.__setattr__(
            self,
            "family",
            _require_non_flag_str(self.family, field_name="family"),
        )


def _build_drive_object_cmd(intent: DriveObjectMutateIntent) -> tuple[str, ...]:
    cmd = _drive_object_command_name(intent.action)
    if intent.action == "remove_file":
        return (cmd, str(intent.target_uid), str(intent.folder_uid))
    if intent.action == "remove_folder":
        return (cmd, str(intent.target_uid))
    if intent.folder_uid:
        return (cmd, str(intent.name), str(intent.folder_uid))
    return (cmd, str(intent.name))


def _precondition_drive_object(
    intent: DriveObjectMutateIntent,
    scope: ImmutableStartupScope,
    params: Any,
) -> None:
    folder_check: Any = _MISSING
    if intent.action in {"create_folder", "create_file", "remove_file"}:
        folder_check = intent.folder_uid
    _assert_drive_scope_and_target_mc(
        scope,
        params,
        target_mc=intent.target_mc,
        target_folder_uid=folder_check,
        label="drive.object.mutate",
    )
    if intent.action in {"create_folder", "create_file"} and intent.folder_uid == "":
        raise ValueError("folder_uid must be None or a canonical 22-character Keeper Drive UID")
    if intent.action == "remove_file":
        assert intent.target_uid is not None
        _verify_drive_record_owned_strict(
            params,
            intent.target_uid,
            label="keeper-drive.v1 remove_record_v3",
            uid_ref=intent.uid_ref,
            resource_type=intent.resource_type,
        )
    elif intent.action == "remove_folder":
        assert intent.target_uid is not None
        _verify_drive_folder_owned_strict(
            params,
            intent.target_uid,
            label="keeper-drive.v1 remove_folder_v3",
            uid_ref=intent.uid_ref,
            resource_type=intent.resource_type,
        )
    verify_contract_folder_scope(DRIVE_OBJECT_MUTATE_CONTRACT, intent, scope, params)


def _resolve_drive_object_target_id(intent: DriveObjectMutateIntent, write_output: Any) -> str:
    cmd = _drive_object_command_name(intent.action)
    if intent.action == "create_folder":
        return _validate_create_result_strict(
            write_output,
            uid_key="folder_uid",
            expected_status="SUCCESS",
            command=cmd,
            uid_ref=intent.uid_ref,
            resource_type=intent.resource_type,
            label="folder",
        )
    if intent.action == "create_file":
        return _validate_create_result_strict(
            write_output,
            uid_key="record_uid",
            expected_status="RS_SUCCESS",
            command=cmd,
            uid_ref=intent.uid_ref,
            resource_type=intent.resource_type,
            label="file",
        )
    assert intent.target_uid is not None
    if write_output is None or (
        isinstance(write_output, (str, bytes, list, tuple, dict, set)) and len(write_output) == 0
    ):
        label = "file" if intent.action == "remove_file" else "folder"
        raise UncertainWriteEffectError(
            reason=f"keeper-drive.v1 {label} delete returned missing or empty status",
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action=f"inspect live Keeper Drive {label} state by exact UID before retrying",
        )
    if intent.action == "remove_file":
        _assert_remove_confirmed_strict(
            write_output,
            command=cmd,
            target_uid=intent.target_uid,
            uid_ref=intent.uid_ref,
            resource_type=intent.resource_type,
            label="file",
            uid_key="record_uid",
        )
        return intent.target_uid
    _assert_remove_confirmed_strict(
        write_output,
        command=cmd,
        target_uid=intent.target_uid,
        uid_ref=intent.uid_ref,
        resource_type=intent.resource_type,
        label="folder",
        uid_key="folder_uid",
    )
    return intent.target_uid


def _extract_drive_object_uid_projection(
    _ctx: Mapping[str, Any],
    intent: DriveObjectMutateIntent,
    target_id: str,
    raw: Any,
) -> Any:
    if not isinstance(raw, DriveObjectReadbackSnapshot):
        return _MISSING
    params = raw.params
    if intent.action == "remove_folder":
        folders = getattr(params, "nested_share_folders", None)
        if not isinstance(folders, Mapping):
            return _MISSING
        return "present" if target_id in folders else "absent"
    if intent.action == "remove_file":
        records = getattr(params, "nested_share_records", None)
        memberships = getattr(params, "nested_share_folder_records", None)
        if not isinstance(records, Mapping) or not isinstance(memberships, Mapping):
            return _MISSING
        if target_id in records:
            return "present"
        if any(
            isinstance(rec_uids, (set, frozenset, list, tuple)) and target_id in rec_uids
            for rec_uids in memberships.values()
        ):
            return "present"
        return "absent"
    return target_id


def _compare_drive_object_uid(
    requested_target_uid: str | None,
    observed: Any,
    intent: DriveObjectMutateIntent,
    _ctx: Mapping[str, Any],
) -> bool:
    if intent.action in {"remove_folder", "remove_file"}:
        return observed == "absent"
    _ = requested_target_uid
    return isinstance(observed, str) and _is_canonical_drive_uid(observed)


def _extract_drive_object_name_projection(
    _ctx: Mapping[str, Any],
    intent: DriveObjectMutateIntent,
    target_id: str,
    raw: Any,
) -> Any:
    if not isinstance(raw, DriveObjectReadbackSnapshot):
        return _MISSING
    params = raw.params
    if intent.action == "create_folder":
        folders = getattr(params, "nested_share_folders", None)
        if not isinstance(folders, Mapping):
            return _MISSING
        records = getattr(params, "nested_share_records", None)
        if isinstance(records, Mapping) and target_id in records:
            return _MISSING
        meta = folders.get(target_id)
        if not isinstance(meta, Mapping):
            return _MISSING
        if meta.get("folder_type") not in _VALID_FOLDER_TYPES:
            return _MISSING
        name = meta.get("name")
        return name if isinstance(name, str) else _MISSING
    if intent.action == "create_file":
        records = getattr(params, "nested_share_records", None)
        if not isinstance(records, Mapping) or not isinstance(records.get(target_id), Mapping):
            return _MISSING
        folders = getattr(params, "nested_share_folders", None)
        if isinstance(folders, Mapping) and target_id in folders:
            return _MISSING
        data_map = getattr(params, "nested_share_record_data", None)
        data_entry = data_map.get(target_id) if isinstance(data_map, Mapping) else None
        data_json = data_entry.get("data_json") if isinstance(data_entry, Mapping) else None
        if not isinstance(data_json, Mapping) or data_json.get("type") != "file":
            return _MISSING
        title = data_json.get("title")
        return title if isinstance(title, str) else _MISSING
    return _MISSING


def _compare_drive_object_name(
    requested_name: str,
    observed_name: Any,
    _intent: DriveObjectMutateIntent,
    _ctx: Mapping[str, Any],
) -> bool:
    return isinstance(observed_name, str) and observed_name == requested_name


def _extract_drive_object_folder_projection(
    _ctx: Mapping[str, Any],
    intent: DriveObjectMutateIntent,
    target_id: str,
    raw: Any,
) -> Any:
    if not isinstance(raw, DriveObjectReadbackSnapshot):
        return _MISSING
    params = raw.params
    if intent.action == "create_folder":
        folders = getattr(params, "nested_share_folders", None)
        if not isinstance(folders, Mapping):
            return _MISSING
        meta = folders.get(target_id)
        if not isinstance(meta, Mapping):
            return _MISSING
        return meta.get("parent_uid") or None
    if intent.action == "create_file":
        memberships = getattr(params, "nested_share_folder_records", None)
        if not isinstance(memberships, Mapping):
            return _MISSING
        return [
            str(fuid)
            for fuid, rec_uids in memberships.items()
            if isinstance(rec_uids, (set, frozenset, list, tuple)) and target_id in rec_uids
        ]
    if intent.action == "remove_file":
        memberships = getattr(params, "nested_share_folder_records", None)
        if not isinstance(memberships, Mapping):
            return _MISSING
        return [
            str(fuid)
            for fuid, rec_uids in memberships.items()
            if isinstance(rec_uids, (set, frozenset, list, tuple)) and target_id in rec_uids
        ]
    return _MISSING


def _compare_drive_object_folder(
    requested_folder_uid: str | None,
    observed: Any,
    intent: DriveObjectMutateIntent,
    ctx: Mapping[str, Any],
) -> bool:
    if intent.action == "create_folder":
        expected_parent = requested_folder_uid or None
        if observed == expected_parent:
            return True
        if expected_parent is None and isinstance(observed, str):
            return _is_verified_root_folder_sentinel(
                ctx["params"],
                ctx["target_uid"],
                observed,
            )
        return False
    if intent.action == "create_file":
        expected_locations = [requested_folder_uid] if requested_folder_uid else []
        return observed == expected_locations
    if intent.action == "remove_file":
        return observed == []
    return False


_DRIVE_OBJECT_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="target_uid",
        readback_key="nested_share_{folders,records}[uid]",
        is_requested=lambda _intent: True,
        extract=_extract_drive_object_uid_projection,
        compare=_compare_drive_object_uid,
        description=(
            "Target UID absent from Drive cache (remove_*) or canonical UID present (create_*)"
        ),
    ),
    EffectFieldProjection(
        intent_field="name",
        readback_key="nested_share_{folders[uid].name,record_data[uid].data_json.title}",
        is_requested=lambda intent: intent.action in {"create_folder", "create_file"},
        extract=_extract_drive_object_name_projection,
        compare=_compare_drive_object_name,
        description="Created folder name or file record title matches requested value",
    ),
    EffectFieldProjection(
        intent_field="folder_uid",
        readback_key="nested_share_{folders[uid].parent_uid,folder_records}",
        is_requested=lambda intent: intent.action != "remove_folder",
        extract=_extract_drive_object_folder_projection,
        compare=_compare_drive_object_folder,
        description="Exact parent folder, root sentinel, or folder membership list",
    ),
)


def _verify_drive_object_raw(
    intent: DriveObjectMutateIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, DriveObjectReadbackSnapshot):
        raise UncertainWriteEffectError(
            reason="drive.object.mutate: missing typed DriveObjectReadbackSnapshot",
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="inspect live Keeper Drive state by exact UID before retrying",
        )
    if raw.target_uid != target_uid:
        raise UncertainWriteEffectError(
            reason=(
                f"drive.object.mutate: readback target {raw.target_uid!r} did not match "
                f"expected {target_uid!r}"
            ),
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="inspect live Keeper Drive state by exact UID before retrying",
        )
    if intent.action in {"remove_folder", "remove_file"} and target_uid != intent.target_uid:
        raise UncertainWriteEffectError(
            reason=(
                f"drive.object.mutate: delete target {target_uid!r} did not match "
                f"intent target {intent.target_uid!r}"
            ),
            uid_ref=intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="inspect live Keeper Drive state by exact UID before retrying",
        )
    _assert_raw_tenant_matches_scope(raw.params, scope, label="drive.object.mutate")
    folder_check: Any = _MISSING
    if intent.action in {"create_folder", "create_file", "remove_file"}:
        folder_check = intent.folder_uid
    _assert_drive_scope_and_target_mc(
        scope,
        raw.params,
        target_mc=intent.target_mc,
        target_folder_uid=folder_check,
        label="drive.object.mutate",
    )
    ctx: dict[str, Any] = {"params": raw.params, "target_uid": target_uid}
    _verify_effect_projections(
        DRIVE_OBJECT_MUTATE_CONTRACT,
        intent,
        target_uid,
        ctx,
        raw,
    )
    if intent.action == "create_folder":
        _verify_drive_folder_owned_strict(
            raw.params,
            target_uid,
            label="keeper-drive.v1 create_folder_v3",
            uid_ref=intent.uid_ref,
            resource_type=intent.resource_type,
        )
    elif intent.action == "create_file":
        _verify_drive_record_owned_strict(
            raw.params,
            target_uid,
            label="keeper-drive.v1 create_record_v3",
            uid_ref=intent.uid_ref,
            resource_type=intent.resource_type,
        )


def _resolve_drive_object_folder_scope(
    intent: DriveObjectMutateIntent,
) -> tuple[FolderScopeMode, str, tuple[str, ...]]:
    """Resolve closed folder-scope witness parameters for every Drive object action."""
    if intent.action == "create_folder":
        return (FolderScopeMode.CREATE_IN_PIN, "drive_folder", ())
    if intent.action == "create_file":
        return (FolderScopeMode.CREATE_IN_PIN, "drive_record", ())
    if intent.action == "remove_file":
        return (FolderScopeMode.TARGET_IN_PIN, "drive_record", (str(intent.target_uid),))
    if intent.action == "remove_folder":
        return (FolderScopeMode.TARGET_IN_PIN, "drive_folder", (str(intent.target_uid),))
    raise PermissionError(
        f"startup scope violation: unsupported Drive object action {intent.action!r}"
    )


DRIVE_SHARE_MUTATE_CONTRACT = SealedOperationContract(
    intent_type=DriveShareMutateIntent,
    operation_name="drive.share.mutate",
    result_contract=ResultContract.STATUS_VECTOR,
    transport_kind="drive_v3_sdk",
    lease_kind="write",
    verb="drive-share-mutate",
    build_command=_build_drive_share_cmd,
    verify_precondition=_precondition_drive_share,
    resolve_target_id=_resolve_drive_share_target_id,
    verify_raw_readback=_verify_drive_share_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "drive_record",
        (intent.target_uid,),
    ),
    effect_projections=_DRIVE_SHARE_PROJECTIONS,
    non_effect_fields=frozenset(
        {"action", "target_uid", "allow_pending", "target_mc", "uid_ref", "resource_type", "family"}
    ),
    default_action="update",
    # Ownership is enforced strictly in verify_precondition and _dispatch_drive_v3_sdk
    # using Drive-native ownership evidence (record_owner_cache or nested_share_* account UID)
    # prior to lease consumption; authority.py is unchanged.
    requires_ownership=False,
    resource_type="keeper_drive_share",
    family=_KEEPER_DRIVE_FAMILY,
    next_action="inspect Keeper Drive record access state manually before retrying",
)


DRIVE_OBJECT_MUTATE_CONTRACT = SealedOperationContract(
    intent_type=DriveObjectMutateIntent,
    operation_name="drive.object.mutate",
    result_contract=ResultContract.UID_RETURN,
    transport_kind="drive_v3_sdk",
    lease_kind="write",
    verb="drive-object-mutate",
    build_command=_build_drive_object_cmd,
    verify_precondition=_precondition_drive_object,
    resolve_target_id=_resolve_drive_object_target_id,
    verify_raw_readback=_verify_drive_object_raw,
    folder_scope_mode=FolderScopeMode.MODE_DYNAMIC,
    resolve_folder_scope=_resolve_drive_object_folder_scope,
    declared_folder_uid=lambda intent: intent.folder_uid,
    effect_projections=_DRIVE_OBJECT_PROJECTIONS,
    non_effect_fields=frozenset({"action", "target_mc", "uid_ref", "resource_type", "family"}),
    default_action="update",
    # Ownership is enforced strictly in verify_precondition and _dispatch_drive_v3_sdk
    # (for deletes) and verify_raw_readback (for creates) using Drive-native ownership evidence.
    requires_ownership=False,
    resource_type="keeper_drive_object",
    family=_KEEPER_DRIVE_FAMILY,
    next_action="inspect live Keeper Drive state by exact UID before retrying",
)


DRIVE_CONTRACTS: dict[type[SealedIntent], SealedOperationContract] = {
    DriveShareMutateIntent: DRIVE_SHARE_MUTATE_CONTRACT,
    DriveObjectMutateIntent: DRIVE_OBJECT_MUTATE_CONTRACT,
}

__all__ = [
    "DRIVE_CONTRACTS",
    "DRIVE_OBJECT_MUTATE_CONTRACT",
    "DRIVE_SHARE_MUTATE_CONTRACT",
    "DriveObjectAction",
    "DriveObjectMutateIntent",
    "DriveObjectReadbackSnapshot",
    "DriveShareAction",
    "DriveShareMutateIntent",
    "DriveShareReadbackSnapshot",
    "_assert_drive_scope_and_target_mc",
    "_assert_remove_confirmed_strict",
    "_drive_canonical_bytes",
    "_drive_object_command_name",
    "_drive_object_lease_target",
    "_drive_share_command_name",
    "_is_canonical_drive_uid",
    "_is_verified_root_folder_sentinel",
    "_require_canonical_drive_uid_strict",
    "_share_result_message",
    "_share_result_success",
    "_validate_create_result_strict",
    "_verify_drive_folder_owned_strict",
    "_verify_drive_record_owned_strict",
]
