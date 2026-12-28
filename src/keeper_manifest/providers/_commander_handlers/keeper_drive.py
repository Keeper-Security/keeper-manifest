"""Handler for the ``keeper-drive.v1`` Commander resource family.

Holds the Commander-touching keeper-drive logic previously carried by
``keeper_manifest.providers._commander_mixins.keeper_drive._KeeperDriveMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.
"""

from __future__ import annotations

import re
from base64 import urlsafe_b64decode, urlsafe_b64encode
from collections.abc import Callable, Mapping
from typing import Any, Literal

from keeper_manifest.core.canonical_ref import canonical_key_leaf, split_known_prefix
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import conflict_outcome, noop_outcome, outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.core.safe_text import safe_text
from keeper_manifest.providers._gateway import (
    DriveObjectMutateIntent,
    DriveObjectReadbackSnapshot,
    DriveShareMutateIntent,
    DriveShareReadbackSnapshot,
    IntentAuthorityIssuer,
    execute_sealed_operation,
    startup_scope_from_params,
)
from keeper_manifest.providers._gateway._contracts_drive import (
    DriveShareAction,
    _drive_canonical_bytes,
    _drive_object_lease_target,
    _share_result_message,
    _share_result_success,
)
from keeper_manifest.providers._write_leases import acquire_write_lease

# ---------------------------------------------------------------------------
# Module-level constants
# ---------------------------------------------------------------------------

_KEEPER_DRIVE_FAMILY = "keeper-drive.v1"
_FOLDER_TYPE = "keeper_drive_folder"
_FILE_TYPE = "keeper_drive_file"
_SHARE_TYPE = "keeper_drive_share"
_KEEPER_DRIVE_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _is_canonical_drive_uid(value: str | None) -> bool:
    return bool(value and _KEEPER_DRIVE_UID_RE.fullmatch(value.strip()))


_PERMISSION_ROLE_NAMES = {
    "read": "viewer",
    "write": "content_manager",
    "owner": "full_manager",
}
_PERMISSION_ROLE_TYPES = {
    "read": 2,
    "write": 4,
    "owner": 6,
}
_ROLE_TYPE_TO_PERMISSION = {
    1: "read",
    2: "read",
    3: "read",
    4: "write",
    5: "write",
    6: "owner",
}

# ---------------------------------------------------------------------------
# Module-level pure helpers (moved from the mixin module)
# ---------------------------------------------------------------------------


def _permission_to_commander_role(kd_module: Any, permission: str) -> tuple[str, int]:
    key = (permission or "read").strip().lower()
    role_name = _PERMISSION_ROLE_NAMES.get(key)
    if role_name is None:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="resolve_role_name",
            reason=f"keeper-drive.v1 unsupported share permission: {permission}",
            next_action="use one of: read, write, owner",
        )
    resolve = getattr(kd_module, "resolve_role_name", None)
    if callable(resolve):
        return role_name, int(resolve(role_name))
    return role_name, _PERMISSION_ROLE_TYPES[key]


def _permission_from_access_role(role_type: Any) -> str:
    try:
        value = int(role_type or 0)
    except (TypeError, ValueError):
        value = 0
    return _ROLE_TYPE_TO_PERMISSION.get(value, "read")


_DRIVE_REF_PREFIXES = (
    "keeper-drive:folders:",
    "keeper-drive:files:",
    "keeper-drive:shares:",
)


def _drive_ref_kind(resource_type: str) -> str | None:
    if resource_type == _FOLDER_TYPE:
        return "folders"
    if resource_type == _FILE_TYPE:
        return "files"
    if resource_type == _SHARE_TYPE:
        return "shares"
    return None


def _strip_drive_prefix(ref: str, kind: str | None = None) -> str:
    raw = str(ref)
    if kind:
        prefix, remainder = split_known_prefix(raw, known_prefixes=(f"keeper-drive:{kind}:",))
        return remainder if prefix else raw
    prefix, remainder = split_known_prefix(raw, known_prefixes=_DRIVE_REF_PREFIXES)
    return remainder if prefix else raw


def _resolve_uid_from_run_cache(
    uid_to_keeper_uid: Mapping[str, str],
    uid_ref: str,
    *,
    kind: str | None = None,
) -> str | None:
    if not uid_ref:
        return None
    norm = str(uid_ref).strip()
    if not norm:
        return None
    inferred_kind = kind
    if inferred_kind is None:
        for prefix_kind in ("folders", "files", "shares"):
            if norm.startswith(f"keeper-drive:{prefix_kind}:"):
                inferred_kind = prefix_kind
                break
    if inferred_kind is not None:
        expected_prefix = f"keeper-drive:{inferred_kind}:"
        if norm.startswith("keeper-drive:") and not norm.startswith(expected_prefix):
            return None
        bare = _strip_drive_prefix(norm, inferred_kind)
        namespaced = _namespaced_ref(inferred_kind, bare)
        uid = uid_to_keeper_uid.get(namespaced)
        if uid:
            return uid
        if ":" not in bare:
            matched_uids: set[str] = set()
            for key, value in uid_to_keeper_uid.items():
                if not value or not key.startswith(expected_prefix):
                    continue
                key_bare = key[len(expected_prefix) :]
                if canonical_key_leaf(key_bare) == bare:
                    matched_uids.add(value)
            if len(matched_uids) == 1:
                return next(iter(matched_uids))
        return None
    bare = _strip_drive_prefix(norm, None)
    for candidate in (norm, bare):
        uid = uid_to_keeper_uid.get(candidate)
        if uid:
            return uid
    if not norm.startswith("keeper-drive:"):
        exact_kind_matches: set[str] = set()
        for prefix_kind in ("folders", "files", "shares"):
            uid = uid_to_keeper_uid.get(_namespaced_ref(prefix_kind, bare))
            if uid:
                exact_kind_matches.add(uid)
        if len(exact_kind_matches) == 1:
            return next(iter(exact_kind_matches))
        if len(exact_kind_matches) > 1:
            return None
    if ":" not in bare:
        matched_uids = set()
        for key, value in uid_to_keeper_uid.items():
            if not value:
                continue
            key_bare = _strip_drive_prefix(key, None)
            if canonical_key_leaf(key_bare) == bare:
                matched_uids.add(value)
        if len(matched_uids) == 1:
            return next(iter(matched_uids))
    return None


def _remember_created_uid(
    uid_to_keeper_uid: dict[str, str],
    resource_type: str,
    uid_ref: str | None,
    keeper_uid: str,
) -> None:
    if not uid_ref or not keeper_uid:
        return
    raw_ref = str(uid_ref).strip()
    kind = _drive_ref_kind(resource_type)
    bare = _strip_drive_prefix(raw_ref, kind)
    if kind is not None:
        expected_prefix = f"keeper-drive:{kind}:"
        if raw_ref.startswith("keeper-drive:") and not raw_ref.startswith(expected_prefix):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="resolve_drive_uid_ref",
                reason=(
                    f"keeper-drive.v1 uid_ref {raw_ref!r} does not match resource kind {kind!r}"
                ),
                uid_ref=raw_ref,
                resource_type=resource_type,
                next_action="use a uid_ref matching the resource kind",
            )
        keys = [_namespaced_ref(kind, bare)]
    else:
        keys = [raw_ref, bare]
    for key in dict.fromkeys(k for k in keys if k):
        existing = uid_to_keeper_uid.get(key)
        if existing is not None and existing != keeper_uid:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="resolve_drive_uid_ref",
                reason=(
                    f"keeper-drive.v1 uid_ref {key!r} maps to conflicting native UIDs in run cache"
                ),
                uid_ref=raw_ref,
                resource_type=resource_type,
                next_action="ensure each Keeper Drive resource has a unique full uid_ref",
            )
        uid_to_keeper_uid[key] = keeper_uid


def _namespaced_ref(kind: str, uid_ref: str) -> str:
    prefix = f"keeper-drive:{kind}:"
    raw = str(uid_ref)
    return raw if raw.startswith(prefix) else f"{prefix}{raw}"


def _resolve_keeper_drive_record_uid(kd_module: Any, params: Any, *identifiers: str) -> str | None:
    candidates = [c for c in _identifier_candidates(*identifiers) if _is_canonical_drive_uid(c)]
    if not candidates:
        return None
    resolver = getattr(kd_module, "resolve_nested_share_record_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_kd_record_uid", None)
    if callable(resolver):
        for identifier in candidates:
            uid = resolver(params, identifier)
            if uid and _is_canonical_drive_uid(str(uid)) and str(uid) == identifier:
                return str(uid)
    for cache_attr in ("nested_share_record_data", "nested_share_records"):
        cache = getattr(params, cache_attr, None)
        if not isinstance(cache, Mapping):
            continue
        for identifier in candidates:
            if identifier in cache:
                return str(identifier)
    return None


def _resolve_keeper_drive_folder_uid(kd_module: Any, params: Any, *identifiers: str) -> str | None:
    candidates = [c for c in _identifier_candidates(*identifiers) if _is_canonical_drive_uid(c)]
    if not candidates:
        return None
    resolver = getattr(kd_module, "resolve_nested_share_folder_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_kd_folder_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_folder_identifier", None)
    if callable(resolver):
        for identifier in candidates:
            uid = resolver(params, identifier)
            if uid and _is_canonical_drive_uid(str(uid)) and str(uid) == identifier:
                return str(uid)
    folders_cache = getattr(params, "nested_share_folders", None)
    if isinstance(folders_cache, Mapping):
        for identifier in candidates:
            if identifier in folders_cache:
                return str(identifier)
    return None


def _discover_resolve_drive_folder_uid(
    kd_module: Any,
    params: Any,
    *identifiers: str,
) -> str | None:
    """Read-only manifest-scoped folder lookup for ``discover_keeper_drive``."""
    candidates = _identifier_candidates(*identifiers)
    if not candidates:
        return None
    resolver = getattr(kd_module, "resolve_nested_share_folder_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_kd_folder_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_folder_identifier", None)
    if callable(resolver):
        for identifier in candidates:
            uid = resolver(params, identifier)
            if uid:
                return str(uid)
    folders_cache = getattr(params, "nested_share_folders", None)
    if isinstance(folders_cache, Mapping):
        for identifier in candidates:
            if identifier in folders_cache:
                return str(identifier)
    return None


def _discover_resolve_drive_record_uid(
    kd_module: Any,
    params: Any,
    *identifiers: str,
) -> str | None:
    """Read-only manifest-scoped record lookup for ``discover_keeper_drive``."""
    candidates = _identifier_candidates(*identifiers)
    if not candidates:
        return None
    resolver = getattr(kd_module, "resolve_nested_share_record_uid", None)
    if not callable(resolver):
        resolver = getattr(kd_module, "resolve_kd_record_uid", None)
    if callable(resolver):
        for identifier in candidates:
            uid = resolver(params, identifier)
            if uid:
                return str(uid)
    for cache_attr in ("nested_share_record_data", "nested_share_records"):
        cache = getattr(params, cache_attr, None)
        if isinstance(cache, Mapping):
            for identifier in candidates:
                if identifier in cache:
                    return str(identifier)
    return None


def _verify_drive_record_owned(
    params: Any,
    record_uid: str,
    *,
    command: str,
    uid_ref: str,
    resource_type: str,
) -> None:
    if not _is_canonical_drive_uid(record_uid):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 {command} requires a canonical 22-character Keeper record UID",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live state so keeper_uid holds a canonical 22-character UID",
        )
    owner_cache = getattr(params, "record_owner_cache", None)
    owner_entry = owner_cache.get(record_uid) if isinstance(owner_cache, Mapping) else None
    if getattr(owner_entry, "owner", None) is True:
        return
    nsf_records = getattr(params, "nested_share_records", None)
    account = getattr(params, "account_uid_bytes", None)
    account_uid = (
        urlsafe_b64encode(account).rstrip(b"=").decode()
        if isinstance(account, bytes) and account
        else ""
    )
    if isinstance(nsf_records, Mapping) and account_uid:
        rec_meta = nsf_records.get(record_uid)
        if isinstance(rec_meta, Mapping) and rec_meta.get("user_account_uid") == account_uid:
            return
    nsf_record_data = getattr(params, "nested_share_record_data", None)
    if isinstance(nsf_record_data, Mapping) and account_uid:
        rec_data = nsf_record_data.get(record_uid)
        if isinstance(rec_data, Mapping) and rec_data.get("user_account_uid") == account_uid:
            return
    raise CapabilityError.from_command(
        family=_KEEPER_DRIVE_FAMILY,
        command=command,
        reason=f"keeper-drive.v1 {command} refused: native record ownership is unverified for {record_uid!r}",
        uid_ref=uid_ref,
        resource_type=resource_type,
        next_action="mutate only Keeper Drive records owned by the authenticated account",
    )


def _verify_drive_folder_owned(
    params: Any,
    folder_uid: str,
    *,
    command: str,
    uid_ref: str,
    resource_type: str,
) -> None:
    if not _is_canonical_drive_uid(folder_uid):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 {command} requires a canonical 22-character Keeper folder UID",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live state so keeper_uid holds a canonical 22-character UID",
        )
    nsf_folders = getattr(params, "nested_share_folders", None)
    account = getattr(params, "account_uid_bytes", None)
    account_uid = (
        urlsafe_b64encode(account).rstrip(b"=").decode()
        if isinstance(account, bytes) and account
        else ""
    )
    current_user = str(getattr(params, "user", None) or "").strip().casefold()
    if isinstance(nsf_folders, Mapping):
        folder_meta = nsf_folders.get(folder_uid)
        if isinstance(folder_meta, Mapping):
            if folder_meta.get("is_owner") is True:
                return
            if account_uid and folder_meta.get("owner_account_uid") == account_uid:
                return
            owner_user = str(folder_meta.get("owner_username") or "").strip().casefold()
            if current_user and owner_user and owner_user == current_user:
                return
    raise CapabilityError.from_command(
        family=_KEEPER_DRIVE_FAMILY,
        command=command,
        reason=f"keeper-drive.v1 {command} refused: native folder ownership is unverified for {folder_uid!r}",
        uid_ref=uid_ref,
        resource_type=resource_type,
        next_action="delete only Keeper Drive folders owned by the authenticated account",
    )


def _identifier_candidates(*identifiers: str) -> list[str]:
    out: list[str] = []
    for raw in identifiers:
        if not raw:
            continue
        raw_str = str(raw)
        for candidate in (raw_str, _strip_drive_prefix(raw_str)):
            if candidate and candidate not in out:
                out.append(candidate)
    return out


def _read_record_accesses_exact(
    kd_module: Any,
    params: Any,
    record_uid: str,
    *,
    command: str,
    uid_ref: str,
    resource_type: str,
) -> list[dict[str, Any]]:
    getter = getattr(kd_module, "get_record_accesses_v3", None)
    if not callable(getter):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="get_record_accesses_v3",
            reason=(
                f"keeper-drive.v1 {command} post-write verification requires "
                "get_record_accesses_v3; state is uncertain (do not auto-retry)"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        )
    try:
        result = getter(params, [record_uid])
    except Exception as exc:
        safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="get_record_accesses_v3",
            reason=(
                f"keeper-drive.v1 {command} post-write readback failed "
                f"({type(exc).__name__}: {safe_exc}); state is uncertain (do not auto-retry)"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        ) from None
    if not isinstance(result, Mapping):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="get_record_accesses_v3",
            reason=(
                f"keeper-drive.v1 {command} post-write readback returned invalid payload; "
                "state is uncertain (do not auto-retry)"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        )
    forbidden = result.get("forbidden_records")
    if isinstance(forbidden, list) and record_uid in forbidden:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="get_record_accesses_v3",
            reason=(
                f"keeper-drive.v1 {command} post-write readback reported {record_uid!r} as "
                "forbidden; state is uncertain (do not auto-retry)"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        )
    rows = result.get("record_accesses")
    if not isinstance(rows, list):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="get_record_accesses_v3",
            reason=(
                f"keeper-drive.v1 {command} post-write readback missing record_accesses list; "
                "state is uncertain (do not auto-retry)"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="inspect Keeper Drive record access state manually before retrying",
        )
    validated: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="get_record_accesses_v3",
                reason=(
                    f"keeper-drive.v1 {command} post-write readback contained malformed access "
                    "entry; state is uncertain (do not auto-retry)"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="inspect Keeper Drive record access state manually before retrying",
            )
        validated.append(dict(row))
    return validated


_DRIVE_SHARE_COMMAND_TO_ACTION: dict[str, DriveShareAction] = {
    "share_record_v3": "grant",
    "update_record_share_v3": "update",
    "unshare_record_v3": "revoke",
}


def _drive_observed_revision(params: Any, target_uid: str, *, kind: str) -> str:
    if kind == "folder":
        folders = getattr(params, "nested_share_folders", None)
        entry = folders.get(target_uid) if isinstance(folders, Mapping) else None
        if isinstance(entry, Mapping):
            rev = entry.get("revision")
            if rev is not None and not isinstance(rev, bool) and str(rev).strip():
                return str(rev).strip()
        return f"drive-folder:{target_uid}"
    records = getattr(params, "nested_share_records", None)
    entry = records.get(target_uid) if isinstance(records, Mapping) else None
    if isinstance(entry, Mapping):
        rev = entry.get("revision")
        if rev is not None and not isinstance(rev, bool) and str(rev).strip():
            return str(rev).strip()
    rec_cache = getattr(params, "record_cache", None)
    cache_entry = rec_cache.get(target_uid) if isinstance(rec_cache, Mapping) else None
    if isinstance(cache_entry, Mapping):
        rev = cache_entry.get("revision")
        if rev is not None and not isinstance(rev, bool) and str(rev).strip():
            return str(rev).strip()
    return f"drive-record:{target_uid}"


def _read_record_accesses_exact_payload(
    kd_module: Any,
    params: Any,
    record_uid: str,
    *,
    command: str,
    uid_ref: str,
    resource_type: str,
) -> dict[str, Any]:
    rows = _read_record_accesses_exact(
        kd_module,
        params,
        record_uid,
        command=command,
        uid_ref=uid_ref,
        resource_type=resource_type,
    )
    return {"record_accesses": rows, "forbidden_records": []}


def _execute_verified_share_mutation(
    kd_module: Any,
    params: Any,
    *,
    command: str,
    action_label: str,
    file_uid: str,
    grantee: str,
    expected_role_type: int | None,
    expect_present: bool,
    allow_pending: bool,
    uid_ref: str,
    resource_type: str,
    failure_next_action: str,
) -> Any:
    _ = (action_label, expect_present, failure_next_action)
    action = _DRIVE_SHARE_COMMAND_TO_ACTION.get(command)
    if action is None:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 unsupported share mutation command {command!r}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="use a supported Keeper Drive v3 share helper",
        )
    scope = startup_scope_from_params(params)
    observed_rev = _drive_observed_revision(params, file_uid, kind="record")
    intent = DriveShareMutateIntent(
        action=action,
        target_uid=file_uid,
        grantee=grantee,
        expected_role_type=None if action == "revoke" else expected_role_type,
        allow_pending=False if action == "revoke" else allow_pending,
        uid_ref=uid_ref or None,
        resource_type=resource_type,
    )
    lease_action: Literal["update", "delete"] = "delete" if action == "revoke" else "update"
    _verified, write_lease = acquire_write_lease(
        [{"uid": file_uid, "title": file_uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=lease_action,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type=resource_type,
        observed_revision=observed_rev,
        owner_proof=True,
        target_id=file_uid,
        entity_label="keeper_drive_share",
    )
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        scope=scope,
        params=params,
        lease=write_lease,
        observed_revision=observed_rev,
    )
    verified = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=write_lease,
        command_cls=kd_module,
        observed_revision=observed_rev,
        readback=lambda tid, _out, **_kw: DriveShareReadbackSnapshot(
            params=params,
            payload=_read_record_accesses_exact_payload(
                kd_module,
                params,
                str(tid),
                command=command,
                uid_ref=uid_ref,
                resource_type=resource_type,
            ),
        ),
        uid_ref=uid_ref,
        resource_type=resource_type,
    )
    return verified.write_output


def _sync_drive_readback(
    commander_api: Any,
    params: Any,
    *,
    uid_ref: str,
    resource_type: str,
    label: str,
    next_action: str,
) -> Any:
    try:
        commander_api.sync_down(params)
    except Exception as exc:
        safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="sync_down",
            reason=f"keeper-drive.v1 {label} sync failed: {type(exc).__name__}: {safe_exc}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action=next_action,
        ) from None
    return params


# Keeper Drive v3 assigns a server-specific 16-byte integer root sentinel
# (12 leading zero bytes, matching Commander's ROOT_FOLDER_UID shape and
# ``is_nested_share_folder_tree_root``) when creating a top-level folder with
# ``parent_uid=None``. Never treat arbitrary missing parents as root; require
# both the canonical sentinel shape (absent from all folder caches) and
# key-hierarchy proof that the folder key is wrapped under the authenticated
# user's own key (``ENCRYPTED_BY_USER_KEY = 0``, ``parent_uid == account_uid``)
# with no parent-folder key entry.
_FOLDER_KEY_ENCRYPTED_BY_USER = 0
_FOLDER_KEY_ENCRYPTED_BY_PARENT = 1
_ROOT_SENTINEL_ZERO_PREFIX_BYTES = 12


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
    except (ValueError, TypeError):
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


def _preflight_plan_drive_refs(plan: Plan) -> tuple[set[str], set[str]]:
    """Validate full canonical drive refs before any write and return referenced NOOP keys."""
    planned_changes = list(plan.ordered())
    folder_keys: set[str] = set()
    file_keys: set[str] = set()
    share_keys: set[str] = set()
    noop_folder_keys: set[str] = set()
    noop_file_keys: set[str] = set()
    folder_leaf_to_keys: dict[str, set[str]] = {}
    file_leaf_to_keys: dict[str, set[str]] = {}

    for planned_change in planned_changes:
        rt = planned_change.resource_type
        raw_ref = str(planned_change.uid_ref or "").strip()
        if not raw_ref:
            continue
        expected_kind = _drive_ref_kind(rt)
        if expected_kind is not None and raw_ref.startswith("keeper-drive:"):
            if not raw_ref.startswith(f"keeper-drive:{expected_kind}:"):
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="preflight_refs",
                    reason=(
                        f"keeper-drive.v1 uid_ref {raw_ref!r} does not match resource kind "
                        f"{expected_kind!r}"
                    ),
                    uid_ref=raw_ref,
                    resource_type=rt,
                    next_action="use a uid_ref matching the resource kind",
                )
        if rt == _FOLDER_TYPE:
            bare = _strip_drive_prefix(raw_ref, "folders")
            if bare in folder_keys:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="preflight_refs",
                    reason=f"keeper-drive.v1 duplicate canonical folder uid_ref {bare!r} in plan",
                    uid_ref=raw_ref,
                    resource_type=rt,
                    next_action="ensure each folder has a unique full uid_ref",
                )
            folder_keys.add(bare)
            folder_leaf_to_keys.setdefault(canonical_key_leaf(bare), set()).add(bare)
            if planned_change.kind is ChangeKind.NOOP:
                noop_folder_keys.add(bare)
        elif rt == _FILE_TYPE:
            bare = _strip_drive_prefix(raw_ref, "files")
            if bare in file_keys:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="preflight_refs",
                    reason=f"keeper-drive.v1 duplicate canonical file uid_ref {bare!r} in plan",
                    uid_ref=raw_ref,
                    resource_type=rt,
                    next_action="ensure each file has a unique full uid_ref",
                )
            file_keys.add(bare)
            file_leaf_to_keys.setdefault(canonical_key_leaf(bare), set()).add(bare)
            if planned_change.kind is ChangeKind.NOOP:
                noop_file_keys.add(bare)
        elif rt == _SHARE_TYPE:
            bare = _strip_drive_prefix(raw_ref, "shares")
            if bare in share_keys:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="preflight_refs",
                    reason=f"keeper-drive.v1 duplicate canonical share uid_ref {bare!r} in plan",
                    uid_ref=raw_ref,
                    resource_type=rt,
                    next_action="ensure each share has a unique full uid_ref",
                )
            share_keys.add(bare)

    referenced_noop_folders: set[str] = set()
    referenced_noop_files: set[str] = set()

    def _check_ref(
        raw_ref: Any,
        *,
        kind: str,
        keys: set[str],
        leaf_map: dict[str, set[str]],
        noop_keys: set[str],
        referenced_noop: set[str],
        track_noop: bool,
        owner_change: Any,
    ) -> None:
        if not isinstance(raw_ref, str) or not raw_ref.strip():
            return
        bare = _strip_drive_prefix(raw_ref.strip(), kind)
        if bare in keys:
            if track_noop and bare in noop_keys:
                referenced_noop.add(bare)
            return
        if ":" not in bare:
            matches = leaf_map.get(bare, set())
            if len(matches) > 1:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="preflight_refs",
                    reason=(
                        f"keeper-drive.v1 ambiguous short {kind} ref {raw_ref.strip()!r} "
                        f"matches {sorted(matches)}"
                    ),
                    uid_ref=owner_change.uid_ref or "",
                    resource_type=owner_change.resource_type,
                    next_action="use the full colon-qualified uid_ref to disambiguate",
                )
            if len(matches) == 1 and track_noop:
                only_key = next(iter(matches))
                if only_key in noop_keys:
                    referenced_noop.add(only_key)

    for planned_change in planned_changes:
        rt = planned_change.resource_type
        is_mutating = planned_change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
        src_payload = (
            (planned_change.before or planned_change.after or {})
            if planned_change.kind is ChangeKind.DELETE
            else (planned_change.after or planned_change.before or {})
        )
        if rt == _FOLDER_TYPE:
            _check_ref(
                src_payload.get("parent_folder_uid_ref"),
                kind="folders",
                keys=folder_keys,
                leaf_map=folder_leaf_to_keys,
                noop_keys=noop_folder_keys,
                referenced_noop=referenced_noop_folders,
                track_noop=is_mutating,
                owner_change=planned_change,
            )
        elif rt == _FILE_TYPE:
            _check_ref(
                src_payload.get("folder_uid_ref"),
                kind="folders",
                keys=folder_keys,
                leaf_map=folder_leaf_to_keys,
                noop_keys=noop_folder_keys,
                referenced_noop=referenced_noop_folders,
                track_noop=is_mutating,
                owner_change=planned_change,
            )
        elif rt == _SHARE_TYPE:
            _check_ref(
                src_payload.get("file_uid_ref"),
                kind="files",
                keys=file_keys,
                leaf_map=file_leaf_to_keys,
                noop_keys=noop_file_keys,
                referenced_noop=referenced_noop_files,
                track_noop=is_mutating,
                owner_change=planned_change,
            )

    # Propagate transitive NOOP dependencies (e.g., referenced NOOP file -> its NOOP folder,
    # referenced NOOP folder -> its NOOP parent folder) so the pre-write barrier verifies parents
    # before children.
    while True:
        prev_counts = (len(referenced_noop_folders), len(referenced_noop_files))
        for planned_change in planned_changes:
            if planned_change.kind is not ChangeKind.NOOP:
                continue
            rt = planned_change.resource_type
            raw_ref = str(planned_change.uid_ref or "").strip()
            if not raw_ref:
                continue
            src_payload = planned_change.after or planned_change.before or {}
            if rt == _FOLDER_TYPE:
                bare = _strip_drive_prefix(raw_ref, "folders")
                if bare in referenced_noop_folders:
                    _check_ref(
                        src_payload.get("parent_folder_uid_ref"),
                        kind="folders",
                        keys=folder_keys,
                        leaf_map=folder_leaf_to_keys,
                        noop_keys=noop_folder_keys,
                        referenced_noop=referenced_noop_folders,
                        track_noop=True,
                        owner_change=planned_change,
                    )
            elif rt == _FILE_TYPE:
                bare = _strip_drive_prefix(raw_ref, "files")
                if bare in referenced_noop_files:
                    _check_ref(
                        src_payload.get("folder_uid_ref"),
                        kind="folders",
                        keys=folder_keys,
                        leaf_map=folder_leaf_to_keys,
                        noop_keys=noop_folder_keys,
                        referenced_noop=referenced_noop_folders,
                        track_noop=True,
                        owner_change=planned_change,
                    )
        if (len(referenced_noop_folders), len(referenced_noop_files)) == prev_counts:
            break

    return referenced_noop_folders, referenced_noop_files


def _verify_drive_noop_folder_readback(
    commander_api: Any,
    params: Any,
    folder_uid: str,
    *,
    expected_name: str,
    expected_parent_uid: str | None,
    command: str,
    uid_ref: str,
    resource_type: str,
) -> None:
    """Verify a referenced NOOP folder against fresh Keeper Drive state before dependent writes (C415)."""
    _sync_drive_readback(
        commander_api,
        params,
        uid_ref=uid_ref,
        resource_type=resource_type,
        label="NOOP folder precheck",
        next_action="inspect live Keeper Drive folder state by exact UID before retrying",
    )
    records = getattr(params, "nested_share_records", None)
    if isinstance(records, Mapping) and folder_uid in records:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 NOOP folder {folder_uid!r} resolved as a record instead of a folder"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before creating dependent resources",
        )
    folders = getattr(params, "nested_share_folders", None)
    folder_entry = folders.get(folder_uid) if isinstance(folders, Mapping) else None
    if not isinstance(folder_entry, Mapping):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 NOOP folder {folder_uid!r} not observed after sync_down",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before creating dependent resources",
        )
    _verify_drive_folder_owned(
        params,
        folder_uid,
        command=command,
        uid_ref=uid_ref,
        resource_type=resource_type,
    )
    memberships = getattr(params, "nested_share_folder_records", None)
    if not isinstance(memberships, Mapping):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 NOOP folder {folder_uid!r} membership readback unavailable "
                "(missing nested_share_folder_records cache)"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before creating dependent resources",
        )
    actual_name = folder_entry.get("name")
    if expected_name and (not isinstance(actual_name, str) or actual_name != expected_name):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 NOOP folder {folder_uid!r} name did not match expected value"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before creating dependent resources",
        )
    raw_parent = folder_entry.get("parent_uid")
    actual_parent = str(raw_parent).strip() if raw_parent else None
    if expected_parent_uid is not None:
        if actual_parent != expected_parent_uid:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 NOOP folder {folder_uid!r} parent did not match expected value"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="re-plan from live Keeper Drive state before creating dependent resources",
            )
    elif actual_parent is not None and not _is_verified_root_folder_sentinel(
        params, folder_uid, actual_parent
    ):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 NOOP folder {folder_uid!r} parent did not match top-level root"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before creating dependent resources",
        )


def _verify_drive_noop_file_readback(
    commander_api: Any,
    params: Any,
    file_uid: str,
    *,
    expected_name: str,
    expected_folder_uid: str | None = None,
    command: str,
    uid_ref: str,
    resource_type: str,
) -> None:
    """Verify a referenced NOOP file against fresh Keeper Drive state before dependent writes (C415)."""
    _sync_drive_readback(
        commander_api,
        params,
        uid_ref=uid_ref,
        resource_type=resource_type,
        label="NOOP file precheck",
        next_action="inspect live Keeper Drive file state by exact UID before retrying",
    )
    folders = getattr(params, "nested_share_folders", None)
    if isinstance(folders, Mapping) and file_uid in folders:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 NOOP file {file_uid!r} resolved as a folder instead of a record",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before sharing",
        )
    records = getattr(params, "nested_share_records", None)
    if not isinstance(records, Mapping) or not isinstance(records.get(file_uid), Mapping):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 NOOP file {file_uid!r} not observed after sync_down",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before sharing",
        )
    _verify_drive_record_owned(
        params,
        file_uid,
        command=command,
        uid_ref=uid_ref,
        resource_type=resource_type,
    )
    memberships = getattr(params, "nested_share_folder_records", None)
    locations = (
        [
            str(fuid)
            for fuid, rec_uids in memberships.items()
            if isinstance(rec_uids, (set, frozenset, list, tuple)) and file_uid in rec_uids
        ]
        if isinstance(memberships, Mapping)
        else []
    )
    if not isinstance(memberships, Mapping) or not locations:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 NOOP file {file_uid!r} membership readback unavailable or missing"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before sharing",
        )
    if expected_folder_uid is not None and locations != [expected_folder_uid]:
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 NOOP file {file_uid!r} folder membership "
                f"{locations!r} did not match expected {[expected_folder_uid]!r}"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan from live Keeper Drive state before sharing",
        )
    if expected_name:
        data_map = getattr(params, "nested_share_record_data", None)
        if not isinstance(data_map, Mapping):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 NOOP file {file_uid!r} title readback unavailable "
                    "(missing nested_share_record_data cache)"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="re-plan from live Keeper Drive state before sharing",
            )
        data_entry = data_map.get(file_uid)
        data_json = data_entry.get("data_json") if isinstance(data_entry, Mapping) else None
        if not isinstance(data_json, Mapping):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 NOOP file {file_uid!r} title readback unavailable "
                    "(missing record data_json)"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="re-plan from live Keeper Drive state before sharing",
            )
        actual_title = data_json.get("title")
        if not isinstance(actual_title, str) or actual_title != expected_name:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 NOOP file {file_uid!r} title did not match expected value"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="re-plan from live Keeper Drive state before sharing",
            )


def _collect_plan_folder_uids(
    plan: Plan,
    uid_to_keeper_uid: Mapping[str, str],
) -> tuple[dict[str, str], set[str]]:
    """Map unambiguous full folder refs from the plan and run cache to canonical Keeper UIDs."""
    folder_uids: dict[str, str] = {}
    ambiguous: set[str] = set()

    def _record(key: str, uid: str) -> None:
        if not key or not _is_canonical_drive_uid(uid):
            return
        if key in ambiguous:
            return
        existing = folder_uids.get(key)
        if existing is not None and existing != uid:
            folder_uids.pop(key, None)
            ambiguous.add(key)
            return
        folder_uids[key] = uid

    for ref_key, uid in uid_to_keeper_uid.items():
        if ref_key.startswith("keeper-drive:folders:"):
            norm_uid = str(uid).strip()
            bare = _strip_drive_prefix(ref_key, "folders")
            _record(ref_key, norm_uid)
            _record(bare, norm_uid)

    for planned_change in plan.ordered():
        if planned_change.resource_type != _FOLDER_TYPE:
            continue
        planned_uid = str(planned_change.keeper_uid or "").strip()
        planned_ref = str(planned_change.uid_ref or "").strip()
        if not planned_ref or not _is_canonical_drive_uid(planned_uid):
            continue
        bare = _strip_drive_prefix(planned_ref, "folders")
        _record(planned_ref, planned_uid)
        _record(bare, planned_uid)
        _record(_namespaced_ref("folders", bare), planned_uid)

    return folder_uids, ambiguous


def _resolve_drive_file_delete_folder_uid(
    params: Any,
    file_uid: str,
    *,
    del_payload: Mapping[str, Any],
    plan_folder_uids: Mapping[str, str],
    ambiguous_folder_refs: set[str],
    command: str,
    uid_ref: str,
    resource_type: str,
) -> str:
    """Resolve the single verified parent folder UID for a Keeper Drive file DELETE (C413)."""
    memberships = getattr(params, "nested_share_folder_records", None)
    if not isinstance(memberships, Mapping):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=(
                f"keeper-drive.v1 file delete parent lookup unavailable for {file_uid!r} "
                "(missing nested_share_folder_records cache)"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="inspect live Keeper Drive folder membership by exact UID before retrying",
        )

    parents: list[str] = []
    seen_parents: set[str] = set()
    for raw_fuid, rec_uids in memberships.items():
        if not isinstance(rec_uids, (set, frozenset, list, tuple)) or file_uid not in rec_uids:
            continue
        if not isinstance(raw_fuid, str) or not _is_canonical_drive_uid(raw_fuid.strip()):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 file delete parent UID for {file_uid!r} is not a "
                    "canonical 22-character Keeper folder UID"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="inspect live Keeper Drive folder membership by exact UID before retrying",
            )
        norm_fuid = raw_fuid.strip()
        if norm_fuid not in seen_parents:
            seen_parents.add(norm_fuid)
            parents.append(norm_fuid)

    if len(parents) != 1:
        detail = (
            "no parent folder membership found"
            if not parents
            else f"ambiguous multiple parent folder memberships ({len(parents)})"
        )
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command=command,
            reason=f"keeper-drive.v1 file delete cannot resolve unique parent for {file_uid!r}: {detail}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="re-plan after confirming the file belongs to a single Keeper Drive folder",
        )

    resolved_folder_uid = parents[0]

    for explicit_key in ("folder_uid", "parent_folder_uid"):
        raw_expected = del_payload.get(explicit_key)
        if raw_expected is None or raw_expected == "":
            continue
        if not isinstance(raw_expected, str) or not _is_canonical_drive_uid(raw_expected.strip()):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 file delete planned {explicit_key} is not a "
                    "canonical 22-character Keeper folder UID"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="re-plan from live Keeper Drive state before deleting",
            )
        if raw_expected.strip() != resolved_folder_uid:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 file delete live parent folder for {file_uid!r} "
                    f"did not match planned {explicit_key}"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="re-plan from live Keeper Drive state before deleting",
            )

    raw_ref = del_payload.get("folder_uid_ref")
    if isinstance(raw_ref, str) and raw_ref.strip():
        norm_ref = raw_ref.strip()
        bare = _strip_drive_prefix(norm_ref, "folders")
        candidates = (norm_ref, _namespaced_ref("folders", bare), bare)
        if any(cand in ambiguous_folder_refs for cand in candidates):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 file delete planned folder_uid_ref {norm_ref!r} "
                    "resolves ambiguously in plan"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="re-plan from live Keeper Drive state before deleting",
            )
        planned_uid = next(
            (plan_folder_uids[cand] for cand in candidates if cand in plan_folder_uids),
            None,
        )
        if planned_uid is None and ":" not in bare:
            leaf_matches = {
                uid
                for key, uid in plan_folder_uids.items()
                if canonical_key_leaf(_strip_drive_prefix(key, "folders")) == bare
            }
            if len(leaf_matches) > 1:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command=command,
                    reason=(
                        f"keeper-drive.v1 file delete planned folder_uid_ref {norm_ref!r} "
                        "resolves ambiguously in plan"
                    ),
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action="use the full colon-qualified folder_uid_ref to disambiguate",
                )
            if len(leaf_matches) == 1:
                planned_uid = next(iter(leaf_matches))
        if planned_uid is not None:
            if planned_uid != resolved_folder_uid:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command=command,
                    reason=(
                        f"keeper-drive.v1 file delete live parent folder for {file_uid!r} "
                        "did not match planned folder_uid_ref"
                    ),
                    uid_ref=uid_ref,
                    resource_type=resource_type,
                    next_action="re-plan from live Keeper Drive state before deleting",
                )
        elif _is_canonical_drive_uid(bare) and bare != resolved_folder_uid:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command=command,
                reason=(
                    f"keeper-drive.v1 file delete live parent folder for {file_uid!r} "
                    "did not match planned native folder_uid_ref"
                ),
                uid_ref=uid_ref,
                resource_type=resource_type,
                next_action="re-plan from live Keeper Drive state before deleting",
            )

    return resolved_folder_uid


def _share_result_summary(result: Any) -> dict[str, Any]:
    if not isinstance(result, Mapping):
        return {"success": True}
    summary: dict[str, Any] = {"success": bool(result.get("success", True))}
    statuses = result.get("results")
    if isinstance(statuses, list):
        summary["statuses"] = [
            {
                "status": item.get("status"),
                "pending": item.get("pending", False),
            }
            for item in statuses
            if isinstance(item, Mapping)
        ]
    return summary


def _manifest_items(source: Any, attr: str) -> list[Any]:
    if source is None:
        return []
    if isinstance(source, Mapping):
        value = source.get(attr)
    else:
        value = getattr(source, attr, None)
    if value is None:
        return []
    return list(value)


def _item_value(item: Any, key: str) -> str:
    if isinstance(item, Mapping):
        value = item.get(key)
    else:
        value = getattr(item, key, None)
    return "" if value is None else str(value)


def _record_accesses_by_uid(
    kd_module: Any,
    params: Any,
    record_uids: list[str],
) -> dict[str, list[dict[str, Any]]]:
    if not record_uids:
        return {}
    getter = getattr(kd_module, "get_record_accesses_v3", None)
    if not callable(getter):
        raise CapabilityError.from_command(
            family=_KEEPER_DRIVE_FAMILY,
            command="get_record_accesses_v3",
            reason="keeper-drive.v1 share readback requires get_record_accesses_v3",
            next_action="upgrade keepercommander to a version with Keeper Drive access helpers",
        )
    result = getter(params, sorted(set(record_uids)))
    rows = result.get("record_accesses") if isinstance(result, Mapping) else None
    if not isinstance(rows, list):
        return {}
    access_by_record: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        record_uid = str(row.get("record_uid") or "")
        if not record_uid:
            continue
        access_by_record.setdefault(record_uid, []).append(dict(row))
    return access_by_record


def _matching_record_access(rows: list[dict[str, Any]], grantee: str) -> dict[str, Any] | None:
    target = grantee.casefold()
    for row in rows:
        accessor = str(row.get("accessor_name") or row.get("grantee") or "").casefold()
        if accessor == target:
            return row
    return None


def _sync_after_folder_create(
    commander_api: Any,
    params: Any,
    *,
    uid_ref: str,
    resource_type: str,
) -> None:
    _sync_drive_readback(
        commander_api,
        params,
        uid_ref=uid_ref,
        resource_type=resource_type,
        label="sync after folder create",
        next_action="run Commander sync-down before creating Keeper Drive file records",
    )


def _is_folder_key_missing_error(exc: Exception) -> bool:
    text = str(exc)
    return "Folder key not found" in text and "sync-down" in text


# ---------------------------------------------------------------------------
# Type aliases for injected callables
# ---------------------------------------------------------------------------

GetKeeperParams = Callable[[], Any]


class KeeperDriveHandler:
    """Commander plan/apply + discover helpers for ``keeper-drive.v1``.

    Cross-method dispatch routes through injected provider-bound callables so
    monkeypatched provider methods stay effective, mirroring the historical
    mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        run_cmd: Callable[[list[str]], str] | None = None,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._run_cmd = run_cmd

    def convert_records_to_v3(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> Any:
        """Convert Classic records to Nested Share Records via ``nsf-convert`` (18.1.7+)."""
        from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
            supports_nsf_convert,
        )

        if not supports_nsf_convert():
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert",
                reason="nsf-convert requires keepercommander 18.1.7+ with NestedShareConvertCommand",
                next_action="upgrade keepercommander to 18.1.9+ before running nsf-convert",
            )
        uids = [str(uid) for uid in record_uids if uid]
        if not uids:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert",
                reason="nsf-convert requires at least one record UID",
                next_action="supply one or more Classic record UIDs to convert",
            )
        for uid in uids:
            if not _is_canonical_drive_uid(uid):
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="nsf-convert",
                    reason="nsf-convert requires canonical 22-character Keeper record UIDs",
                    next_action="supply canonical 22-character Classic record UIDs",
                )
        if folder_uid is not None and not _is_canonical_drive_uid(str(folder_uid)):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert",
                reason="nsf-convert --folder destination must be a canonical 22-character Keeper UID",
                next_action="supply a canonical 22-character destination NSF folder UID",
            )
        params = self._get_keeper_params() if callable(self._get_keeper_params) else None
        if params is None:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert",
                reason="nsf-convert requires an authenticated session to verify record ownership",
                next_action="authenticate with Keeper before converting records",
            )
        for uid in uids:
            _verify_drive_record_owned(
                params,
                uid,
                command="nsf-convert",
                uid_ref=uid,
                resource_type=_FILE_TYPE,
            )
        if self._run_cmd is not None:
            cmd = ["nsf-convert", "--force"]
            if folder_uid:
                cmd += ["--folder", str(folder_uid)]
            cmd += ["--", *uids]
            return self._run_cmd(cmd)
        from keeper_manifest.providers._commander_facade import (
            import_commander_attr,  # noqa: PLC0415
        )

        NestedShareConvertCommand = None
        for _mod_name in (
            "keepercommander.commands.nested_share_folder",
            "keepercommander.commands.nested_share_folder.conversion.conversion_commands",
            "keepercommander.commands.nested_share_folder.conversion_commands",
        ):
            try:
                NestedShareConvertCommand = import_commander_attr(
                    _mod_name, "NestedShareConvertCommand"
                )
                break
            except ImportError:
                if _mod_name.endswith(".conversion_commands") and ".conversion." not in _mod_name:
                    raise

        kwargs: dict[str, Any] = {"records": uids, "force": True}
        if folder_uid:
            kwargs["folder_uid"] = str(folder_uid)
        assert NestedShareConvertCommand is not None
        return NestedShareConvertCommand().execute(params, **kwargs)

    def nsf_convert(
        self,
        record_uids: list[str],
        *,
        folder_uid: str | None = None,
    ) -> Any:
        return self.convert_records_to_v3(record_uids, folder_uid=folder_uid)

    def convert_folder_to_nsf(
        self,
        source: str,
        *,
        folder_uid: str | None = None,
        dry_run: bool = False,
        force: bool | None = None,
        retry: bool = False,
    ) -> Any:
        """Convert a Classic folder subtree to Nested Share Folders via ``nsf-convert-folder`` (18.1.11+)."""
        from keeper_manifest.providers.commander_version import (  # noqa: PLC0415
            supports_nsf_convert_folder,
        )

        if not supports_nsf_convert_folder():
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason=(
                    "nsf-convert-folder requires keepercommander 18.1.11+ with "
                    "NestedShareFolderConvertCommand"
                ),
                next_action="upgrade keepercommander to 18.1.11+ before running nsf-convert-folder",
            )
        source_val = str(source or "").strip()
        if not source_val:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason="nsf-convert-folder requires a canonical Classic folder UID",
                next_action="supply a canonical 22-character Classic folder UID to convert",
            )
        if not _is_canonical_drive_uid(source_val):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason=(
                    "nsf-convert-folder requires a canonical 22-character Classic folder UID; "
                    "titles, paths, and option-like values are refused"
                ),
                next_action="supply a canonical 22-character Classic folder UID owned by this account",
            )
        dest_uid = (
            str(folder_uid).strip() if folder_uid is not None and str(folder_uid).strip() else None
        )
        if dest_uid is not None and not _is_canonical_drive_uid(dest_uid):
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason="nsf-convert-folder --folder destination must be a canonical 22-character Keeper UID",
                next_action="supply a canonical 22-character destination NSF folder UID",
            )
        effective_force = (not dry_run and not retry) if force is None else bool(force)
        if retry and effective_force:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nsf-convert-folder",
                reason="--retry cannot be combined with --force in nsf-convert-folder",
                next_action="run nsf-convert-folder with either --retry or --force, not both",
            )
        if effective_force:
            params_check = self._get_keeper_params()
            from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
                _pam_shared_folder_owner_uids,
            )
            from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
                _SharingDiscoverMixin,
            )
            from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                _ensure_vault_session_synced,
                _is_live_commander_params,
            )

            _ensure_vault_session_synced(
                params_check, force=_is_live_commander_params(params_check)
            )
            f_cache = getattr(params_check, "folder_cache", None)
            sf_cache = getattr(params_check, "shared_folder_cache", None)
            if not isinstance(f_cache, Mapping) or source_val not in f_cache:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="nsf-convert-folder",
                    reason=f"refusing nsf-convert-folder --force: folder {source_val!r} not found in synced folder_cache",
                    next_action="sync the Commander vault session and confirm the Classic folder UID exists",
                )
            f_node = f_cache.get(source_val)
            is_sf = str(getattr(f_node, "type", "") or "") == "shared_folder" or (
                isinstance(sf_cache, Mapping) and source_val in sf_cache
            )
            if is_sf:
                try:
                    owner_map = _pam_shared_folder_owner_uids(params_check)
                except Exception:  # noqa: BLE001
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="nsf-convert-folder",
                        reason=f"refusing nsf-convert-folder --force: shared-folder ownership cannot be verified for {source_val!r}",
                        next_action="convert only folders proven owned by the logged-in account",
                    ) from None
                owned_ok = _SharingDiscoverMixin._sharing_native_folder_owned(
                    params_check, source_val, "sharing_shared_folder", owner_map
                )
            else:
                owned_ok = _SharingDiscoverMixin._sharing_native_folder_owned(
                    params_check, source_val, "sharing_folder", {}
                )
            if not owned_ok:
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="nsf-convert-folder",
                    reason=f"refusing nsf-convert-folder --force for {source_val!r}: folder native ownership is unverified",
                    next_action="convert only Classic folders owned by the logged-in account",
                )
        if self._run_cmd is not None:
            cmd = ["nsf-convert-folder"]
            if effective_force:
                cmd.append("--force")
            if dry_run:
                cmd.append("--dry-run")
            if retry:
                cmd.append("--retry")
            if dest_uid:
                cmd.append(f"--folder={dest_uid}")
            cmd.extend(["--", source_val] if source_val.startswith("-") else [source_val])
            return self._run_cmd(cmd)
        from keeper_manifest.providers._commander_facade import (
            import_commander_attr,  # noqa: PLC0415
        )

        NestedShareFolderConvertCommand = None
        for _mod_name in (
            "keepercommander.commands.nested_share_folder",
            "keepercommander.commands.nested_share_folder.conversion.conversion_commands",
            "keepercommander.commands.nested_share_folder.conversion.folder_conversion",
        ):
            try:
                NestedShareFolderConvertCommand = import_commander_attr(
                    _mod_name, "NestedShareFolderConvertCommand"
                )
                break
            except ImportError:
                if _mod_name.endswith(".folder_conversion"):
                    raise

        params = self._get_keeper_params()
        kwargs: dict[str, Any] = {
            "source": source_val,
            "force": effective_force,
            "dry_run": bool(dry_run),
            "retry": bool(retry),
        }
        if dest_uid:
            kwargs["folder_uid"] = dest_uid
        assert NestedShareFolderConvertCommand is not None
        return NestedShareFolderConvertCommand().execute(params, **kwargs)

    def nsf_convert_folder(
        self,
        source: str,
        *,
        folder_uid: str | None = None,
        dry_run: bool = False,
        force: bool | None = None,
        retry: bool = False,
    ) -> Any:
        return self.convert_folder_to_nsf(
            source,
            folder_uid=folder_uid,
            dry_run=dry_run,
            force=force,
            retry=retry,
        )

    def apply_keeper_drive_m_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply a keeper-drive.v1 plan using Commander nested share folder helpers.

        Creates folders in topological order (parents before children) using
        ``create_folder_v3``, creates file records using ``create_record_v3``,
        then grants or updates record shares using ``share_record_v3`` /
        ``update_record_share_v3``.

        Returns one :class:`ApplyOutcome` per change row.
        """
        try:
            from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
                import_commander_module,
            )

            _kd = import_commander_module("keepercommander.nested_share_folder")
            _commander_api = import_commander_module("keepercommander.api")
        except ImportError as exc:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nested_share_folder",
                reason="keeper-drive.v1 apply requires keepercommander.nested_share_folder",
                next_action="upgrade keepercommander to a version that provides nested_share_folder helpers",
            ) from exc

        params = self._get_keeper_params()

        # Preflight all canonical drive refs and discover NOOP resources referenced
        # by dependent CREATE/UPDATE changes before issuing any mutation (C414/C415).
        ordered_changes = list(plan.ordered())
        referenced_noop_folders, referenced_noop_files = _preflight_plan_drive_refs(plan)

        # uid_ref → actual Keeper UID for folders/files verified or created in this plan run.
        uid_to_keeper_uid: dict[str, str] = {}

        # Pre-write NOOP verification barrier (C415): verify and bind ALL referenced
        # NOOP folders and files in plan.ordered() order (folders before files) BEFORE
        # the mutation loop starts so zero earlier writes execute on failure.
        for noop_change in ordered_changes:
            if noop_change.kind is not ChangeKind.NOOP or noop_change.resource_type != _FOLDER_TYPE:
                continue
            bare_ref = _strip_drive_prefix(str(noop_change.uid_ref or ""), "folders")
            if bare_ref not in referenced_noop_folders:
                continue
            bound_uid = str(noop_change.keeper_uid or "").strip()
            if dry_run:
                if _is_canonical_drive_uid(bound_uid):
                    _remember_created_uid(
                        uid_to_keeper_uid, _FOLDER_TYPE, noop_change.uid_ref, bound_uid
                    )
                continue
            if not _is_canonical_drive_uid(bound_uid):
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="verify_noop_folder",
                    reason=(
                        f"keeper-drive.v1 NOOP folder {noop_change.uid_ref!r} lacks a "
                        "canonical 22-character keeper_uid required by dependent creates"
                    ),
                    uid_ref=noop_change.uid_ref or "",
                    resource_type=noop_change.resource_type,
                    next_action="re-plan from live Keeper Drive state before applying",
                )
            noop_payload = noop_change.after or {}
            expected_name = str(
                noop_payload.get("name") or (noop_change.before or {}).get("name") or ""
            )
            parent_ref = noop_payload.get("parent_folder_uid_ref") or (
                noop_change.before or {}
            ).get("parent_folder_uid_ref")
            expected_parent: str | None = None
            if isinstance(parent_ref, str) and parent_ref.strip():
                resolved_parent = _resolve_uid_from_run_cache(
                    uid_to_keeper_uid, parent_ref.strip(), kind="folders"
                )
                if resolved_parent is None:
                    bare_parent = _strip_drive_prefix(parent_ref.strip(), "folders")
                    if _is_canonical_drive_uid(bare_parent):
                        resolved_parent = bare_parent
                if resolved_parent is None:
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="verify_noop_folder",
                        reason=(
                            f"keeper-drive.v1 NOOP folder {noop_change.uid_ref!r} "
                            f"parent_folder_uid_ref {parent_ref!r} could not be resolved"
                        ),
                        uid_ref=noop_change.uid_ref or "",
                        resource_type=noop_change.resource_type,
                        next_action="re-plan from live Keeper Drive state before applying",
                    )
                expected_parent = resolved_parent
            _verify_drive_noop_folder_readback(
                _commander_api,
                params,
                bound_uid,
                expected_name=expected_name,
                expected_parent_uid=expected_parent,
                command="verify_noop_folder",
                uid_ref=noop_change.uid_ref or "",
                resource_type=noop_change.resource_type,
            )
            _remember_created_uid(uid_to_keeper_uid, _FOLDER_TYPE, noop_change.uid_ref, bound_uid)

        for noop_change in ordered_changes:
            if noop_change.kind is not ChangeKind.NOOP or noop_change.resource_type != _FILE_TYPE:
                continue
            bare_ref = _strip_drive_prefix(str(noop_change.uid_ref or ""), "files")
            if bare_ref not in referenced_noop_files:
                continue
            bound_uid = str(noop_change.keeper_uid or "").strip()
            if dry_run:
                if _is_canonical_drive_uid(bound_uid):
                    _remember_created_uid(
                        uid_to_keeper_uid, _FILE_TYPE, noop_change.uid_ref, bound_uid
                    )
                continue
            if not _is_canonical_drive_uid(bound_uid):
                raise CapabilityError.from_command(
                    family=_KEEPER_DRIVE_FAMILY,
                    command="verify_noop_file",
                    reason=(
                        f"keeper-drive.v1 NOOP file {noop_change.uid_ref!r} lacks a "
                        "canonical 22-character keeper_uid required by dependent shares"
                    ),
                    uid_ref=noop_change.uid_ref or "",
                    resource_type=noop_change.resource_type,
                    next_action="re-plan from live Keeper Drive state before applying",
                )
            noop_payload = noop_change.after or {}
            expected_name = str(
                noop_payload.get("name") or (noop_change.before or {}).get("name") or ""
            )
            folder_ref = noop_payload.get("folder_uid_ref") or (noop_change.before or {}).get(
                "folder_uid_ref"
            )
            expected_folder_uid: str | None = None
            if isinstance(folder_ref, str) and folder_ref.strip():
                resolved_folder = _resolve_uid_from_run_cache(
                    uid_to_keeper_uid, folder_ref.strip(), kind="folders"
                )
                if resolved_folder is None:
                    bare_folder = _strip_drive_prefix(folder_ref.strip(), "folders")
                    if _is_canonical_drive_uid(bare_folder):
                        resolved_folder = bare_folder
                expected_folder_uid = resolved_folder
            _verify_drive_noop_file_readback(
                _commander_api,
                params,
                bound_uid,
                expected_name=expected_name,
                expected_folder_uid=expected_folder_uid,
                command="verify_noop_file",
                uid_ref=noop_change.uid_ref or "",
                resource_type=noop_change.resource_type,
            )
            _remember_created_uid(uid_to_keeper_uid, _FILE_TYPE, noop_change.uid_ref, bound_uid)

        outcomes: list[ApplyOutcome] = []

        for change in ordered_changes:
            rt = change.resource_type
            payload = change.after or {}

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    conflict_outcome(
                        change,
                        details={"reason": change.reason or "conflict"},
                        keeper_uid="",
                    )
                )
                continue

            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                bound_uid = str(change.keeper_uid or "").strip()
                outcomes.append(
                    noop_outcome(
                        change,
                        {"skipped": change.kind.value},
                        keeper_uid=bound_uid,
                    )
                )
                continue

            if change.kind is ChangeKind.DELETE:
                if getattr(plan, "allow_delete", False) is not True:
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="keeper_drive_delete",
                        reason="keeper-drive.v1 DELETE requires plan.allow_delete=True (--allow-delete)",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="re-run plan/apply with --allow-delete before deleting Keeper Drive resources",
                    )
                del_payload = change.before or payload
                if rt == _SHARE_TYPE:
                    file_ref = str(del_payload.get("file_uid_ref") or "")
                    grantee = str(del_payload.get("grantee") or "")
                    file_uid = change.keeper_uid or _resolve_uid_from_run_cache(
                        uid_to_keeper_uid, file_ref, kind="files"
                    )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
                                    "family": _KEEPER_DRIVE_FAMILY,
                                    "file_uid": file_uid,
                                    "grantee": grantee,
                                    "dry_run": True,
                                },
                                keeper_uid=file_uid or "",
                            )
                        )
                        continue
                    unshare_fn = getattr(_kd, "unshare_record_v3", None)
                    if not callable(unshare_fn):
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="unshare_record_v3",
                            reason=(
                                "keeper-drive.v1 share delete requires "
                                "keepercommander.nested_share_folder.unshare_record_v3"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="upgrade keepercommander to a version with Keeper Drive unshare helpers",
                        )
                    if not file_uid or not _is_canonical_drive_uid(file_uid) or not grantee:
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="unshare_record_v3",
                            reason="keeper-drive.v1 share delete requires canonical 22-character keeper_uid and grantee",
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="re-plan from live state so keeper_uid is populated",
                        )
                    _verify_drive_record_owned(
                        params,
                        file_uid,
                        command="unshare_record_v3",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                    result = _execute_verified_share_mutation(
                        _kd,
                        params,
                        command="unshare_record_v3",
                        action_label="delete",
                        file_uid=file_uid,
                        grantee=grantee,
                        expected_role_type=None,
                        expect_present=False,
                        allow_pending=False,
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        failure_next_action="verify the share exists in Keeper Drive",
                    )
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_uid": file_uid,
                                "grantee": grantee,
                                "result": _share_result_summary(result),
                            },
                            keeper_uid=file_uid,
                        )
                    )
                    continue

                if rt == _FILE_TYPE:
                    file_name = str(del_payload.get("name") or change.uid_ref or "")
                    file_uid = str(change.keeper_uid or "").strip() or (
                        _resolve_uid_from_run_cache(
                            uid_to_keeper_uid, change.uid_ref or "", kind="files"
                        )
                        or ""
                    )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
                                    "family": _KEEPER_DRIVE_FAMILY,
                                    "file_name": file_name,
                                    "file_uid": file_uid,
                                    "dry_run": True,
                                },
                                keeper_uid=file_uid,
                            )
                        )
                        continue
                    remove_rec_fn = getattr(_kd, "remove_record_v3", None)
                    if not callable(remove_rec_fn):
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="remove_record_v3",
                            reason=(
                                "keeper-drive.v1 file delete requires "
                                "keepercommander.nested_share_folder.remove_record_v3"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="upgrade keepercommander to a version with Keeper Drive remove helpers",
                        )
                    if not _is_canonical_drive_uid(file_uid):
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="remove_record_v3",
                            reason="keeper-drive.v1 remove_record_v3 requires a canonical 22-character Keeper record UID",
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="re-plan from live state so keeper_uid holds a canonical 22-character UID",
                        )
                    _sync_drive_readback(
                        _commander_api,
                        params,
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        label="file delete parent precheck",
                        next_action="inspect live Keeper Drive file state by exact UID before retrying",
                    )
                    _verify_drive_record_owned(
                        params,
                        file_uid,
                        command="remove_record_v3",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                    plan_folder_uids, ambiguous_folder_refs = _collect_plan_folder_uids(
                        plan, uid_to_keeper_uid
                    )
                    delete_folder_uid = _resolve_drive_file_delete_folder_uid(
                        params,
                        file_uid,
                        del_payload=del_payload,
                        plan_folder_uids=plan_folder_uids,
                        ambiguous_folder_refs=ambiguous_folder_refs,
                        command="remove_record_v3",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )

                    scope = startup_scope_from_params(params)
                    observed_rev = _drive_observed_revision(params, file_uid, kind="record")
                    rm_file_intent = DriveObjectMutateIntent(
                        action="remove_file",
                        target_uid=file_uid,
                        name=file_name or None,
                        folder_uid=delete_folder_uid,
                        uid_ref=change.uid_ref or None,
                        resource_type=rt,
                    )
                    _verified, write_lease = acquire_write_lease(
                        [{"uid": file_uid, "title": file_name or file_uid}],
                        id_key=lambda item: str(item["uid"]),
                        name_key=lambda item: str(item["title"]),
                        action="delete",
                        tenant_id=scope.tenant_id,
                        mc_context_id=scope.mc_context_id,
                        resource_type=rt,
                        observed_revision=observed_rev,
                        owner_proof=True,
                        target_id=file_uid,
                        entity_label="keeper_drive_file",
                    )
                    authority = IntentAuthorityIssuer.issue_direct_cli(
                        rm_file_intent,
                        canonical_bytes=_drive_canonical_bytes(rm_file_intent),
                        scope=scope,
                        params=params,
                        lease=write_lease,
                        observed_revision=observed_rev,
                    )
                    execute_sealed_operation(
                        authority,
                        scope=scope,
                        params=params,
                        lease=write_lease,
                        command_cls=_kd,
                        observed_revision=observed_rev,
                        readback=lambda tid, _out, **_kw: DriveObjectReadbackSnapshot(
                            params=_sync_drive_readback(
                                _commander_api,
                                params,
                                uid_ref=change.uid_ref or "",
                                resource_type=rt,
                                label="file delete readback",
                                next_action=(
                                    "inspect live Keeper Drive file state by exact UID before retrying"
                                ),
                            ),
                            target_uid=str(tid),
                        ),
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_name": file_name,
                                "file_uid": file_uid,
                            },
                            keeper_uid=file_uid,
                        )
                    )
                    continue

                if rt == _FOLDER_TYPE:
                    folder_name = str(del_payload.get("name") or change.uid_ref or "")
                    del_folder_uid = str(change.keeper_uid or "").strip() or (
                        _resolve_uid_from_run_cache(
                            uid_to_keeper_uid, change.uid_ref or "", kind="folders"
                        )
                        or ""
                    )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
                                    "family": _KEEPER_DRIVE_FAMILY,
                                    "folder_name": folder_name,
                                    "folder_uid": del_folder_uid,
                                    "dry_run": True,
                                },
                                keeper_uid=del_folder_uid,
                            )
                        )
                        continue
                    remove_fld_fn = getattr(_kd, "remove_folder_v3", None)
                    if not callable(remove_fld_fn):
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="remove_folder_v3",
                            reason=(
                                "keeper-drive.v1 folder delete requires "
                                "keepercommander.nested_share_folder.remove_folder_v3"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="upgrade keepercommander to a version with Keeper Drive remove helpers",
                        )
                    _verify_drive_folder_owned(
                        params,
                        del_folder_uid,
                        command="remove_folder_v3",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )

                    scope = startup_scope_from_params(params)
                    observed_rev = _drive_observed_revision(params, del_folder_uid, kind="folder")
                    rm_folder_intent = DriveObjectMutateIntent(
                        action="remove_folder",
                        target_uid=del_folder_uid,
                        name=folder_name or None,
                        uid_ref=change.uid_ref or None,
                        resource_type=rt,
                    )
                    _verified, write_lease = acquire_write_lease(
                        [{"uid": del_folder_uid, "title": folder_name or del_folder_uid}],
                        id_key=lambda item: str(item["uid"]),
                        name_key=lambda item: str(item["title"]),
                        action="delete",
                        tenant_id=scope.tenant_id,
                        mc_context_id=scope.mc_context_id,
                        resource_type=rt,
                        observed_revision=observed_rev,
                        owner_proof=True,
                        target_id=del_folder_uid,
                        entity_label="keeper_drive_folder",
                    )
                    authority = IntentAuthorityIssuer.issue_direct_cli(
                        rm_folder_intent,
                        canonical_bytes=_drive_canonical_bytes(rm_folder_intent),
                        scope=scope,
                        params=params,
                        lease=write_lease,
                        observed_revision=observed_rev,
                    )
                    execute_sealed_operation(
                        authority,
                        scope=scope,
                        params=params,
                        lease=write_lease,
                        command_cls=_kd,
                        observed_revision=observed_rev,
                        readback=lambda tid, _out, **_kw: DriveObjectReadbackSnapshot(
                            params=_sync_drive_readback(
                                _commander_api,
                                params,
                                uid_ref=change.uid_ref or "",
                                resource_type=rt,
                                label="folder delete readback",
                                next_action=(
                                    "inspect live Keeper Drive folder state by exact UID before retrying"
                                ),
                            ),
                            target_uid=str(tid),
                        ),
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "folder_name": folder_name,
                                "folder_uid": del_folder_uid,
                            },
                            keeper_uid=del_folder_uid,
                        )
                    )
                    continue

                outcomes.append(
                    noop_outcome(
                        change,
                        {"skipped_resource_type": rt},
                        keeper_uid="",
                    )
                )
                continue

            if rt == _SHARE_TYPE:
                file_ref = str(payload.get("file_uid_ref") or "")
                grantee = str(payload.get("grantee") or "")
                permission = str(payload.get("permission") or "read")
                role_name, role_type = _permission_to_commander_role(_kd, permission)
                file_uid = _resolve_uid_from_run_cache(uid_to_keeper_uid, file_ref, kind="files")

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "create" if change.kind is ChangeKind.CREATE else "update",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_uid": file_uid,
                                "grantee": grantee,
                                "permission": permission,
                                "role": role_name,
                                "dry_run": True,
                            },
                            keeper_uid=file_uid or "",
                        )
                    )
                    continue

                command_name = (
                    "share_record_v3"
                    if change.kind is ChangeKind.CREATE
                    else "update_record_share_v3"
                )
                command = getattr(_kd, command_name, None)
                if not callable(command):
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command=command_name,
                        reason=(
                            f"keeper-drive.v1 share apply requires "
                            f"keepercommander.nested_share_folder.{command_name}"
                        ),
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="upgrade keepercommander to a version with Keeper Drive share helpers",
                    )
                created_in_run = file_uid is not None
                if file_uid is None:
                    if change.keeper_uid and _is_canonical_drive_uid(change.keeper_uid):
                        file_uid = change.keeper_uid
                    else:
                        file_uid = _resolve_keeper_drive_record_uid(_kd, params, file_ref)
                if not file_uid or (not created_in_run and not _is_canonical_drive_uid(file_uid)):
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="resolve_nested_share_record_uid",
                        reason=f"keeper-drive.v1 share target could not be resolved to a canonical UID: {file_ref}",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="create the file record first or reference a canonical 22-character Keeper UID",
                    )
                if not created_in_run:
                    _verify_drive_record_owned(
                        params,
                        file_uid,
                        command=command_name,
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                if not grantee:
                    raise CapabilityError.from_command(
                        family=_KEEPER_DRIVE_FAMILY,
                        command="share_record_v3",
                        reason="keeper-drive.v1 share row missing grantee",
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                        next_action="set shares[].grantee to a Keeper user email",
                    )

                result = _execute_verified_share_mutation(
                    _kd,
                    params,
                    command=command_name,
                    action_label="apply",
                    file_uid=file_uid,
                    grantee=grantee,
                    expected_role_type=role_type,
                    expect_present=True,
                    allow_pending=True,
                    uid_ref=change.uid_ref or "",
                    resource_type=rt,
                    failure_next_action="verify the grantee exists and Keeper Drive sharing is enabled",
                )

                outcomes.append(
                    outcome(
                        change,
                        "create" if change.kind is ChangeKind.CREATE else "update",
                        {
                            "family": _KEEPER_DRIVE_FAMILY,
                            "file_uid": file_uid,
                            "grantee": grantee,
                            "permission": permission,
                            "role": role_name,
                            "result": _share_result_summary(result),
                        },
                        keeper_uid=file_uid,
                    )
                )
                continue

            if rt == _FOLDER_TYPE:
                folder_name = str(payload.get("name") or change.uid_ref or "")
                parent_ref = payload.get("parent_folder_uid_ref")
                parent_uid: str | None = None
                if parent_ref:
                    parent_ref_str = str(parent_ref).strip()
                    parent_uid = _resolve_uid_from_run_cache(
                        uid_to_keeper_uid, parent_ref_str, kind="folders"
                    )
                    if parent_uid is None:
                        bare_parent = _strip_drive_prefix(parent_ref_str, "folders")
                        if _is_canonical_drive_uid(bare_parent):
                            parent_uid = bare_parent
                    if parent_uid is None:
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="create_folder_v3",
                            reason=(
                                f"keeper-drive.v1 parent_folder_uid_ref {parent_ref!r} could not be "
                                "resolved; refusing to fall back to vault root"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="ensure the parent folder is created or resolved before this folder",
                        )

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "folder_name": folder_name,
                                "parent_uid": parent_uid,
                                "dry_run": True,
                            },
                            keeper_uid="",
                        )
                    )
                    continue

                scope = startup_scope_from_params(params)
                create_folder_intent = DriveObjectMutateIntent(
                    action="create_folder",
                    name=folder_name,
                    folder_uid=parent_uid,
                    uid_ref=change.uid_ref or None,
                    resource_type=rt,
                )
                lease_target = _drive_object_lease_target(create_folder_intent)
                _verified, write_lease = acquire_write_lease(
                    [{"uid": lease_target, "title": folder_name}],
                    id_key=lambda item: str(item["uid"]),
                    name_key=lambda item: str(item["title"]),
                    action="update",
                    tenant_id=scope.tenant_id,
                    mc_context_id=scope.mc_context_id,
                    resource_type=rt,
                    observed_revision="new",
                    owner_proof=True,
                    target_id=lease_target,
                    entity_label="keeper_drive_folder",
                )
                authority = IntentAuthorityIssuer.issue_direct_cli(
                    create_folder_intent,
                    canonical_bytes=_drive_canonical_bytes(create_folder_intent),
                    scope=scope,
                    params=params,
                    lease=write_lease,
                    observed_revision="new",
                )

                def _readback_create_folder(tid: Any, _out: Any, **_kw: Any) -> Any:
                    _sync_after_folder_create(
                        _commander_api,
                        params,
                        uid_ref=change.uid_ref or "",
                        resource_type=rt,
                    )
                    return DriveObjectReadbackSnapshot(params=params, target_uid=str(tid))

                verified_folder = execute_sealed_operation(
                    authority,
                    scope=scope,
                    params=params,
                    lease=write_lease,
                    command_cls=_kd,
                    observed_revision="new",
                    readback=_readback_create_folder,
                    uid_ref=change.uid_ref or "",
                    resource_type=rt,
                )
                new_uid = str(verified_folder.target_id)
                _remember_created_uid(uid_to_keeper_uid, _FOLDER_TYPE, change.uid_ref, new_uid)

                outcomes.append(
                    outcome(
                        change,
                        "create",
                        {
                            "family": _KEEPER_DRIVE_FAMILY,
                            "folder_name": folder_name,
                            "parent_uid": parent_uid or "",
                        },
                        keeper_uid=new_uid,
                    )
                )
                continue

            if rt == _FILE_TYPE:
                file_name = str(payload.get("name") or change.uid_ref or "")
                folder_ref = payload.get("folder_uid_ref")
                folder_uid: str | None = None
                if folder_ref:
                    folder_ref_str = str(folder_ref).strip()
                    folder_uid = _resolve_uid_from_run_cache(
                        uid_to_keeper_uid, folder_ref_str, kind="folders"
                    )
                    if folder_uid is None:
                        bare_folder = _strip_drive_prefix(folder_ref_str, "folders")
                        if _is_canonical_drive_uid(bare_folder):
                            folder_uid = bare_folder
                    if folder_uid is None:
                        raise CapabilityError.from_command(
                            family=_KEEPER_DRIVE_FAMILY,
                            command="create_record_v3",
                            reason=(
                                f"keeper-drive.v1 folder_uid_ref {folder_ref!r} could not be "
                                "resolved; refusing to fall back to vault root"
                            ),
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            next_action="ensure the destination folder is created or resolved before this file",
                        )

                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {
                                "family": _KEEPER_DRIVE_FAMILY,
                                "file_name": file_name,
                                "folder_uid": folder_uid,
                                "dry_run": True,
                            },
                            keeper_uid="",
                        )
                    )
                    continue

                scope = startup_scope_from_params(params)
                create_file_intent = DriveObjectMutateIntent(
                    action="create_file",
                    name=file_name,
                    folder_uid=folder_uid,
                    uid_ref=change.uid_ref or None,
                    resource_type=rt,
                )
                lease_target = _drive_object_lease_target(create_file_intent)
                _verified, write_lease = acquire_write_lease(
                    [{"uid": lease_target, "title": file_name}],
                    id_key=lambda item: str(item["uid"]),
                    name_key=lambda item: str(item["title"]),
                    action="update",
                    tenant_id=scope.tenant_id,
                    mc_context_id=scope.mc_context_id,
                    resource_type=rt,
                    observed_revision="new",
                    owner_proof=True,
                    target_id=lease_target,
                    entity_label="keeper_drive_file",
                )
                authority = IntentAuthorityIssuer.issue_direct_cli(
                    create_file_intent,
                    canonical_bytes=_drive_canonical_bytes(create_file_intent),
                    scope=scope,
                    params=params,
                    lease=write_lease,
                    observed_revision="new",
                )
                verified_record = execute_sealed_operation(
                    authority,
                    scope=scope,
                    params=params,
                    lease=write_lease,
                    command_cls=_kd,
                    observed_revision="new",
                    readback=lambda tid, _out, **_kw: DriveObjectReadbackSnapshot(
                        params=_sync_drive_readback(
                            _commander_api,
                            params,
                            uid_ref=change.uid_ref or "",
                            resource_type=rt,
                            label="sync after file create",
                            next_action=(
                                "inspect live Keeper Drive file state by exact UID before retrying"
                            ),
                        ),
                        target_uid=str(tid),
                    ),
                    uid_ref=change.uid_ref or "",
                    resource_type=rt,
                )
                new_uid = str(verified_record.target_id)
                _remember_created_uid(uid_to_keeper_uid, _FILE_TYPE, change.uid_ref, new_uid)

                outcomes.append(
                    outcome(
                        change,
                        "create",
                        {
                            "family": _KEEPER_DRIVE_FAMILY,
                            "file_name": file_name,
                            "folder_uid": folder_uid or "",
                            "note": "file content (source_path) not uploaded; record created as placeholder",
                        },
                        keeper_uid=new_uid,
                    )
                )
                continue

            outcomes.append(
                noop_outcome(
                    change,
                    {"skipped_resource_type": rt},
                    keeper_uid="",
                )
            )

        return outcomes

    def discover_keeper_drive(self, manifest_source: Any) -> dict[str, Any]:
        """Return manifest-scoped Keeper Drive readback for plan/re-plan.

        Commander exposes resolver/detail helpers but not a tenant-wide Drive
        inventory. This method therefore only reads rows named by the manifest.
        Missing rows are omitted, causing the diff to keep CREATE rows.
        """
        try:
            from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
                import_commander_module,
            )

            _kd = import_commander_module("keepercommander.nested_share_folder")
            _api = import_commander_module("keepercommander.api")
        except ImportError as exc:
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="nested_share_folder",
                reason="keeper-drive.v1 discover requires keepercommander nested share folder helpers",
                next_action="upgrade keepercommander to a version that provides nested_share_folder helpers",
            ) from exc

        params = self._get_keeper_params()
        try:
            _api.sync_down(params)
        except Exception as exc:
            safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
            raise CapabilityError.from_command(
                family=_KEEPER_DRIVE_FAMILY,
                command="sync_down",
                reason=f"keeper-drive.v1 discover sync failed: {type(exc).__name__}: {safe_exc}",
                next_action="verify Commander session before keeper-drive.v1 plan",
            ) from None

        live_folders: list[dict[str, Any]] = []
        live_files: list[dict[str, Any]] = []
        live_shares: list[dict[str, Any]] = []
        uid_to_keeper_uid: dict[str, str] = {}

        for folder in _manifest_items(manifest_source, "folders"):
            uid_ref = _item_value(folder, "uid_ref")
            explicit_uid = _item_value(folder, "keeper_uid")
            keeper_uid = _discover_resolve_drive_folder_uid(_kd, params, explicit_uid, uid_ref)
            if not keeper_uid:
                continue
            _remember_created_uid(uid_to_keeper_uid, _FOLDER_TYPE, uid_ref, keeper_uid)
            actual = getattr(params, "nested_share_folders", {}).get(keeper_uid)
            if not isinstance(actual, Mapping) or not actual.get("name"):
                raise CapabilityError(
                    reason="Keeper Drive folder detail readback is unavailable", uid_ref=uid_ref
                )
            live_folders.append(
                {
                    "uid_ref": uid_ref,
                    "keeper_uid": keeper_uid,
                    "name": actual["name"],
                    "parent_folder_uid_ref": str(actual.get("parent_uid") or ""),
                }
            )

        folder_refs = {
            row["keeper_uid"]: _namespaced_ref("folders", row["uid_ref"]) for row in live_folders
        }
        for row in live_folders:
            parent = row["parent_folder_uid_ref"]
            row["parent_folder_uid_ref"] = folder_refs.get(
                parent, _namespaced_ref("folders", parent) if parent else ""
            )

        record_uids: list[str] = []
        for file in _manifest_items(manifest_source, "files"):
            uid_ref = _item_value(file, "uid_ref")
            explicit_uid = _item_value(file, "keeper_uid")
            keeper_uid = _discover_resolve_drive_record_uid(_kd, params, explicit_uid, uid_ref)
            if not keeper_uid:
                continue
            _remember_created_uid(uid_to_keeper_uid, _FILE_TYPE, uid_ref, keeper_uid)
            record_uids.append(keeper_uid)
            actual = (
                getattr(params, "nested_share_record_data", {}).get(keeper_uid, {}).get("data_json")
            )
            memberships = getattr(params, "nested_share_folder_records", None)
            if (
                not isinstance(actual, Mapping)
                or not actual.get("title")
                or not isinstance(memberships, Mapping)
            ):
                raise CapabilityError(
                    reason="Keeper Drive file detail or location readback is unavailable",
                    uid_ref=uid_ref,
                )
            locations = [
                str(folder_uid)
                for folder_uid, record_uids_in_folder in memberships.items()
                if keeper_uid in record_uids_in_folder
            ]
            if len(locations) > 1:
                raise CapabilityError(
                    reason="Keeper Drive file has multiple folder locations; manifest supports one",
                    uid_ref=uid_ref,
                )
            location = locations[0] if locations else ""
            live_files.append(
                {
                    "uid_ref": uid_ref,
                    "keeper_uid": keeper_uid,
                    "name": actual["title"],
                    "folder_uid_ref": folder_refs.get(
                        location, _namespaced_ref("folders", location) if location else ""
                    ),
                }
            )

        file_refs = {
            row["keeper_uid"]: _namespaced_ref("files", row["uid_ref"]) for row in live_files
        }
        shares = _manifest_items(manifest_source, "shares")
        if shares:
            access_by_record = _record_accesses_by_uid(_kd, params, record_uids)
            for share in shares:
                uid_ref = _item_value(share, "uid_ref")
                file_ref = _item_value(share, "file_uid_ref")
                grantee = _item_value(share, "grantee")
                record_uid = _resolve_uid_from_run_cache(uid_to_keeper_uid, file_ref, kind="files")
                if not record_uid:
                    continue
                access_row = _matching_record_access(access_by_record.get(record_uid, []), grantee)
                if access_row is None:
                    continue
                live_shares.append(
                    {
                        "uid_ref": uid_ref,
                        "keeper_uid": record_uid,
                        "file_uid_ref": file_refs.get(record_uid, file_ref),
                        "grantee": grantee,
                        "permission": _permission_from_access_role(
                            access_row.get("access_role_type")
                        ),
                    }
                )

        return {"folders": live_folders, "files": live_files, "shares": live_shares}


__all__ = [
    "_FILE_TYPE",
    "_FOLDER_TYPE",
    "_KEEPER_DRIVE_FAMILY",
    "_PERMISSION_ROLE_NAMES",
    "_PERMISSION_ROLE_TYPES",
    "_ROLE_TYPE_TO_PERMISSION",
    "_SHARE_TYPE",
    "KeeperDriveHandler",
    "_identifier_candidates",
    "_is_folder_key_missing_error",
    "_item_value",
    "_manifest_items",
    "_matching_record_access",
    "_namespaced_ref",
    "_permission_from_access_role",
    "_permission_to_commander_role",
    "_record_accesses_by_uid",
    "_remember_created_uid",
    "_resolve_keeper_drive_folder_uid",
    "_resolve_keeper_drive_record_uid",
    "_resolve_uid_from_run_cache",
    "_share_result_message",
    "_share_result_success",
    "_share_result_summary",
    "_sync_after_folder_create",
]
