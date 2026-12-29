"""Sealed contracts, intents, ownership helpers, and readback verifiers for Vault operations."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.field_names import (
    canonical_collision_key,
    extract_field_label,
    has_disallowed_field_label_char,
)
from keeper_manifest.core.metadata import (
    is_ownership_marker_label,
    is_reserved_system_label,
)
from keeper_manifest.providers._gateway._contract_base import (
    _MISSING,
    EffectFieldProjection,
    FolderScopeMode,
    NotFoundReadbackSentinel,
    ResultContract,
    SealedIntent,
    SealedOperationContract,
    UncertainWriteEffectError,
    _assert_raw_tenant_matches_scope,
    _entry_digest,
    _entry_name,
    _entry_size,
    _extract_record_cache,
    _extract_single_record,
    _fields_match_expected,
    _normalize_optional_non_empty_str,
    _parse_data_unencrypted,
    _precondition_target_uid,
    _record_in_folder_snapshot,
    _require_native_token,
    _require_non_empty_str,
    _require_sha256_hex,
    _require_single_filename,
    _resolve_static_target_uid,
    _select_attachment_candidates,
    _validate_json_array_str,
    _verify_effect_projections,
    _verify_intent_scope_precondition,
    verify_contract_folder_scope,
)
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    _target_folder_arg,
    assert_scope_preserved,
)


def _validate_custom_fields_array_str(
    raw: str,
    *,
    field_name: str,
    reject_reserved: bool,
) -> str:
    validated = _validate_json_array_str(raw, field_name=field_name)
    parsed = json.loads(validated)
    seen: set[str] = set()
    ownership_marker_count = 0
    for idx, entry in enumerate(parsed):
        if not isinstance(entry, Mapping):
            raise ValueError(f"{field_name}[{idx}] must be a JSON object")
        raw_label = extract_field_label(entry)
        if raw_label is None:
            raise ValueError(f"{field_name}[{idx}] is missing a non-empty label (label/name/key)")
        if reject_reserved and is_reserved_system_label(raw_label):
            raise ValueError(
                f"{field_name}[{idx}] label {raw_label!r} is reserved for internal system metadata"
            )
        if has_disallowed_field_label_char(raw_label):
            raise ValueError(
                f"{field_name}[{idx}] contains disallowed control or invisible Unicode characters"
            )
        if is_ownership_marker_label(raw_label):
            ownership_marker_count += 1
            if ownership_marker_count > 1:
                raise ValueError(f"{field_name} contains duplicate ownership markers")
        ckey = canonical_collision_key(raw_label)
        if not ckey:
            raise ValueError(
                f"{field_name}[{idx}] label {raw_label!r} has an empty canonical identity"
            )
        if ckey in seen:
            raise ValueError(
                f"{field_name} contains duplicate or colliding field label {raw_label!r}"
            )
        seen.add(ckey)
    return validated


@dataclass(frozen=True, kw_only=True)
class AttachmentReadbackSnapshot:
    """Typed raw attachment readback carrying backend params plus stream-verified digest."""

    params: Any
    verified_sha256: str | None = None
    verified_name: str | None = None
    verified_size: int | None = None

    @property
    def record_cache(self) -> Any:
        if isinstance(self.params, Mapping):
            return self.params.get("record_cache")
        return getattr(self.params, "record_cache", None)


@dataclass(frozen=True, kw_only=True)
class VaultRecordCreateIntent(SealedIntent):
    """Typed intent for creating a vault record via ``RecordAddCommand`` or sidecar add."""

    folder_uid: str = ""
    record_type: str
    title: str
    fields_json: str = "[]"
    custom_json: str = "[]"
    notes: str | None = None
    generate: bool = False
    labels: Any = None
    uid_ref: str | None = None
    allow_root: bool = False
    use_add_record_to_folder: bool = False
    allow_reserved_custom_markers: bool = False
    preexisting_uids: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.allow_root, bool):
            raise TypeError("allow_root must be a bool")
        if not isinstance(self.use_add_record_to_folder, bool):
            raise TypeError("use_add_record_to_folder must be a bool")
        if not isinstance(self.allow_reserved_custom_markers, bool):
            raise TypeError("allow_reserved_custom_markers must be a bool")
        if not isinstance(self.folder_uid, str):
            raise TypeError("folder_uid must be a string")
        if self.folder_uid or not self.allow_root:
            object.__setattr__(
                self, "folder_uid", _require_native_token(self.folder_uid, field_name="folder_uid")
            )
        object.__setattr__(
            self, "record_type", _require_non_empty_str(self.record_type, field_name="record_type")
        )
        if not isinstance(self.title, str):
            raise TypeError("title must be a string")
        object.__setattr__(
            self,
            "fields_json",
            _validate_json_array_str(self.fields_json, field_name="fields_json"),
        )
        object.__setattr__(
            self,
            "custom_json",
            _validate_custom_fields_array_str(
                self.custom_json,
                field_name="custom_json",
                reject_reserved=not self.allow_reserved_custom_markers,
            ),
        )
        if self.notes is not None and not isinstance(self.notes, str):
            raise TypeError("notes must be a string or None")
        if not isinstance(self.generate, bool):
            raise TypeError("generate must be a bool")
        if self.uid_ref is not None:
            object.__setattr__(
                self,
                "uid_ref",
                _normalize_optional_non_empty_str(self.uid_ref, field_name="uid_ref"),
            )
        if not isinstance(self.preexisting_uids, frozenset):
            raise TypeError("preexisting_uids must be a frozenset of strings")
        object.__setattr__(
            self,
            "preexisting_uids",
            frozenset(str(uid) for uid in self.preexisting_uids if isinstance(uid, str)),
        )


@dataclass(frozen=True, kw_only=True)
class AttachmentUploadIntent(SealedIntent):
    """Typed intent for ``upload-attachment`` bound strictly to immutable content bytes.

    Carries no mutable filesystem path; ``dispatch_sealed_transport`` stages
    verified ``canonical_bytes`` inside a private ``0700`` temporary root with
    ``0400`` read-only permissions for the duration of the command.
    """

    target_uid: str
    expected_name: str
    expected_size: int
    expected_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )
        object.__setattr__(
            self,
            "expected_name",
            _require_single_filename(self.expected_name, field_name="expected_name"),
        )
        if isinstance(self.expected_size, bool) or not isinstance(self.expected_size, int):
            raise TypeError("expected_size must be an int")
        if self.expected_size < 0:
            raise ValueError("expected_size must be >= 0")
        digest = _require_non_empty_str(self.expected_sha256, field_name="expected_sha256").lower()
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ValueError("expected_sha256 must be a 64-character lowercase hex SHA-256 digest")
        object.__setattr__(self, "expected_sha256", digest)


# -- 1. VaultRecordCreateIntent --------------------------------------------


def _build_vault_create_cmd(intent: VaultRecordCreateIntent) -> tuple[str, ...]:
    if intent.folder_uid:
        return ("record-add", "--folder", intent.folder_uid, "--title", intent.title)
    return ("record-add", "--title", intent.title)


def _precondition_vault_create(
    intent: VaultRecordCreateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    from keeper_manifest.providers._gateway.scope import _target_folder_arg  # noqa: PLC0415

    _verify_intent_scope_precondition(
        intent,
        scope,
        params,
        target_folder_uid=_target_folder_arg(intent.folder_uid, scope),
    )


def _resolve_vault_create_uid(_intent: VaultRecordCreateIntent, write_output: Any) -> str:
    if isinstance(write_output, str):
        uid_str = write_output.strip()
    elif isinstance(write_output, bytes):
        uid_str = write_output.decode("utf-8", errors="replace").strip()
    elif write_output is not None:
        uid_str = str(write_output).strip()
    else:
        uid_str = ""
    if not uid_str:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="RecordAddCommand",
            reason="Commander record-add did not return a record UID",
            next_action="verify keepercommander record-add for typed records in shared folders",
        )
    return _require_native_token(uid_str, field_name="created record UID")


def _extract_vault_create_folder(
    ctx: Mapping[str, Any], intent: VaultRecordCreateIntent, target_id: str, raw: Any
) -> Any:
    if not intent.folder_uid and intent.allow_root:
        sub_cache = (
            raw.get("subfolder_record_cache")
            if isinstance(raw, Mapping)
            else getattr(raw, "subfolder_record_cache", None)
        )
        if isinstance(sub_cache, Mapping):
            for f_uid, rec_uids in sub_cache.items():
                if f_uid and rec_uids and target_id in rec_uids:
                    return str(f_uid)
        return ""
    rec = ctx["rec"]
    for key in ("folder_uid", "parent_uid"):
        val = rec.get(key)
        if val is not None:
            return str(val)
    if _record_in_folder_snapshot(raw, rec, target_id, intent.folder_uid):
        return intent.folder_uid
    return _MISSING


def _extract_vault_create_generated_password(
    ctx: Mapping[str, Any], _intent: VaultRecordCreateIntent, _target_id: str, _raw: Any
) -> Any:
    fields = ctx["data"].get("fields")
    if not isinstance(fields, list):
        return _MISSING
    for item in fields:
        if not isinstance(item, Mapping) or item.get("type") != "password":
            continue
        vals = item.get("value")
        if isinstance(vals, list) and any(isinstance(v, str) and bool(v) for v in vals):
            return True
        return False
    return _MISSING


def _extract_vault_create_field_list(ctx: Mapping[str, Any], key: str, requested_json: str) -> Any:
    data = ctx["data"]
    if key in data:
        val = data[key]
        return val if isinstance(val, list) else _MISSING
    if not json.loads(requested_json):
        return []
    return _MISSING


_VAULT_CREATE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="folder_uid",
        readback_key="record.folder_uid|parent_uid|subfolder_record_cache|shared_folder_cache",
        is_requested=lambda _i: True,
        extract=_extract_vault_create_folder,
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="record_type",
        readback_key="data_unencrypted.type",
        is_requested=lambda _i: True,
        extract=lambda ctx, _i, _t, _r: ctx["data"]["type"] if "type" in ctx["data"] else _MISSING,
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="title",
        readback_key="data_unencrypted.title",
        is_requested=lambda _i: True,
        extract=lambda ctx, _i, _t, _r: (
            ctx["data"]["title"] if "title" in ctx["data"] else _MISSING
        ),
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="fields_json",
        readback_key="data_unencrypted.fields",
        is_requested=lambda _i: True,
        extract=lambda ctx, i, _t, _r: _extract_vault_create_field_list(
            ctx, "fields", i.fields_json
        ),
        compare=lambda req, obs, intent, _c: _fields_match_expected(
            obs, json.loads(req), generated_password_allowed=intent.generate
        ),
    ),
    EffectFieldProjection(
        intent_field="custom_json",
        readback_key="data_unencrypted.custom",
        is_requested=lambda _i: True,
        extract=lambda ctx, i, _t, _r: _extract_vault_create_field_list(
            ctx, "custom", i.custom_json
        ),
        compare=lambda req, obs, _i, _c: _fields_match_expected(
            obs, json.loads(req), generated_password_allowed=False
        ),
    ),
    EffectFieldProjection(
        intent_field="notes",
        readback_key="data_unencrypted.notes",
        is_requested=lambda i: i.notes is not None and bool(i.notes.strip()),
        extract=lambda ctx, _i, _t, _r: (
            ctx["data"]["notes"]
            if "notes" in ctx["data"] and ctx["data"]["notes"] is not None
            else _MISSING
        ),
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="generate",
        readback_key="data_unencrypted.fields[type=password].value",
        is_requested=lambda i: i.generate is True,
        extract=_extract_vault_create_generated_password,
        compare=lambda _req, obs, _i, _c: obs is True,
    ),
    EffectFieldProjection(
        intent_field="preexisting_uids",
        readback_key="record_cache.uid_not_preexisting",
        is_requested=lambda i: bool(i.preexisting_uids),
        extract=lambda _c, _i, target_id, _r: target_id,
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs not in req,
    ),
    EffectFieldProjection(
        intent_field="labels",
        readback_key="unobservable:recordv3.labels",
        is_requested=lambda i: i.labels is not None,
        extract=lambda _c, _i, _t, _r: _MISSING,
        compare=lambda _req, _obs, _i, _c: False,
        backend_observable=False,
        description="Pinned keepercommander.commands.recordv3.RecordAddCommand never reads labels",
    ),
)


def _verify_vault_create_raw(
    intent: VaultRecordCreateIntent,
    scope: ImmutableStartupScope,
    created_uid: str,
    raw: Any,
) -> None:
    _assert_raw_tenant_matches_scope(raw, scope, label="vault record create")
    rec = _extract_single_record(raw, created_uid, label="vault record create")
    data = _parse_data_unencrypted(rec)
    if data is None:
        raise CapabilityError(
            reason=(
                f"vault record create: raw readback for {created_uid!r} is missing parseable "
                "data_unencrypted payload"
            ),
            next_action="inspect created record payload in Keeper before retrying",
        )
    contract = _VAULT_RECORD_CREATE_CONTRACT
    _verify_effect_projections(contract, intent, created_uid, {"rec": rec, "data": data}, raw)


def require_owned_record(params: Any, record_uid: str) -> None:
    """Require explicit server-derived ``owner is True`` on *record_uid* in *params*."""
    if params is None:
        raise PermissionError(
            f"record ownership verification requires live session params for {record_uid!r}"
        )
    rec_cache = _extract_record_cache(params)
    rec = rec_cache.get(record_uid) if isinstance(rec_cache, Mapping) else None
    if not isinstance(rec, Mapping):
        raise OwnershipError(
            reason=f"record {record_uid!r} is absent from live record_cache",
            live_identifier=record_uid,
        )
    raw_uid = rec.get("record_uid")
    if raw_uid is not None and str(raw_uid) != record_uid:
        raise OwnershipError(
            reason=(
                f"record_uid {raw_uid!r} in record_cache did not match expected {record_uid!r}"
            ),
            live_identifier=record_uid,
        )
    owner_cache = getattr(params, "record_owner_cache", None)
    owner_entry = owner_cache.get(record_uid) if isinstance(owner_cache, Mapping) else None
    if getattr(owner_entry, "owner", None) is not True:
        raise OwnershipError(
            reason=f"record {record_uid!r} native ownership is unverified",
            live_identifier=record_uid,
        )


def _is_shared_folder_node(node: Any) -> bool:
    if node is None:
        return False
    node_type = str(getattr(node, "type", "") or "").strip().casefold()
    if node_type in {"shared_folder", "shared_folder_folder"}:
        return True
    if type(node).__name__ in {"SharedFolderNode", "SharedFolderFolderNode"}:
        return True
    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        sub_mod = import_commander_module("keepercommander.subfolder")
        classes = tuple(
            cls
            for cls in (
                getattr(sub_mod, "SharedFolderNode", None),
                getattr(sub_mod, "SharedFolderFolderNode", None),
            )
            if isinstance(cls, type)
        )
        if classes and isinstance(node, classes):
            return True
    except ImportError:
        pass
    return False


def _folder_is_shared(params: Any, folder_uid: str) -> bool:
    shared_folders = getattr(params, "shared_folder_cache", None)
    if isinstance(shared_folders, Mapping) and folder_uid in shared_folders:
        return True
    for cache_attr in ("subfolder_cache", "folder_cache"):
        cache = getattr(params, cache_attr, None)
        if not isinstance(cache, Mapping):
            continue
        node = cache.get(folder_uid)
        if _is_shared_folder_node(node):
            return True
        node_sf_uid = getattr(node, "shared_folder_uid", None) if node is not None else None
        if isinstance(node_sf_uid, str) and node_sf_uid.strip():
            return True
    return False


def _record_in_shared_folder_caches(params: Any, record_uid: str, rec: Mapping[str, Any]) -> bool:
    sfr_cache = getattr(params, "shared_folder_record_cache", None)
    if isinstance(sfr_cache, Mapping):
        if record_uid in sfr_cache:
            return True
        for val in sfr_cache.values():
            if isinstance(val, (set, frozenset, list, tuple, Mapping)) and record_uid in val:
                return True
    shared_folders = getattr(params, "shared_folder_cache", None)
    if isinstance(shared_folders, Mapping):
        for sf_entry in shared_folders.values():
            if not isinstance(sf_entry, Mapping):
                continue
            for entry in sf_entry.get("records") or ():
                r_uid = (
                    entry.get("record_uid") or entry.get("uid")
                    if isinstance(entry, Mapping)
                    else entry
                )
                if str(r_uid or "") == record_uid:
                    return True
    sub_cache = getattr(params, "subfolder_record_cache", None)
    if isinstance(sub_cache, Mapping):
        for folder_uid, members in sub_cache.items():
            if (
                isinstance(members, (set, frozenset, list, tuple, Mapping))
                and record_uid in members
            ):
                if _folder_is_shared(params, str(folder_uid)):
                    return True
    for key in ("folder_uid", "parent_uid"):
        val = rec.get(key)
        if isinstance(val, str) and val.strip() and _folder_is_shared(params, val.strip()):
            return True
    return False


def _validate_private_shares_payload(
    shares: Any,
    *,
    archive_record_uid: str,
    is_live: bool,
) -> None:
    if not isinstance(shares, Mapping):
        raise CapabilityError(
            reason=(
                f"archive record {archive_record_uid!r}: share permissions payload is missing "
                "or malformed; refusing unverified archive target"
            ),
            resource_type="archive_record",
            next_action="verify share state for the archive record in Keeper before retrying",
        )
    has_sf = "shared_folder_permissions" in shares
    has_up = "user_permissions" in shares
    if is_live and (not has_sf or not has_up):
        raise CapabilityError(
            reason=(
                f"archive record {archive_record_uid!r}: live share check returned incomplete "
                "permissions payload"
            ),
            resource_type="archive_record",
            next_action="verify share state for the archive record in Keeper before retrying",
        )
    if has_sf:
        sf_perms = shares.get("shared_folder_permissions")
        if not isinstance(sf_perms, list):
            raise CapabilityError(
                reason=(
                    f"archive record {archive_record_uid!r}: shared_folder_permissions is malformed"
                ),
                resource_type="archive_record",
                next_action="use a private, unshared v3 archive record",
            )
        if len(sf_perms) > 0:
            raise CapabilityError(
                reason=(
                    f"archive record {archive_record_uid!r}: record is shared via "
                    f"{len(sf_perms)} shared folder permission(s); must be private and unshared"
                ),
                resource_type="archive_record",
                next_action="move or choose a private, unshared v3 record owned only by you",
            )
    if has_up:
        user_perms = shares.get("user_permissions")
        if not isinstance(user_perms, list):
            raise CapabilityError(
                reason=(f"archive record {archive_record_uid!r}: user_permissions is malformed"),
                resource_type="archive_record",
                next_action="use a private, unshared v3 archive record",
            )
        if len(user_perms) > 1:
            raise CapabilityError(
                reason=(
                    f"archive record {archive_record_uid!r}: record has {len(user_perms)} "
                    "user_permissions entries; archive record must not be shared with other users"
                ),
                resource_type="archive_record",
                next_action="use a private, unshared v3 record accessible only to the owner",
            )
        for perm in user_perms:
            if not isinstance(perm, Mapping) or perm.get("owner") is not True:
                raise CapabilityError(
                    reason=(
                        f"archive record {archive_record_uid!r}: user_permissions contains a "
                        "non-owner entry; archive record must be private and unshared"
                    ),
                    resource_type="archive_record",
                    next_action="remove all non-owner shares or select a private v3 record",
                )


# -- 4. AttachmentUploadIntent ---------------------------------------------


def _attachment_entry_match_status(entry: Any, intent: AttachmentUploadIntent) -> str:
    """Return ``"verified"``, ``"missing_digest"``, or ``"mismatch"`` for one raw entry."""
    if isinstance(entry, Mapping):
        name = entry.get("name") or entry.get("title") or entry.get("file_name")
        size = entry.get("size")
        digest = entry.get("sha256") or entry.get("digest")
    else:
        name = getattr(entry, "name", None) or getattr(entry, "title", None)
        size = getattr(entry, "size", None)
        digest = getattr(entry, "sha256", None) or getattr(entry, "digest", None)
    if not isinstance(name, str) or name != intent.expected_name:
        return "mismatch"
    if size is None or isinstance(size, bool):
        return "mismatch"
    try:
        if int(size) != intent.expected_size:
            return "mismatch"
    except (ValueError, TypeError):
        return "mismatch"
    if digest is None:
        return "missing_digest"
    if not isinstance(digest, str) or digest.strip().lower() != intent.expected_sha256:
        return "mismatch"
    return "verified"


def _build_attachment_upload_cmd(intent: AttachmentUploadIntent) -> tuple[str, ...]:
    return ("upload-attachment", f"--file={intent.expected_name}", "--", intent.target_uid)


def _extract_attachment_name(
    ctx: Mapping[str, Any], _intent: AttachmentUploadIntent, _target_id: str, _raw: Any
) -> Any:
    entry = ctx.get("entry")
    if not isinstance(entry, Mapping):
        return _MISSING
    name = _entry_name(entry)
    return name if name is not None else _MISSING


def _extract_attachment_size(
    ctx: Mapping[str, Any], _intent: AttachmentUploadIntent, _target_id: str, _raw: Any
) -> Any:
    entry = ctx.get("entry")
    if not isinstance(entry, Mapping):
        return _MISSING
    size = _entry_size(entry)
    if size is _MISSING:
        return _MISSING
    if isinstance(size, bool):
        return size
    try:
        return int(size)
    except (ValueError, TypeError):
        return size


def _extract_attachment_digest(
    ctx: Mapping[str, Any], _intent: AttachmentUploadIntent, _target_id: str, _raw: Any
) -> Any:
    entry = ctx.get("entry")
    if not isinstance(entry, Mapping):
        return _MISSING
    digest = _entry_digest(entry)
    if digest is not _MISSING:
        return digest
    snap_digest = ctx.get("snapshot_digest")
    if isinstance(snap_digest, str) and snap_digest:
        return snap_digest
    return _MISSING


_ATTACHMENT_UPLOAD_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="expected_name",
        readback_key="attachments[*].name|fileRef.name",
        is_requested=lambda _i: True,
        extract=_extract_attachment_name,
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs == req,
    ),
    EffectFieldProjection(
        intent_field="expected_size",
        readback_key="attachments[*].size|fileRef.size",
        is_requested=lambda _i: True,
        extract=_extract_attachment_size,
        compare=lambda req, obs, _i, _c: not isinstance(obs, bool) and obs == req,
    ),
    EffectFieldProjection(
        intent_field="expected_sha256",
        readback_key="attachments[*].sha256|digest|snapshot.verified_sha256",
        is_requested=lambda _i: True,
        extract=_extract_attachment_digest,
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs == req,
    ),
)


def _verify_attachment_upload_raw(
    intent: AttachmentUploadIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    snapshot_digest: str | None = None
    underlying = raw
    if isinstance(raw, AttachmentReadbackSnapshot):
        underlying = raw.params
        if raw.verified_name is not None and raw.verified_name != intent.expected_name:
            raise CapabilityError(
                reason=(
                    f"upload-attachment: snapshot name {raw.verified_name!r} did not match "
                    f"expected {intent.expected_name!r}"
                ),
                next_action="inspect record attachments in Keeper before retrying",
            )
        if raw.verified_size is not None and raw.verified_size != intent.expected_size:
            raise CapabilityError(
                reason=(
                    f"upload-attachment: snapshot size {raw.verified_size!r} did not match "
                    f"expected {intent.expected_size!r}"
                ),
                next_action="inspect record attachments in Keeper before retrying",
            )
        if isinstance(raw.verified_sha256, str) and raw.verified_sha256.strip():
            snapshot_digest = raw.verified_sha256.strip().lower()
            if snapshot_digest != intent.expected_sha256:
                raise CapabilityError(
                    reason=(
                        f"upload-attachment: stream-verified digest mismatch for "
                        f"{intent.expected_name!r} on {target_uid!r}"
                    ),
                    next_action="inspect record attachments in Keeper before retrying",
                )

    _assert_raw_tenant_matches_scope(underlying, scope, label="upload-attachment")
    rec = _extract_single_record(underlying, target_uid, label="upload-attachment")

    candidates = _select_attachment_candidates(underlying, target_uid, rec)
    selected_entry: dict[str, Any] | None = None
    for cand in candidates:
        if _entry_name(cand) == intent.expected_name:
            # Prefer a candidate that fully matches size + digest when duplicates share a name.
            status = _attachment_entry_match_status(cand, intent)
            if status == "verified":
                selected_entry = cand
                break
            if selected_entry is None:
                selected_entry = cand

    contract = _ATTACHMENT_UPLOAD_CONTRACT
    _verify_effect_projections(
        contract,
        intent,
        target_uid,
        {"entry": selected_entry, "snapshot_digest": snapshot_digest},
        underlying,
    )


_VAULT_RECORD_CREATE_CONTRACT = SealedOperationContract(
    intent_type=VaultRecordCreateIntent,
    operation_name="vault.record.create",
    result_contract=ResultContract.UID_RETURN,
    transport_kind="vault_record_add_sdk",
    lease_kind="create",
    verb="record-add",
    build_command=_build_vault_create_cmd,
    verify_precondition=_precondition_vault_create,
    resolve_target_id=_resolve_vault_create_uid,
    verify_raw_readback=_verify_vault_create_raw,
    folder_scope_mode=FolderScopeMode.CREATE_IN_PIN,
    declared_folder_uid=lambda intent: intent.folder_uid,
    effect_projections=_VAULT_CREATE_PROJECTIONS,
    non_effect_fields=frozenset(
        {"uid_ref", "allow_root", "use_add_record_to_folder", "allow_reserved_custom_markers"}
    ),
    default_action="create",
    requires_ownership=False,
    family="keeper-vault.v1",
    next_action="inspect live vault records by exact UID before retrying",
)

_ATTACHMENT_UPLOAD_CONTRACT = SealedOperationContract(
    intent_type=AttachmentUploadIntent,
    operation_name="vault.attachment.upload",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_cli",
    lease_kind="write",
    verb="upload-attachment",
    build_command=_build_attachment_upload_cmd,
    verify_precondition=_precondition_target_uid,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_attachment_upload_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid,),
    ),
    effect_projections=_ATTACHMENT_UPLOAD_PROJECTIONS,
    non_effect_fields=frozenset({"target_uid"}),
    default_action="update",
    family="keeper-vault.v1",
    next_action="inspect record attachments in Keeper before retrying",
)


@dataclass(frozen=True, kw_only=True)
class VaultFolderCreateReadbackSnapshot:
    """Typed raw readback snapshot for ``VaultFolderCreateIntent``."""

    resolved_uid: str
    params: Any


@dataclass(frozen=True, kw_only=True)
class VaultFolderCreateIntent(SealedIntent):
    """Typed intent for creating a shared folder via ``mkdir -sf``."""

    path: str
    expected_parent_uid: str = ""
    manage_records: bool = False
    manage_users: bool = False
    can_edit: bool = False
    can_share: bool = False
    preexisting_uids: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        clean_path = _require_non_empty_str(self.path, field_name="path")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean_path):
            raise ValueError("path must not contain control characters")
        object.__setattr__(self, "path", clean_path)
        if not isinstance(self.expected_parent_uid, str):
            raise TypeError("expected_parent_uid must be a string")
        if self.expected_parent_uid:
            object.__setattr__(
                self,
                "expected_parent_uid",
                _require_native_token(self.expected_parent_uid, field_name="expected_parent_uid"),
            )
        for attr in ("manage_records", "manage_users", "can_edit", "can_share"):
            if not isinstance(getattr(self, attr), bool):
                raise TypeError(f"{attr} must be a bool")
        if not isinstance(self.preexisting_uids, frozenset):
            raise TypeError("preexisting_uids must be a frozenset of strings")
        object.__setattr__(
            self,
            "preexisting_uids",
            frozenset(str(uid) for uid in self.preexisting_uids if isinstance(uid, str)),
        )


@dataclass(frozen=True, kw_only=True)
class VaultRecordBatchMutateIntent(SealedIntent):
    """Typed intent for batched ``vault/records_update`` ownership marker writes."""

    target_uids: tuple[str, ...]
    intent_digest: str
    expected_marker_payloads: tuple[tuple[str, str], ...]
    chunk_size: int = 100
    action: str = "batch_update_markers"

    def __post_init__(self) -> None:
        if not isinstance(self.target_uids, tuple) or not self.target_uids:
            raise ValueError("target_uids must be a non-empty tuple of native UIDs")
        cleaned_uids = tuple(
            sorted(
                {_require_native_token(uid, field_name="target_uids") for uid in self.target_uids}
            )
        )
        if len(cleaned_uids) != len(self.target_uids):
            raise ValueError("target_uids must not contain duplicates")
        object.__setattr__(self, "target_uids", cleaned_uids)
        object.__setattr__(
            self,
            "intent_digest",
            _require_sha256_hex(self.intent_digest, field_name="intent_digest"),
        )
        if not isinstance(self.expected_marker_payloads, tuple):
            raise TypeError("expected_marker_payloads must be a tuple of (uid, payload) pairs")
        pairs: dict[str, str] = {}
        for item in self.expected_marker_payloads:
            if not isinstance(item, tuple) or len(item) != 2:
                raise ValueError("expected_marker_payloads entries must be (uid, payload) 2-tuples")
            uid, payload = item
            clean_uid = _require_native_token(uid, field_name="expected_marker_payloads.uid")
            if not isinstance(payload, str):
                raise TypeError("expected_marker_payloads payload must be a string")
            if clean_uid in pairs:
                raise ValueError("expected_marker_payloads contains duplicate UIDs")
            pairs[clean_uid] = payload
        if tuple(sorted(pairs)) != cleaned_uids:
            raise ValueError("expected_marker_payloads UIDs must match target_uids")
        object.__setattr__(
            self,
            "expected_marker_payloads",
            tuple((uid, pairs[uid]) for uid in cleaned_uids),
        )
        if (
            isinstance(self.chunk_size, bool)
            or not isinstance(self.chunk_size, int)
            or self.chunk_size < 1
        ):
            raise ValueError("chunk_size must be a positive integer")
        object.__setattr__(self, "action", _require_non_empty_str(self.action, field_name="action"))


def _build_vault_folder_create_cmd(intent: VaultFolderCreateIntent) -> tuple[str, ...]:
    args = ["mkdir", "-sf"]
    if intent.manage_records:
        args.append("--manage-records")
    if intent.manage_users:
        args.append("--manage-users")
    if intent.can_edit:
        args.append("--can-edit")
    if intent.can_share:
        args.append("--can-share")
    args.append(intent.path)
    return tuple(args)


def _precondition_vault_folder_create(
    intent: VaultFolderCreateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    if params is None:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="mkdir",
            reason=(
                "create_shared_folder requires an authenticated in-process Keeper session "
                "to attest scope and verify backend readback"
            ),
            uid_ref=intent.path,
            resource_type="shared_folder",
            next_action="authenticate Keeper Commander session before creating shared folders",
        )
    _verify_intent_scope_precondition(intent, scope, params)
    if scope.startup_folder_uid is not None:
        assert_scope_preserved(
            scope,
            params=params,
            target_folder_uid=_target_folder_arg(intent.expected_parent_uid, scope),
        )
        verify_contract_folder_scope(_VAULT_FOLDER_CREATE_CONTRACT, intent, scope, params)


def _resolve_vault_folder_create_uid(
    _intent: VaultFolderCreateIntent, _write_output: Any
) -> str | None:
    # Shared folder native UID is resolved strictly from fresh post-write readback.
    return None


def _verify_vault_folder_create_raw(
    intent: VaultFolderCreateIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, VaultFolderCreateReadbackSnapshot):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="mkdir",
            reason="create_shared_folder post-write readback verification failed: invalid snapshot",
            uid_ref=intent.path,
            resource_type="shared_folder",
            next_action="verify shared-folder creation in Keeper vault before retrying",
        )
    live_params = raw.params
    if live_params is not None:
        _assert_raw_tenant_matches_scope(live_params, scope, label="vault.folder.mutate")
    if (
        not isinstance(raw.resolved_uid, str)
        or raw.resolved_uid != target_uid
        or live_params is None
        or target_uid in intent.preexisting_uids
    ):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="mkdir",
            reason=(
                f"create_shared_folder post-write readback verification failed for {target_uid!r}"
            ),
            uid_ref=intent.path,
            resource_type="shared_folder",
            next_action="verify shared-folder creation in Keeper vault before retrying",
        )
    folder_cache = getattr(live_params, "folder_cache", None)
    shared_cache = getattr(live_params, "shared_folder_cache", None)
    if (
        not isinstance(folder_cache, Mapping)
        or not isinstance(shared_cache, Mapping)
        or target_uid not in folder_cache
        or target_uid not in shared_cache
    ):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="mkdir",
            reason=(
                f"create_shared_folder post-write readback verification failed for {target_uid!r}"
            ),
            uid_ref=intent.path,
            resource_type="shared_folder",
            next_action="verify shared-folder creation in Keeper vault before retrying",
        )
    node = folder_cache.get(target_uid)
    if (
        getattr(node, "uid", None) != target_uid
        or getattr(node, "type", None) != "shared_folder"
        or str(getattr(node, "parent_uid", "") or "") != intent.expected_parent_uid
    ):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="mkdir",
            reason=(
                f"create_shared_folder post-write readback verification failed for {target_uid!r}"
            ),
            uid_ref=intent.path,
            resource_type="shared_folder",
            next_action="verify shared-folder creation in Keeper vault before retrying",
        )
    sf_entry = shared_cache.get(target_uid)
    if not isinstance(sf_entry, Mapping) or sf_entry.get("shared_folder_uid") != target_uid:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="mkdir",
            reason=(
                f"create_shared_folder post-write readback verification failed for {target_uid!r}"
            ),
            uid_ref=intent.path,
            resource_type="shared_folder",
            next_action="verify shared-folder creation in Keeper vault before retrying",
        )
    for key, expected in (
        ("default_manage_records", intent.manage_records),
        ("default_manage_users", intent.manage_users),
        ("default_can_edit", intent.can_edit),
        ("default_can_share", intent.can_share),
    ):
        if (
            key not in sf_entry
            or not isinstance(sf_entry[key], bool)
            or sf_entry[key] is not expected
        ):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="mkdir",
                reason=(
                    f"create_shared_folder post-write readback verification failed for {target_uid!r}"
                ),
                uid_ref=intent.path,
                resource_type="shared_folder",
                next_action="verify shared-folder creation in Keeper vault before retrying",
            )
    from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
        _pam_shared_folder_owner_uids,
    )
    from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
        _SharingDiscoverMixin,
    )

    try:
        owner_uids = _pam_shared_folder_owner_uids(live_params)
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="mkdir",
            reason=(
                f"create_shared_folder post-write readback verification failed for {target_uid!r}"
            ),
            uid_ref=intent.path,
            resource_type="shared_folder",
            next_action="verify shared-folder creation in Keeper vault before retrying",
        ) from exc
    if not _SharingDiscoverMixin._sharing_native_folder_owned(
        live_params, target_uid, "sharing_shared_folder", owner_uids
    ):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            command="mkdir",
            reason=(
                f"create_shared_folder post-write readback verification failed for {target_uid!r}"
            ),
            uid_ref=intent.path,
            resource_type="shared_folder",
            next_action="verify shared-folder creation in Keeper vault before retrying",
        )


def _extract_sf_parent(
    _ctx: Mapping[str, Any], _intent: VaultFolderCreateIntent, target_id: str, raw: Any
) -> Any:
    if not isinstance(raw, VaultFolderCreateReadbackSnapshot) or raw.params is None:
        return _MISSING
    fc = getattr(raw.params, "folder_cache", None)
    node = fc.get(target_id) if isinstance(fc, Mapping) else None
    return str(getattr(node, "parent_uid", "") or "") if node is not None else _MISSING


def _extract_sf_flag(flag_key: str) -> Any:
    def _extract(
        _ctx: Mapping[str, Any], _intent: VaultFolderCreateIntent, target_id: str, raw: Any
    ) -> Any:
        if not isinstance(raw, VaultFolderCreateReadbackSnapshot) or raw.params is None:
            return _MISSING
        sc = getattr(raw.params, "shared_folder_cache", None)
        entry = sc.get(target_id) if isinstance(sc, Mapping) else None
        if not isinstance(entry, Mapping) or flag_key not in entry:
            return _MISSING
        return entry[flag_key]

    return _extract


_VAULT_FOLDER_CREATE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="expected_parent_uid",
        readback_key="folder_cache.parent_uid",
        is_requested=lambda _intent: True,
        extract=_extract_sf_parent,
        compare=lambda req, obs, _intent, _ctx: obs == req,
    ),
    EffectFieldProjection(
        intent_field="manage_records",
        readback_key="shared_folder_cache.default_manage_records",
        is_requested=lambda _intent: True,
        extract=_extract_sf_flag("default_manage_records"),
        compare=lambda req, obs, _intent, _ctx: isinstance(obs, bool) and obs is req,
    ),
    EffectFieldProjection(
        intent_field="manage_users",
        readback_key="shared_folder_cache.default_manage_users",
        is_requested=lambda _intent: True,
        extract=_extract_sf_flag("default_manage_users"),
        compare=lambda req, obs, _intent, _ctx: isinstance(obs, bool) and obs is req,
    ),
    EffectFieldProjection(
        intent_field="can_edit",
        readback_key="shared_folder_cache.default_can_edit",
        is_requested=lambda _intent: True,
        extract=_extract_sf_flag("default_can_edit"),
        compare=lambda req, obs, _intent, _ctx: isinstance(obs, bool) and obs is req,
    ),
    EffectFieldProjection(
        intent_field="can_share",
        readback_key="shared_folder_cache.default_can_share",
        is_requested=lambda _intent: True,
        extract=_extract_sf_flag("default_can_share"),
        compare=lambda req, obs, _intent, _ctx: isinstance(obs, bool) and obs is req,
    ),
    EffectFieldProjection(
        intent_field="preexisting_uids",
        readback_key="folder_cache.uid_not_preexisting",
        is_requested=lambda _intent: True,
        extract=lambda _ctx, _intent, target_id, _raw: target_id,
        compare=lambda req, obs, _intent, _ctx: isinstance(obs, str) and obs not in req,
    ),
)


def _build_vault_batch_mutate_cmd(intent: VaultRecordBatchMutateIntent) -> tuple[str, ...]:
    return ("vault/records_update", *intent.target_uids)


def _precondition_vault_batch_mutate(
    intent: VaultRecordBatchMutateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _verify_intent_scope_precondition(intent, scope, params)
    if params is None:
        raise PermissionError("vault.record.batch_mutate requires live session params")


def _resolve_vault_batch_mutate_uids(
    intent: VaultRecordBatchMutateIntent, _write_output: Any
) -> tuple[str, ...]:
    return intent.target_uids


def _read_single_typed_record_marker(
    vault_mod: Any, uid: str, raw: Mapping[str, Any]
) -> tuple[str | None, str | None]:
    rb_record = raw.get(uid)
    if rb_record is None or not isinstance(rb_record, vault_mod.TypedRecord):
        return None, f"batched ownership marker update readback missing TypedRecord for {uid!r}"
    observed_uid = str(getattr(rb_record, "record_uid", "") or "")
    if observed_uid != uid:
        return None, f"batched ownership marker update readback UID mismatch for {uid!r}"
    custom = getattr(rb_record, "custom", None)
    if not isinstance(custom, (list, tuple)):
        return None, f"batched ownership marker update readback missing custom fields for {uid!r}"
    matches = [fld for fld in custom if is_ownership_marker_label(getattr(fld, "label", None))]
    if len(matches) != 1:
        return None, f"batched ownership marker update readback marker count mismatch for {uid!r}"
    values = getattr(matches[0], "value", None)
    if not isinstance(values, (list, tuple)) or len(values) != 1 or not isinstance(values[0], str):
        return None, f"batched ownership marker update readback payload mismatch for {uid!r}"
    return values[0], None


def _extract_batch_marker_payloads(
    _ctx: Mapping[str, Any],
    intent: VaultRecordBatchMutateIntent,
    target_id: Any,
    raw: Any,
) -> Any:
    if not isinstance(raw, Mapping):
        return _MISSING
    if not isinstance(target_id, (list, tuple)) or tuple(sorted(target_id)) != intent.target_uids:
        return _MISSING
    from keeper_manifest.providers._commander_facade import keeper_vault_module  # noqa: PLC0415

    vault_mod = keeper_vault_module()
    observed: list[tuple[str, str]] = []
    for uid in intent.target_uids:
        payload, error = _read_single_typed_record_marker(vault_mod, uid, raw)
        if error is not None or payload is None:
            return _MISSING
        observed.append((uid, payload))
    return tuple(observed)


def _compare_batch_marker_payloads(
    requested: Any,
    observed: Any,
    _intent: VaultRecordBatchMutateIntent,
    _ctx: Mapping[str, Any],
) -> bool:
    return isinstance(requested, tuple) and isinstance(observed, tuple) and observed == requested


def _verify_vault_batch_mutate_raw(
    intent: VaultRecordBatchMutateIntent,
    scope: ImmutableStartupScope,
    target_uids: tuple[str, ...],
    raw: Any,
) -> None:
    _assert_raw_tenant_matches_scope(raw, scope, label="vault.record.batch_mutate")
    if not isinstance(raw, Mapping):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason="batched ownership marker update readback must be a mapping",
            next_action="inspect live ownership markers by exact UID before retrying",
        )
    if tuple(sorted(target_uids)) != intent.target_uids:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason="batched ownership marker update readback target UID set mismatch",
            next_action="inspect live ownership markers by exact UID before retrying",
        )
    from keeper_manifest.providers._commander_facade import keeper_vault_module  # noqa: PLC0415

    vault_mod = keeper_vault_module()
    expected_map = dict(intent.expected_marker_payloads)
    for uid in intent.target_uids:
        payload, error = _read_single_typed_record_marker(vault_mod, uid, raw)
        if error is not None or payload is None:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=error or f"batched ownership marker update readback invalid for {uid!r}",
                next_action="inspect live ownership markers by exact UID before retrying",
            )
        if payload != expected_map[uid]:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=f"batched ownership marker update readback payload mismatch for {uid!r}",
                next_action="inspect live ownership markers by exact UID before retrying",
            )


_VAULT_BATCH_MUTATE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="target_uids",
        readback_key="records.record_uid",
        is_requested=lambda _intent: True,
        extract=lambda _ctx, _intent, target_id, _raw: target_id,
        compare=lambda req, obs, _intent, _ctx: obs == req,
    ),
    EffectFieldProjection(
        intent_field="expected_marker_payloads",
        readback_key="records.custom.marker",
        is_requested=lambda _intent: True,
        extract=_extract_batch_marker_payloads,
        compare=_compare_batch_marker_payloads,
    ),
)


_VAULT_FOLDER_CREATE_CONTRACT = SealedOperationContract(
    intent_type=VaultFolderCreateIntent,
    operation_name="vault.folder.mutate",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_cli",
    lease_kind="create",
    verb="mkdir",
    build_command=_build_vault_folder_create_cmd,
    verify_precondition=_precondition_vault_folder_create,
    resolve_target_id=_resolve_vault_folder_create_uid,
    verify_raw_readback=_verify_vault_folder_create_raw,
    folder_scope_mode=FolderScopeMode.CREATE_IN_PIN,
    declared_folder_uid=lambda intent: intent.expected_parent_uid,
    declared_folder_path=lambda intent: intent.path,
    effect_projections=_VAULT_FOLDER_CREATE_PROJECTIONS,
    non_effect_fields=frozenset({"path"}),
    default_action="create",
    requires_ownership=False,
    resource_type="shared_folder",
    family="keeper-vault.v1",
    next_action="verify shared-folder creation in Keeper vault before retrying",
)

_VAULT_RECORD_BATCH_MUTATE_CONTRACT = SealedOperationContract(
    intent_type=VaultRecordBatchMutateIntent,
    operation_name="vault.record.batch_mutate",
    result_contract=ResultContract.STATUS_VECTOR,
    transport_kind="vault_batch_markers_sdk",
    lease_kind="batch",
    verb="vault-records-update",
    build_command=_build_vault_batch_mutate_cmd,
    verify_precondition=_precondition_vault_batch_mutate,
    resolve_target_id=_resolve_vault_batch_mutate_uids,
    verify_raw_readback=_verify_vault_batch_mutate_raw,
    folder_scope_mode=FolderScopeMode.BATCH_TARGETS_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.BATCH_TARGETS_IN_PIN,
        "record",
        tuple(intent.target_uids),
    ),
    effect_projections=_VAULT_BATCH_MUTATE_PROJECTIONS,
    non_effect_fields=frozenset({"intent_digest", "chunk_size", "action"}),
    default_action="batch_update_markers",
    requires_ownership=True,
    resource_type="record",
    family="keeper-vault.v1",
    next_action="inspect live ownership markers by exact UID before retrying",
)


@dataclass(frozen=True, kw_only=True)
class VaultFolderDeleteIntent(SealedIntent):
    """Typed intent for deleting an empty vault folder via ``rmdir -f``."""

    target_uid: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )


@dataclass(frozen=True, kw_only=True)
class VaultRecordDeleteIntent(SealedIntent):
    """Typed intent for deleting a vault record via ``RecordRemoveCommand``."""

    target_uid: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )


@dataclass(frozen=True, kw_only=True)
class VaultRecordUpdateReadbackSnapshot:
    """Typed raw readback snapshot for ``VaultRecordUpdateIntent``."""

    params: Any
    record: Any = None

    @property
    def record_cache(self) -> Any:
        if isinstance(self.params, Mapping):
            return self.params.get("record_cache")
        return getattr(self.params, "record_cache", None)


_VALID_RECORD_UPDATE_MODES: frozenset[str] = frozenset({"edit_command", "record_object"})


@dataclass(frozen=True, kw_only=True)
class VaultRecordUpdateIntent(SealedIntent):
    """Typed intent for updating a vault record via ``RecordEditCommand`` or ``update_record``."""

    target_uid: str
    folder_uid: str = ""
    target_mc: str | None = None
    update_mode: str = "record_object"
    expected_record_type: str | None = None
    expected_title: str | None = None
    expected_notes: str | None = None
    expected_fields_json: str | None = None
    expected_custom_json: str | None = None
    expected_marker_payload: str | None = None
    expected_data_sha256: str | None = None
    replace_field_types: tuple[str, ...] = ()
    notes_compare_json: bool = False
    require_typed_record: bool = False
    require_unshared: bool = False
    require_v3: bool = False
    allow_reserved_custom_markers: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "target_uid", _require_native_token(self.target_uid, field_name="target_uid")
        )
        if not isinstance(self.folder_uid, str):
            raise TypeError("folder_uid must be a string")
        if self.folder_uid:
            object.__setattr__(
                self, "folder_uid", _require_native_token(self.folder_uid, field_name="folder_uid")
            )
        if self.target_mc is not None:
            object.__setattr__(
                self,
                "target_mc",
                _normalize_optional_non_empty_str(self.target_mc, field_name="target_mc"),
            )
        if self.update_mode not in _VALID_RECORD_UPDATE_MODES:
            raise ValueError(
                f"update_mode must be one of {sorted(_VALID_RECORD_UPDATE_MODES)}, "
                f"got {self.update_mode!r}"
            )
        if self.expected_record_type is not None:
            object.__setattr__(
                self,
                "expected_record_type",
                _require_non_empty_str(
                    self.expected_record_type, field_name="expected_record_type"
                ),
            )
        if self.expected_title is not None and not isinstance(self.expected_title, str):
            raise TypeError("expected_title must be a string or None")
        if self.expected_notes is not None and not isinstance(self.expected_notes, str):
            raise TypeError("expected_notes must be a string or None")
        if self.expected_fields_json is not None:
            object.__setattr__(
                self,
                "expected_fields_json",
                _validate_json_array_str(
                    self.expected_fields_json, field_name="expected_fields_json"
                ),
            )
        if not isinstance(self.allow_reserved_custom_markers, bool):
            raise TypeError("allow_reserved_custom_markers must be a bool")
        if self.expected_custom_json is not None:
            object.__setattr__(
                self,
                "expected_custom_json",
                _validate_custom_fields_array_str(
                    self.expected_custom_json,
                    field_name="expected_custom_json",
                    reject_reserved=not self.allow_reserved_custom_markers,
                ),
            )
        if self.expected_marker_payload is not None:
            object.__setattr__(
                self,
                "expected_marker_payload",
                _require_non_empty_str(
                    self.expected_marker_payload, field_name="expected_marker_payload"
                ),
            )
            if self.update_mode != "record_object":
                raise ValueError("expected_marker_payload requires update_mode='record_object'")
        if self.expected_data_sha256 is not None:
            object.__setattr__(
                self,
                "expected_data_sha256",
                _require_sha256_hex(self.expected_data_sha256, field_name="expected_data_sha256"),
            )
        if self.update_mode == "edit_command" and self.expected_data_sha256 is None:
            raise ValueError("update_mode='edit_command' requires expected_data_sha256")
        if not isinstance(self.replace_field_types, tuple):
            raise TypeError("replace_field_types must be a tuple of strings")
        seen_types: set[str] = set()
        clean_types: list[str] = []
        for entry in self.replace_field_types:
            clean = _require_non_empty_str(entry, field_name="replace_field_types")
            lowered = clean.casefold()
            if lowered in seen_types:
                raise ValueError(f"replace_field_types contains duplicate entry {clean!r}")
            seen_types.add(lowered)
            clean_types.append(clean)
        object.__setattr__(self, "replace_field_types", tuple(clean_types))
        if clean_types:
            if self.update_mode != "record_object" or self.expected_fields_json is None:
                raise ValueError(
                    "replace_field_types requires update_mode='record_object' and "
                    "expected_fields_json"
                )
            parsed_fields = json.loads(self.expected_fields_json)
            if not parsed_fields:
                raise ValueError("replace_field_types requires non-empty expected_fields_json")
            seen_payload_types: set[str] = set()
            for item in parsed_fields:
                if not isinstance(item, Mapping):
                    raise ValueError("expected_fields_json entries must be JSON objects")
                f_type = item.get("type")
                if not isinstance(f_type, str) or not f_type.strip():
                    raise ValueError("expected_fields_json entries must declare non-empty 'type'")
                f_lower = f_type.strip().casefold()
                if f_lower not in seen_types:
                    raise ValueError(
                        f"expected_fields_json type {f_type!r} is not listed in replace_field_types"
                    )
                if f_lower in seen_payload_types:
                    raise ValueError(
                        f"expected_fields_json contains duplicate field type {f_type!r}"
                    )
                seen_payload_types.add(f_lower)
        for attr in (
            "notes_compare_json",
            "require_typed_record",
            "require_unshared",
            "require_v3",
        ):
            if not isinstance(getattr(self, attr), bool):
                raise TypeError(f"{attr} must be a bool")
        if self.notes_compare_json and self.expected_notes is not None:
            try:
                parsed_notes = json.loads(self.expected_notes)
            except (ValueError, TypeError) as exc:
                raise ValueError(
                    "expected_notes must be valid JSON when notes_compare_json=True"
                ) from exc
            if not isinstance(parsed_notes, Mapping):
                raise ValueError(
                    "expected_notes must decode to a JSON object when notes_compare_json=True"
                )
        if all(
            val is None
            for val in (
                self.expected_record_type,
                self.expected_title,
                self.expected_notes,
                self.expected_fields_json,
                self.expected_custom_json,
                self.expected_marker_payload,
            )
        ):
            raise ValueError("VaultRecordUpdateIntent requires at least one expected_* field")


def _extract_folder_cache(raw: Any) -> Mapping[str, Any] | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, Mapping):
        inner = raw.get("folder_cache")
        return inner if isinstance(inner, Mapping) else None
    inner = getattr(raw, "folder_cache", None)
    return inner if isinstance(inner, Mapping) else None


def _extract_shared_folder_cache(raw: Any) -> Mapping[str, Any] | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, Mapping):
        inner = raw.get("shared_folder_cache")
        return inner if isinstance(inner, Mapping) else None
    inner = getattr(raw, "shared_folder_cache", None)
    return inner if isinstance(inner, Mapping) else None


def require_owned_folder(params: Any, folder_uid: str) -> None:
    """Require verified ownership of *folder_uid* in live *params* (user or owned shared)."""
    if params is None:
        raise PermissionError(
            f"folder ownership verification requires live session params for {folder_uid!r}"
        )
    folder_cache = _extract_folder_cache(params)
    if not isinstance(folder_cache, Mapping) or folder_uid not in folder_cache:
        raise OwnershipError(
            reason=f"folder {folder_uid!r} is absent from live folder_cache",
            live_identifier=folder_uid,
        )
    folder_node = folder_cache.get(folder_uid)
    shared_cache = _extract_shared_folder_cache(params)
    folder_type = str(getattr(folder_node, "type", "") or "")
    is_shared = folder_type == "shared_folder" or (
        isinstance(shared_cache, Mapping) and isinstance(shared_cache.get(folder_uid), Mapping)
    )
    if is_shared:
        from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
            _pam_shared_folder_owner_uids,
        )
        from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
            _SharingDiscoverMixin,
        )

        try:
            owner_uids = _pam_shared_folder_owner_uids(params)
        except (PermissionError, OwnershipError):
            raise
        except Exception as exc:  # noqa: BLE001
            raise OwnershipError(
                reason=(
                    f"folder {folder_uid!r} shared-folder ownership cannot be verified "
                    f"({type(exc).__name__})"
                ),
                live_identifier=folder_uid,
            ) from exc
        if not _SharingDiscoverMixin._sharing_native_folder_owned(
            params, folder_uid, "sharing_shared_folder", owner_uids
        ):
            raise OwnershipError(
                reason=(
                    f"folder {folder_uid!r} shared folder ownership is unverified or owned by "
                    "another account"
                ),
                live_identifier=folder_uid,
            )
        return
    if folder_type != "user_folder":
        raise OwnershipError(
            reason=f"folder {folder_uid!r} type {folder_type!r} is not a verified owned user folder",
            live_identifier=folder_uid,
        )


def _build_vault_folder_delete_cmd(intent: VaultFolderDeleteIntent) -> tuple[str, ...]:
    if intent.target_uid.startswith("-"):
        return ("rmdir", "-f", "--", intent.target_uid)
    return ("rmdir", "-f", intent.target_uid)


def _precondition_vault_folder_delete(
    intent: VaultFolderDeleteIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _verify_intent_scope_precondition(intent, scope, params)
    require_owned_folder(params, intent.target_uid)


def _extract_vault_folder_absence(
    ctx: Mapping[str, Any], _intent: VaultFolderDeleteIntent, target_uid: str, raw: Any
) -> Any:
    if raw is None or isinstance(raw, bool):
        return _MISSING
    scope: ImmutableStartupScope = ctx["scope"]
    if isinstance(raw, NotFoundReadbackSentinel):
        if (
            raw.target_uid != target_uid
            or raw.tenant_id != scope.tenant_id
            or raw.mc_context_id != scope.mc_context_id
        ):
            return _MISSING
        return "ABSENT"
    try:
        _assert_raw_tenant_matches_scope(raw, scope, label="vault folder delete")
    except PermissionError:
        return _MISSING
    folder_cache = _extract_folder_cache(raw)
    if not isinstance(folder_cache, Mapping):
        return _MISSING
    if target_uid in folder_cache:
        return "PRESENT"
    shared_cache = _extract_shared_folder_cache(raw)
    if isinstance(shared_cache, Mapping) and target_uid in shared_cache:
        return "PRESENT"
    return "ABSENT"


_VAULT_FOLDER_DELETE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="target_uid",
        readback_key="folder_cache.absence|shared_folder_cache.absence|NotFoundReadbackSentinel",
        is_requested=lambda _i: True,
        extract=_extract_vault_folder_absence,
        compare=lambda _req, obs, _i, _c: obs == "ABSENT",
    ),
)


def _verify_vault_folder_delete_raw(
    intent: VaultFolderDeleteIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, NotFoundReadbackSentinel):
        _assert_raw_tenant_matches_scope(raw, scope, label="vault folder delete")
    try:
        _verify_effect_projections(
            _VAULT_FOLDER_DELETE_CONTRACT, intent, target_uid, {"scope": scope}, raw
        )
    except UncertainWriteEffectError as exc:
        raise UncertainWriteEffectError(
            reason=f"vault folder delete post-write readback verification failed: {exc.reason}",
            resource_type="folder",
            next_action="inspect live folder tree by exact UID before retrying",
        ) from exc


def _build_vault_record_delete_cmd(intent: VaultRecordDeleteIntent) -> tuple[str, ...]:
    if intent.target_uid.startswith("-"):
        return ("rm", "--force", "--", intent.target_uid)
    return ("rm", "--force", intent.target_uid)


def _precondition_vault_record_delete(
    intent: VaultRecordDeleteIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    _verify_intent_scope_precondition(intent, scope, params)
    require_owned_record(params, intent.target_uid)


def _extract_vault_record_absence(
    ctx: Mapping[str, Any], _intent: VaultRecordDeleteIntent, target_uid: str, raw: Any
) -> Any:
    if raw is None or isinstance(raw, bool):
        return _MISSING
    scope: ImmutableStartupScope = ctx["scope"]
    if isinstance(raw, NotFoundReadbackSentinel):
        if (
            raw.target_uid != target_uid
            or raw.tenant_id != scope.tenant_id
            or raw.mc_context_id != scope.mc_context_id
        ):
            return _MISSING
        return "ABSENT"
    try:
        _assert_raw_tenant_matches_scope(raw, scope, label="vault delete")
    except PermissionError:
        return _MISSING
    rec_cache = _extract_record_cache(raw)
    if not isinstance(rec_cache, Mapping):
        return _MISSING
    return "PRESENT" if target_uid in rec_cache else "ABSENT"


_VAULT_RECORD_DELETE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="target_uid",
        readback_key="record_cache.absence|NotFoundReadbackSentinel",
        is_requested=lambda _i: True,
        extract=_extract_vault_record_absence,
        compare=lambda _req, obs, _i, _c: obs == "ABSENT",
    ),
)


def _verify_vault_record_delete_raw(
    intent: VaultRecordDeleteIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    if not isinstance(raw, NotFoundReadbackSentinel):
        _assert_raw_tenant_matches_scope(raw, scope, label="vault delete")
    try:
        _verify_effect_projections(
            _VAULT_RECORD_DELETE_CONTRACT, intent, target_uid, {"scope": scope}, raw
        )
    except UncertainWriteEffectError as exc:
        raise UncertainWriteEffectError(
            reason=f"vault delete post-write readback verification failed: {exc.reason}",
            resource_type="record",
            next_action="inspect live vault record state by exact UID before retrying",
        ) from exc


_VAULT_FOLDER_DELETE_CONTRACT = SealedOperationContract(
    intent_type=VaultFolderDeleteIntent,
    operation_name="vault.folder.mutate",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_cli",
    lease_kind="write",
    verb="rmdir",
    build_command=_build_vault_folder_delete_cmd,
    verify_precondition=_precondition_vault_folder_delete,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_vault_folder_delete_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "folder",
        (intent.target_uid,),
    ),
    effect_projections=_VAULT_FOLDER_DELETE_PROJECTIONS,
    non_effect_fields=frozenset(),
    default_action="delete",
    requires_ownership=True,
    resource_type="folder",
    family="keeper-vault.v1",
    next_action="inspect live folder tree by exact UID before retrying",
)

_VAULT_RECORD_DELETE_CONTRACT = SealedOperationContract(
    intent_type=VaultRecordDeleteIntent,
    operation_name="vault.record.delete",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_record_delete_sdk",
    lease_kind="write",
    verb="record-rm",
    build_command=_build_vault_record_delete_cmd,
    verify_precondition=_precondition_vault_record_delete,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_vault_record_delete_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid,),
    ),
    effect_projections=_VAULT_RECORD_DELETE_PROJECTIONS,
    non_effect_fields=frozenset(),
    default_action="delete",
    requires_ownership=True,
    resource_type="record",
    family="keeper-vault.v1",
    next_action="inspect live vault record state by exact UID before retrying",
)


def _build_vault_record_update_cmd(intent: VaultRecordUpdateIntent) -> tuple[str, ...]:
    if intent.target_uid.startswith("-"):
        return ("record-update", "--", intent.target_uid)
    return ("record-update", intent.target_uid)


def _precondition_vault_record_update(
    intent: VaultRecordUpdateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    assert_scope_preserved_with_mc(intent, scope, params)
    if intent.require_unshared:
        from keeper_manifest.providers._gateway.authority import (  # noqa: PLC0415
            load_ownership_evidence,
        )

        rec_cache = _extract_record_cache(params)
        rec = rec_cache.get(intent.target_uid) if isinstance(rec_cache, Mapping) else None
        raw_rev = rec.get("revision") if isinstance(rec, Mapping) else None
        rev_str = (
            str(raw_rev).strip()
            if raw_rev is not None and not isinstance(raw_rev, bool) and str(raw_rev).strip()
            else "verified-owner-preflight"
        )
        load_ownership_evidence(
            params,
            scope=scope,
            target_id=intent.target_uid,
            observed_revision=rev_str,
            require_unshared=True,
        )
    else:
        require_owned_record(params, intent.target_uid)
    if intent.require_v3:
        rec_cache = _extract_record_cache(params)
        rec = rec_cache.get(intent.target_uid) if isinstance(rec_cache, Mapping) else None
        if isinstance(rec, Mapping) and "version" in rec and rec["version"] is not None:
            try:
                version = int(rec["version"])
            except (TypeError, ValueError) as exc:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=(
                        f"vault update: record {intent.target_uid!r} has invalid version "
                        f"{rec['version']!r}"
                    ),
                    next_action="use v3 typed records for keeper-vault updates",
                ) from exc
            if version != 3:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=(
                        f"vault update: record {intent.target_uid!r} must be version 3 for "
                        f"JSON edit (got version={version})"
                    ),
                    next_action="use v3 typed records for keeper-vault updates",
                )


def assert_scope_preserved_with_mc(
    intent: VaultRecordUpdateIntent, scope: ImmutableStartupScope, params: Any
) -> None:
    from keeper_manifest.providers._gateway.scope import (  # noqa: PLC0415
        _target_folder_arg,
        assert_scope_preserved,
    )

    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=_target_folder_arg(intent.folder_uid, scope),
        target_mc=intent.target_mc,
    )


def _normalize_record_field_list(raw_fields: Any) -> list[dict[str, Any]] | None:
    if not isinstance(raw_fields, (list, tuple)):
        return None
    normalized: list[dict[str, Any]] = []
    for fld in raw_fields:
        if isinstance(fld, Mapping):
            entry: dict[str, Any] = {
                "type": fld.get("type"),
                "value": fld.get("value"),
            }
            for extra_key in ("label", "name", "key"):
                if extra_key in fld and fld.get(extra_key) is not None:
                    entry[extra_key] = fld.get(extra_key)
            normalized.append(entry)
        else:
            entry = {
                "type": getattr(fld, "type", None),
                "value": getattr(fld, "value", None),
            }
            for extra_key in ("label", "name", "key"):
                val = getattr(fld, extra_key, None)
                if val is not None:
                    entry[extra_key] = val
            normalized.append(entry)
    return normalized


def _extract_update_record_type(
    ctx: Mapping[str, Any], intent: VaultRecordUpdateIntent, _target_id: str, _raw: Any
) -> Any:
    data = ctx["data"]
    if "type" in data and data["type"] is not None:
        return data["type"]
    rb_record = ctx.get("record")
    if rb_record is not None:
        type_name = getattr(rb_record, "type_name", None)
        if isinstance(type_name, str) and type_name.strip():
            return type_name.strip()
    return _MISSING


def _extract_update_title(
    ctx: Mapping[str, Any], _intent: VaultRecordUpdateIntent, _target_id: str, _raw: Any
) -> Any:
    data = ctx["data"]
    if "title" in data and data["title"] is not None:
        return data["title"]
    rb_record = ctx.get("record")
    if rb_record is not None and hasattr(rb_record, "title"):
        val = getattr(rb_record, "title", None)
        if isinstance(val, str):
            return val
    return _MISSING


def _extract_update_notes(
    ctx: Mapping[str, Any], _intent: VaultRecordUpdateIntent, _target_id: str, _raw: Any
) -> Any:
    data = ctx["data"]
    if "notes" in data and data["notes"] is not None:
        return data["notes"]
    rb_record = ctx.get("record")
    if rb_record is not None and hasattr(rb_record, "notes"):
        val = getattr(rb_record, "notes", None)
        if isinstance(val, str):
            return val
    return _MISSING


def _compare_update_notes(
    req: Any, obs: Any, intent: VaultRecordUpdateIntent, _ctx: Mapping[str, Any]
) -> bool:
    if not isinstance(obs, str) or not isinstance(req, str):
        return False
    if intent.notes_compare_json:
        try:
            obs_doc = json.loads(obs)
            req_doc = json.loads(req)
        except (ValueError, TypeError):
            return False
        return isinstance(obs_doc, Mapping) and obs_doc == req_doc
    return obs == req


def _extract_update_fields(
    ctx: Mapping[str, Any], _intent: VaultRecordUpdateIntent, _target_id: str, _raw: Any
) -> Any:
    data = ctx["data"]
    rb_record = ctx.get("record")
    if rb_record is not None:
        from_obj = _normalize_record_field_list(getattr(rb_record, "fields", None))
        if from_obj is not None:
            return from_obj
    from_data = _normalize_record_field_list(data.get("fields"))
    return from_data if from_data is not None else _MISSING


def _compare_update_fields(
    req: Any, obs: Any, intent: VaultRecordUpdateIntent, _ctx: Mapping[str, Any]
) -> bool:
    expected_fields = json.loads(req)
    if not isinstance(obs, list):
        return False
    if intent.replace_field_types:
        for exp in expected_fields:
            exp_type = str(exp.get("type") or "").casefold()
            exp_val = exp.get("value")
            matches = [
                act
                for act in obs
                if isinstance(act, Mapping) and str(act.get("type") or "").casefold() == exp_type
            ]
            if len(matches) != 1:
                return False
            act_val = matches[0].get("value")
            if isinstance(exp_val, list):
                if not isinstance(act_val, (list, tuple)) or list(act_val) != exp_val:
                    return False
            elif act_val != exp_val:
                return False
        return True
    return _fields_match_expected(obs, expected_fields, generated_password_allowed=False)


def _extract_update_custom(
    ctx: Mapping[str, Any], _intent: VaultRecordUpdateIntent, _target_id: str, _raw: Any
) -> Any:
    data = ctx["data"]
    rb_record = ctx.get("record")
    if rb_record is not None:
        from_obj = _normalize_record_field_list(getattr(rb_record, "custom", None))
        if from_obj is not None:
            return from_obj
    from_data = _normalize_record_field_list(data.get("custom"))
    return from_data if from_data is not None else _MISSING


def _extract_update_marker(
    ctx: Mapping[str, Any], _intent: VaultRecordUpdateIntent, _target_id: str, _raw: Any
) -> Any:
    rb_record = ctx.get("record")
    raw_custom: Any = (
        getattr(rb_record, "custom", None) if rb_record is not None else ctx["data"].get("custom")
    )
    if not isinstance(raw_custom, (list, tuple)):
        return _MISSING
    matches: list[Any] = []
    for fld in raw_custom:
        label = fld.get("label") if isinstance(fld, Mapping) else getattr(fld, "label", None)
        if is_ownership_marker_label(label):
            matches.append(fld)
    if len(matches) != 1:
        return _MISSING
    match = matches[0]
    values = match.get("value") if isinstance(match, Mapping) else getattr(match, "value", None)
    if not isinstance(values, (list, tuple)):
        return _MISSING
    return list(values)


_VAULT_RECORD_UPDATE_PROJECTIONS: tuple[EffectFieldProjection, ...] = (
    EffectFieldProjection(
        intent_field="expected_record_type",
        readback_key="data_unencrypted.type|record.type_name",
        is_requested=lambda i: i.expected_record_type is not None,
        extract=_extract_update_record_type,
        compare=lambda req, obs, _i, _c: obs == req,
    ),
    EffectFieldProjection(
        intent_field="expected_title",
        readback_key="data_unencrypted.title|record.title",
        is_requested=lambda i: i.expected_title is not None,
        extract=_extract_update_title,
        compare=lambda req, obs, _i, _c: isinstance(obs, str) and obs == req,
    ),
    EffectFieldProjection(
        intent_field="expected_notes",
        readback_key="data_unencrypted.notes|record.notes",
        is_requested=lambda i: i.expected_notes is not None,
        extract=_extract_update_notes,
        compare=_compare_update_notes,
    ),
    EffectFieldProjection(
        intent_field="expected_fields_json",
        readback_key="data_unencrypted.fields|record.fields",
        is_requested=lambda i: i.expected_fields_json is not None,
        extract=_extract_update_fields,
        compare=_compare_update_fields,
    ),
    EffectFieldProjection(
        intent_field="expected_custom_json",
        readback_key="data_unencrypted.custom|record.custom",
        is_requested=lambda i: i.expected_custom_json is not None,
        extract=_extract_update_custom,
        compare=lambda req, obs, _i, _c: _fields_match_expected(
            obs, json.loads(req), generated_password_allowed=False
        ),
    ),
    EffectFieldProjection(
        intent_field="expected_marker_payload",
        readback_key="record.custom[marker]|data_unencrypted.custom[marker]",
        is_requested=lambda i: i.expected_marker_payload is not None,
        extract=_extract_update_marker,
        compare=lambda req, obs, _i, _c: isinstance(obs, list) and obs == [req],
    ),
)


def _verify_vault_record_update_raw(
    intent: VaultRecordUpdateIntent,
    scope: ImmutableStartupScope,
    target_uid: str,
    raw: Any,
) -> None:
    rb_record: Any = None
    underlying = raw
    if isinstance(raw, VaultRecordUpdateReadbackSnapshot):
        underlying = raw.params
        rb_record = raw.record
    _assert_raw_tenant_matches_scope(underlying, scope, label="vault record update")
    rec = _extract_single_record(underlying, target_uid, label="vault record update")
    if intent.require_v3 and "version" in rec and rec["version"] is not None:
        try:
            ver = int(rec["version"])
        except (TypeError, ValueError) as exc:
            raise UncertainWriteEffectError(
                reason=f"vault record update: invalid version {rec['version']!r} for {target_uid!r}",
                resource_type="record",
                next_action="inspect live vault record state by exact UID before retrying",
            ) from exc
        if ver != 3:
            raise UncertainWriteEffectError(
                reason=(
                    f"vault record update: readback version {ver} did not match required v3 "
                    f"for {target_uid!r}"
                ),
                resource_type="record",
                next_action="inspect live vault record state by exact UID before retrying",
            )
    if rb_record is not None:
        observed_uid = str(getattr(rb_record, "record_uid", "") or "")
        if observed_uid != target_uid:
            raise UncertainWriteEffectError(
                reason=(
                    f"vault record update: loaded record_uid {observed_uid!r} did not match "
                    f"expected {target_uid!r}"
                ),
                resource_type="record",
                next_action="inspect live vault record state by exact UID before retrying",
            )
        if intent.require_typed_record:
            from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
                keeper_vault_module,
            )

            vault_mod = keeper_vault_module()
            if not isinstance(rb_record, vault_mod.TypedRecord):
                raise UncertainWriteEffectError(
                    reason=(
                        f"vault record update: readback record {target_uid!r} is not a TypedRecord"
                    ),
                    resource_type="record",
                    next_action="inspect live vault record state by exact UID before retrying",
                )
    data = _parse_data_unencrypted(rec)
    if data is None and rb_record is None:
        raise CapabilityError(
            reason=(
                f"vault record update: raw readback for {target_uid!r} is missing parseable "
                "data_unencrypted payload"
            ),
            next_action="inspect live vault record state by exact UID before retrying",
        )
    _verify_effect_projections(
        _VAULT_RECORD_UPDATE_CONTRACT,
        intent,
        target_uid,
        {"rec": rec, "data": data or {}, "record": rb_record},
        underlying,
    )


_VAULT_RECORD_UPDATE_CONTRACT = SealedOperationContract(
    intent_type=VaultRecordUpdateIntent,
    operation_name="vault.record.update",
    result_contract=ResultContract.SILENT_MUTATION,
    transport_kind="vault_record_mutate_sdk",
    lease_kind="write",
    verb="record-update",
    build_command=_build_vault_record_update_cmd,
    verify_precondition=_precondition_vault_record_update,
    resolve_target_id=_resolve_static_target_uid,
    verify_raw_readback=_verify_vault_record_update_raw,
    folder_scope_mode=FolderScopeMode.TARGET_IN_PIN,
    resolve_folder_scope=lambda intent: (
        FolderScopeMode.TARGET_IN_PIN,
        "record",
        (intent.target_uid,),
    ),
    declared_folder_uid=lambda intent: intent.folder_uid or None,
    effect_projections=_VAULT_RECORD_UPDATE_PROJECTIONS,
    non_effect_fields=frozenset(
        {
            "target_uid",
            "folder_uid",
            "target_mc",
            "update_mode",
            "expected_data_sha256",
            "replace_field_types",
            "notes_compare_json",
            "require_typed_record",
            "require_unshared",
            "require_v3",
            "allow_reserved_custom_markers",
        }
    ),
    default_action="update",
    requires_ownership=True,
    resource_type="record",
    family="keeper-vault.v1",
    next_action="inspect live vault record state by exact UID before retrying",
)

VAULT_CONTRACTS: dict[type[SealedIntent], SealedOperationContract] = {
    VaultRecordCreateIntent: _VAULT_RECORD_CREATE_CONTRACT,
    VaultRecordUpdateIntent: _VAULT_RECORD_UPDATE_CONTRACT,
    VaultRecordDeleteIntent: _VAULT_RECORD_DELETE_CONTRACT,
    AttachmentUploadIntent: _ATTACHMENT_UPLOAD_CONTRACT,
    VaultFolderCreateIntent: _VAULT_FOLDER_CREATE_CONTRACT,
    VaultFolderDeleteIntent: _VAULT_FOLDER_DELETE_CONTRACT,
    VaultRecordBatchMutateIntent: _VAULT_RECORD_BATCH_MUTATE_CONTRACT,
}

__all__ = [
    "VAULT_CONTRACTS",
    "AttachmentReadbackSnapshot",
    "AttachmentUploadIntent",
    "VaultFolderCreateIntent",
    "VaultFolderCreateReadbackSnapshot",
    "VaultFolderDeleteIntent",
    "VaultRecordBatchMutateIntent",
    "VaultRecordCreateIntent",
    "VaultRecordDeleteIntent",
    "VaultRecordUpdateIntent",
    "VaultRecordUpdateReadbackSnapshot",
    "require_owned_folder",
    "require_owned_record",
]
