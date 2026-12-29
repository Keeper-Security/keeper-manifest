"""Record operations mixin for VaultHandler (login, keeper-fill, rotation, attachments)."""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import stat
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from keeper_manifest.core.boundaries.fs import WorkspaceRoot, read_bytes_with_stat
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import is_accepted_manager
from keeper_manifest.core.outcome_helpers import verified_outcome
from keeper_manifest.core.path_guard import confined_path
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import (
    extract_structured_secrets,
    redact_command_output,
)
from keeper_manifest.core.vault_models import (
    PROPERTY_FILE_FIELD_TYPE,
    PROPERTY_FILE_RECORD_TYPE,
    collect_property_group_secrets,
    commander_vault_record_type,
    has_key_value_pairs_field,
    parse_property_groups_from_record_item,
    property_groups_contain_redacted_sentinel,
    reconcile_property_group_ids,
    resolve_property_groups_secret_refs,
    strip_key_value_pairs_fields,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _cached_record_revision,
    _load_json,
    _record_from_get,
    _valid_record_revision,
)
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
    pam_action_saas_remove_command_class,
    pam_action_saas_set_command_class,
    record_edit_command_class,
    record_remove_command_class,
    tunnel_dag_class,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _invalidate_sync_down_cache,
)
from keeper_manifest.providers._gateway.authority import (
    IntentAuthorityIssuer,
)
from keeper_manifest.providers._gateway.executor import (
    execute_sealed_operation,
)
from keeper_manifest.providers._gateway.operations import (
    ArchiveLinkReadbackSnapshot,
    AttachmentReadbackSnapshot,
    AttachmentUploadIntent,
    PamRotationEditIntent,
    PamRotationScriptAddIntent,
    PamRotationScriptArchiveLinkIntent,
    PamRotationScriptDeleteIntent,
    PamRotationScriptUploadIntent,
    RotationReadbackSnapshot,
    ScriptUploadReadbackSnapshot,
    UncertainWriteEffectError,
    VaultRecordCreateIntent,
    VaultRecordDeleteIntent,
    VaultRecordUpdateIntent,
    _entry_digest,
    _entry_name,
    _entry_size,
    _parse_data_unencrypted,
    assert_effect_projections_satisfiable,
    extract_script_file_refs,
    lookup_sealed_contract,
    parse_script_file_metadata,
    require_owned_record,
    require_owned_script_link,
    require_private_unshared_archive_record,
    snapshot_archive_record_state,
)
from keeper_manifest.providers._gateway.scope import (
    startup_scope_from_params,
)
from keeper_manifest.providers._gateway.vault_effects import (
    get_vault_object_json as _gw_get_vault_object_json,
)
from keeper_manifest.providers._gateway.vault_effects import (
    list_vault_folder_json as _gw_list_vault_folder_json,
)
from keeper_manifest.providers._gateway.vault_effects import (
    run_pam_saas_plugin_mutation as _gw_run_pam_saas_plugin_mutation,
)
from keeper_manifest.providers._gateway.vault_effects import (
    sync_vault_session as _gw_sync_vault_session,
)
from keeper_manifest.providers._write_leases import (
    acquire_create_lease,
    acquire_write_lease,
    require_verified_owner_flag,
)
from keeper_manifest.providers.commander_cli import (
    _RESOURCE_ATTACHMENT_RESOURCE_TYPES,
    LOGGER,
    _argv_value,
    _non_empty_str,
    build_pam_rotation_edit_argvs,
    build_pam_user_saas_plugin_remove_argvs,
    build_pam_user_saas_plugin_set_entries,
)


@dataclass(frozen=True)
class _DesiredRotationScript:
    """Captured, immutable desired rotation script entry bound to its content digest."""

    intent: PamRotationScriptUploadIntent
    script_bytes: bytes

    @property
    def logical_key(self) -> str:
        return self.intent.expected_name.casefold()


@dataclass(frozen=True)
class _SidecarIdentity:
    """Canonical immutable identity for one sidecar entry."""

    target: str
    kind: str  # "script" | "rotation_script" | "attachment" | "permission"
    logical_key: str

    @property
    def uid_ref(self) -> str:
        return f"{self.target}:{self.kind}:{self.logical_key}"


@dataclass(frozen=True)
class _NormalizedScriptEntry:
    """Immutable normalized desired entry for one ``scripts[]`` item."""

    identity: _SidecarIdentity
    raw_file: str
    file_path: str
    script_bytes: bytes
    file_size: int
    file_sha256: str
    expected_name: str
    script_command: Any
    additional_credentials_uid_refs: tuple[str, ...]
    resolved_credential_uids: tuple[str, ...]
    pending_create_credential_uid_refs: tuple[str, ...]
    retention: str
    script_archive_record_uid: str | None
    target_uid: str | None
    target_uid_ref: str
    desired_script: _DesiredRotationScript | None = None

    def to_meta_dict(self) -> dict[str, Any]:
        return {
            "target_uid": self.target_uid,
            "target_uid_ref": self.target_uid_ref,
            "logical_key": self.identity.logical_key,
            "source_path": self.file_path,
            "source_sha256": self.file_sha256,
            "source_size": self.file_size,
            "script_command": self.script_command,
            "additional_credentials_uid_refs": list(self.additional_credentials_uid_refs),
            "resolved_credential_uids": list(self.resolved_credential_uids),
            "pending_create_credential_uid_refs": list(self.pending_create_credential_uid_refs),
            "retention": self.retention,
            "script_archive_record_uid": self.script_archive_record_uid,
            "expected_name": self.expected_name,
        }


@dataclass(frozen=True)
class _NormalizedLegacyScriptEntry:
    """Immutable normalized desired entry for one legacy ``rotation_scripts[]`` item."""

    identity: _SidecarIdentity
    script_uid: str
    target_uid: str | None
    target_uid_ref: str


@dataclass(frozen=True)
class _NormalizedAttachmentEntry:
    """Immutable normalized desired entry for one ``attachments[]`` item."""

    identity: _SidecarIdentity
    raw_path: str
    file_path: str
    att_bytes: bytes
    file_size: int
    file_sha256: str
    expected_name: str
    target_uid: str | None
    target_uid_ref: str


@dataclass(frozen=True)
class _NormalizedFolderPermissionEntry:
    """Immutable normalized desired entry for one ``shared_folders.*.permissions[]`` item."""

    identity: _SidecarIdentity
    folder_kind: str
    folder_key: str
    folder_uid: str | None
    grantee: str
    manage_records: bool
    manage_users: bool


@dataclass(frozen=True)
class _PreparedUserScripts:
    """Immutable preflighted script batch for one ``pamUser``."""

    user: Mapping[str, Any]
    user_uid: str
    user_uid_ref: str
    prepared_legacy: tuple[tuple[_NormalizedLegacyScriptEntry, Change | None], ...]
    normalized_scripts: tuple[_NormalizedScriptEntry, ...]
    desired_scripts: tuple[_DesiredRotationScript, ...]
    planned_row_by_key: Mapping[str, Change]


@dataclass(frozen=True)
class _PreparedAttachment:
    """Immutable preflighted attachment entry bound to its optional planned row."""

    entry: _NormalizedAttachmentEntry
    rtype: str
    keeper_uid: str
    planned_att_row: Change | None


def _index_planned_sidecar_rows(
    planned_changes: Sequence[Change],
    *,
    resource_type: str,
    family_label: str,
) -> tuple[dict[str, Change], frozenset[str]]:
    """Index planned sidecar rows once, rejecting conflicts and duplicate ``uid_ref``s."""
    rows_by_ref: dict[str, Change] = {}
    seen_casefold: dict[str, str] = {}
    actionable_refs: set[str] = set()
    for ch in planned_changes:
        if ch.resource_type != resource_type:
            continue
        if ch.kind is ChangeKind.CONFLICT:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"{family_label}: refusing to apply conflicted plan row "
                    f"{ch.uid_ref!r}: {ch.reason}"
                ),
                uid_ref=ch.uid_ref or "",
                resource_type=resource_type,
                next_action="resolve the plan conflict and re-run plan before apply",
            )
        if not ch.uid_ref:
            continue
        norm_ref = ch.uid_ref.casefold()
        if norm_ref in seen_casefold:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"{family_label}: duplicate planned {resource_type} row "
                    f"for uid_ref {ch.uid_ref!r} (conflicts with {seen_casefold[norm_ref]!r})"
                ),
                uid_ref=ch.uid_ref,
                resource_type=resource_type,
                next_action="remove duplicate sidecar entries and re-run plan before apply",
            )
        seen_casefold[norm_ref] = ch.uid_ref
        rows_by_ref[ch.uid_ref] = ch
        if ch.kind in (ChangeKind.CREATE, ChangeKind.UPDATE):
            actionable_refs.add(ch.uid_ref)
    return rows_by_ref, frozenset(actionable_refs)


def _detect_duplicate_sidecar_keys(
    raw_items: Sequence[tuple[_SidecarIdentity, str]],
) -> tuple[dict[_SidecarIdentity, tuple[str, ...]], frozenset[_SidecarIdentity]]:
    """Group display labels by canonical identity and return colliding identities."""
    grouped: dict[_SidecarIdentity, list[str]] = {}
    for ident, label in raw_items:
        grouped.setdefault(ident, []).append(label)
    duplicates = {ident: tuple(labels) for ident, labels in grouped.items() if len(labels) > 1}
    return duplicates, frozenset(duplicates)


def _normalize_legacy_rotation_scripts(
    legacy_scripts: Sequence[Any],
    *,
    user_uid_ref: str,
    user_uid: str | None,
    user_title: str,
    fail_closed: bool,
    planned_actionable_refs: frozenset[str] | None = None,
) -> tuple[tuple[_NormalizedLegacyScriptEntry, ...], tuple[Change, ...]]:
    """Normalize legacy ``rotation_scripts[]`` once, rejecting duplicate ``script_uid``s."""
    raw_pairs: list[tuple[_SidecarIdentity, str, str]] = []
    for script_entry in legacy_scripts:
        raw_script_uid = (
            script_entry.get("script_uid")
            if isinstance(script_entry, Mapping)
            else getattr(script_entry, "script_uid", None)
        )
        if not raw_script_uid:
            continue
        script_uid = str(raw_script_uid).strip()
        if not script_uid:
            continue
        ident = _SidecarIdentity(
            target=user_uid_ref, kind="rotation_script", logical_key=script_uid
        )
        raw_pairs.append((ident, script_uid, script_uid))

    duplicates, dup_keys = _detect_duplicate_sidecar_keys([(i, lbl) for i, lbl, _ in raw_pairs])
    conflicts: list[Change] = []
    for ident, labels in duplicates.items():
        if fail_closed:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"rotation_scripts: duplicate legacy script_uid entries for "
                    f"{ident.logical_key!r}: {', '.join(repr(lbl) for lbl in labels)}"
                ),
                uid_ref=ident.uid_ref,
                resource_type="pam_rotation_script",
                next_action="keep only one rotation_scripts[] entry per script_uid",
            )
        conflicts.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=ident.uid_ref,
                resource_type="pam_rotation_script",
                title=f"{user_title}: {ident.logical_key}",
                keeper_uid=user_uid,
                reason=(
                    f"rotation_scripts: duplicate legacy script_uid entries for "
                    f"{ident.logical_key!r} ({len(labels)} occurrences)"
                ),
            )
        )

    entries: list[_NormalizedLegacyScriptEntry] = []
    for ident, _lbl, raw_uid in raw_pairs:
        if ident in dup_keys:
            continue
        if planned_actionable_refs is not None and ident.uid_ref not in planned_actionable_refs:
            continue
        script_uid = (
            _require_canonical_vault_uid(
                raw_uid,
                label="rotation_scripts script_uid",
                uid_ref=user_uid_ref,
                resource_type="pamUser",
            )
            if fail_closed
            else raw_uid
        )
        entries.append(
            _NormalizedLegacyScriptEntry(
                identity=ident,
                script_uid=script_uid,
                target_uid=user_uid,
                target_uid_ref=user_uid_ref,
            )
        )
    return tuple(entries), tuple(conflicts)


def _normalize_rotation_scripts(
    file_scripts: Sequence[Any],
    *,
    user_uid_ref: str,
    user_uid: str | None,
    user_title: str,
    live_records: Sequence[LiveRecord],
    changes_by_ref: Mapping[str, Change] | None,
    base_dir: Path,
    retention: str,
    archive_record_uid: str | None,
    fail_closed: bool,
    planned_actionable_refs: frozenset[str] | None = None,
) -> tuple[tuple[_NormalizedScriptEntry, ...], tuple[Change, ...]]:
    """Normalize ``scripts[]`` once into an immutable desired set, rejecting duplicates."""
    raw_items: list[tuple[Any, str | None, _SidecarIdentity | None, str]] = []
    key_pairs: list[tuple[_SidecarIdentity, str]] = []
    conflicts: list[Change] = []

    for script_entry in file_scripts:
        raw_file = (
            script_entry.get("file")
            if isinstance(script_entry, Mapping)
            else getattr(script_entry, "file", None)
        )
        if not isinstance(raw_file, str) or not raw_file.strip():
            if fail_closed:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason="scripts: entry is missing required non-empty 'file' path",
                    uid_ref=user_uid_ref,
                    resource_type="pamUser",
                    next_action="set scripts[].file to a symlink-free script file",
                )
            conflicts.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=f"{user_uid_ref}:script:<missing>",
                    resource_type="pam_rotation_script",
                    title=f"{user_title}: <missing>",
                    keeper_uid=user_uid,
                    reason="scripts: entry is missing required non-empty 'file' path",
                )
            )
            continue
        raw_clean = raw_file.strip()
        expected_name_hint = os.path.basename(raw_clean)
        logical_key_hint = expected_name_hint.casefold()
        ident = _SidecarIdentity(target=user_uid_ref, kind="script", logical_key=logical_key_hint)
        raw_items.append((script_entry, raw_file, ident, raw_clean))
        key_pairs.append((ident, raw_clean))

    duplicates, dup_keys = _detect_duplicate_sidecar_keys(key_pairs)
    for ident, labels in duplicates.items():
        listed = ", ".join(repr(lbl) for lbl in labels)
        reason = (
            f"scripts: duplicate desired rotation script entries for "
            f"{ident.logical_key!r}: {listed}"
        )
        if fail_closed:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=reason,
                uid_ref=ident.uid_ref,
                resource_type="pam_rotation_script",
                next_action="keep only one scripts[].file entry per filename per pamUser",
            )
        conflicts.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=ident.uid_ref,
                resource_type="pam_rotation_script",
                title=f"{user_title}: {ident.logical_key}",
                keeper_uid=user_uid,
                reason=reason,
            )
        )

    entries: list[_NormalizedScriptEntry] = []
    seen_identities: dict[_SidecarIdentity, str] = {}
    for script_entry, raw_file, ident_opt, raw_clean in raw_items:
        assert raw_file is not None and ident_opt is not None
        ident = ident_opt
        if ident in dup_keys:
            continue
        if planned_actionable_refs is not None and ident.uid_ref not in planned_actionable_refs:
            continue
        expected_name_hint = os.path.basename(raw_clean)
        raw_cmd = (
            script_entry.get("script_command")
            if isinstance(script_entry, Mapping)
            else getattr(script_entry, "script_command", None)
        )
        raw_cred_refs = (
            script_entry.get("additional_credentials_uid_refs")
            if isinstance(script_entry, Mapping)
            else getattr(script_entry, "additional_credentials_uid_refs", None)
        ) or []
        clean_cred_refs: list[str] = []
        resolved_creds: list[str] = []
        pending_create_cred_refs: list[str] = []
        cred_error: str | None = None
        for cred_ref in raw_cred_refs:
            if not isinstance(cred_ref, str) or not cred_ref.strip():
                cred_error = "scripts: additional_credentials_uid_refs must be strings"
                break
            ref_clean = cred_ref.strip()
            clean_cred_refs.append(ref_clean)
            cred_matches = [r for r in live_records if (r.marker or {}).get("uid_ref") == ref_clean]
            if len(cred_matches) > 1:
                cred_error = f"scripts: ambiguous credential match for uid_ref {ref_clean!r}"
                break
            if fail_closed:
                raw_cred_uid = cred_matches[0].keeper_uid if len(cred_matches) == 1 else ref_clean
                resolved_creds.append(
                    _require_canonical_vault_uid(
                        raw_cred_uid,
                        label="scripts add_credential",
                        uid_ref=user_uid_ref,
                        resource_type="pamUser",
                    )
                )
            elif len(cred_matches) == 1 and cred_matches[0].keeper_uid:
                resolved_creds.append(cred_matches[0].keeper_uid)
            elif (
                changes_by_ref is not None
                and ref_clean in changes_by_ref
                and changes_by_ref[ref_clean].keeper_uid
            ):
                resolved_creds.append(str(changes_by_ref[ref_clean].keeper_uid))
            elif _is_canonical_keeper_uid(ref_clean):
                resolved_creds.append(ref_clean)
            elif (
                changes_by_ref is not None
                and ref_clean in changes_by_ref
                and changes_by_ref[ref_clean].kind is ChangeKind.CREATE
            ):
                pending_create_cred_refs.append(ref_clean)
                continue
            else:
                cred_error = (
                    f"scripts: credential uid_ref {ref_clean!r} is not a canonical "
                    "22-character vault UID and did not resolve to a live record"
                )
                break
        if cred_error is not None:
            if fail_closed:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=cred_error,
                    uid_ref=user_uid_ref,
                    resource_type="pamUser",
                    next_action="fix additional_credentials_uid_refs entries",
                )
            conflicts.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=ident.uid_ref,
                    resource_type="pam_rotation_script",
                    title=f"{user_title}: {expected_name_hint}",
                    keeper_uid=user_uid,
                    reason=cred_error,
                )
            )
            continue

        try:
            file_path, script_bytes, file_size, file_sha = capture_confined_file_digest(
                raw_file,
                base_dir=base_dir,
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                require_non_empty=True,
                label="script",
            )
        except CapabilityError as exc:
            if fail_closed:
                raise
            conflicts.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=ident.uid_ref,
                    resource_type="pam_rotation_script",
                    title=f"{user_title}: {expected_name_hint}",
                    keeper_uid=user_uid,
                    reason=exc.reason,
                )
            )
            continue

        expected_name = os.path.basename(file_path)
        canonical_ident = _SidecarIdentity(
            target=user_uid_ref,
            kind="script",
            logical_key=expected_name.casefold(),
        )
        if canonical_ident in seen_identities:
            reason = (
                f"scripts: duplicate desired rotation script entries for "
                f"{canonical_ident.logical_key!r}: {seen_identities[canonical_ident]!r}, "
                f"{file_path!r}"
            )
            if fail_closed:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=reason,
                    uid_ref=canonical_ident.uid_ref,
                    resource_type="pam_rotation_script",
                    next_action="keep only one scripts[].file entry per filename per pamUser",
                )
            conflicts.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=canonical_ident.uid_ref,
                    resource_type="pam_rotation_script",
                    title=f"{user_title}: {canonical_ident.logical_key}",
                    keeper_uid=user_uid,
                    reason=reason,
                )
            )
            entries = [e for e in entries if e.identity != canonical_ident]
            continue
        seen_identities[canonical_ident] = file_path

        desired_script: _DesiredRotationScript | None = None
        if user_uid is not None and _is_canonical_keeper_uid(user_uid):
            intent = PamRotationScriptUploadIntent(
                target_uid=user_uid,
                expected_name=expected_name,
                expected_size=file_size,
                expected_sha256=file_sha,
                script_command=raw_cmd,
                add_credentials=tuple(resolved_creds),
            )
            desired_script = _DesiredRotationScript(intent=intent, script_bytes=script_bytes)

        entries.append(
            _NormalizedScriptEntry(
                identity=canonical_ident,
                raw_file=raw_file,
                file_path=file_path,
                script_bytes=script_bytes,
                file_size=file_size,
                file_sha256=file_sha,
                expected_name=expected_name,
                script_command=raw_cmd,
                additional_credentials_uid_refs=tuple(clean_cred_refs),
                resolved_credential_uids=tuple(resolved_creds),
                pending_create_credential_uid_refs=tuple(pending_create_cred_refs),
                retention=retention,
                script_archive_record_uid=archive_record_uid,
                target_uid=user_uid,
                target_uid_ref=user_uid_ref,
                desired_script=desired_script,
            )
        )
    return tuple(entries), tuple(conflicts)


def _normalize_resource_attachments(
    paths: Sequence[Any],
    *,
    uid_ref: str,
    res_uid: str | None,
    title_res: str,
    rtype: str,
    base_dir: Path,
    fail_closed: bool,
    planned_actionable_refs: frozenset[str] | None = None,
) -> tuple[tuple[_NormalizedAttachmentEntry, ...], tuple[Change, ...]]:
    """Normalize ``resources[].attachments`` once into an immutable set, rejecting duplicates."""
    raw_items: list[tuple[str, _SidecarIdentity, str]] = []
    key_pairs: list[tuple[_SidecarIdentity, str]] = []
    for raw_path in paths:
        if not isinstance(raw_path, str) or not raw_path.strip():
            continue
        raw_clean = raw_path.strip()
        name_hint = os.path.basename(raw_clean)
        ident = _SidecarIdentity(
            target=uid_ref, kind="attachment", logical_key=name_hint.casefold()
        )
        raw_items.append((raw_path, ident, raw_clean))
        key_pairs.append((ident, raw_clean))

    duplicates, dup_keys = _detect_duplicate_sidecar_keys(key_pairs)
    conflicts: list[Change] = []
    for ident, labels in duplicates.items():
        listed = ", ".join(repr(lbl) for lbl in labels)
        reason = (
            f"attachments: duplicate desired attachment entries for {ident.logical_key!r}: {listed}"
        )
        if fail_closed:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=reason,
                uid_ref=ident.uid_ref,
                resource_type="pam_resource_attachment",
                next_action="keep only one attachment entry per filename per resource",
            )
        conflicts.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=ident.uid_ref,
                resource_type="pam_resource_attachment",
                title=f"{title_res}: {ident.logical_key}",
                keeper_uid=res_uid,
                reason=reason,
            )
        )

    entries: list[_NormalizedAttachmentEntry] = []
    seen_identities: dict[_SidecarIdentity, str] = {}
    for raw_path, ident, raw_clean in raw_items:
        if ident in dup_keys:
            continue
        if planned_actionable_refs is not None and ident.uid_ref not in planned_actionable_refs:
            continue
        name_hint = os.path.basename(raw_clean)
        try:
            file_path, att_bytes, file_size, file_sha = capture_confined_file_digest(
                raw_path,
                base_dir=base_dir,
                uid_ref=uid_ref,
                resource_type=rtype,
                label="attachment",
            )
        except CapabilityError as exc:
            if fail_closed:
                raise
            conflicts.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=ident.uid_ref,
                    resource_type="pam_resource_attachment",
                    title=f"{title_res}: {name_hint}",
                    keeper_uid=res_uid,
                    reason=exc.reason,
                )
            )
            continue
        expected_name = os.path.basename(file_path)
        canonical_ident = _SidecarIdentity(
            target=uid_ref,
            kind="attachment",
            logical_key=expected_name.casefold(),
        )
        if canonical_ident in seen_identities:
            reason = (
                f"attachments: duplicate desired attachment entries for "
                f"{canonical_ident.logical_key!r}: {seen_identities[canonical_ident]!r}, "
                f"{file_path!r}"
            )
            if fail_closed:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=reason,
                    uid_ref=canonical_ident.uid_ref,
                    resource_type="pam_resource_attachment",
                    next_action="keep only one attachment entry per filename per resource",
                )
            conflicts.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=canonical_ident.uid_ref,
                    resource_type="pam_resource_attachment",
                    title=f"{title_res}: {canonical_ident.logical_key}",
                    keeper_uid=res_uid,
                    reason=reason,
                )
            )
            entries = [e for e in entries if e.identity != canonical_ident]
            continue
        seen_identities[canonical_ident] = file_path
        entries.append(
            _NormalizedAttachmentEntry(
                identity=canonical_ident,
                raw_path=raw_path,
                file_path=file_path,
                att_bytes=att_bytes,
                file_size=file_size,
                file_sha256=file_sha,
                expected_name=expected_name,
                target_uid=res_uid,
                target_uid_ref=uid_ref,
            )
        )
    return tuple(entries), tuple(conflicts)


def _normalize_folder_permissions(
    permissions: Sequence[Any],
    *,
    folder_kind: str,
    folder_key: str,
    folder_uid: str | None,
) -> tuple[tuple[_NormalizedFolderPermissionEntry, ...], tuple[Change, ...]]:
    """Normalize ``shared_folders.*.permissions[]`` once, rejecting duplicate grantees."""
    raw_items: list[tuple[Mapping[str, Any], str, _SidecarIdentity]] = []
    key_pairs: list[tuple[_SidecarIdentity, str]] = []
    for perm in permissions:
        if not isinstance(perm, Mapping):
            continue
        grantee = str(perm.get("name") or "").strip()
        if not grantee:
            continue
        ident = _SidecarIdentity(
            target=folder_key,
            kind="permission",
            logical_key=grantee.casefold(),
        )
        raw_items.append((perm, grantee, ident))
        key_pairs.append((ident, grantee))

    duplicates, dup_keys = _detect_duplicate_sidecar_keys(key_pairs)
    conflicts: list[Change] = []
    for ident, labels in duplicates.items():
        listed = ", ".join(repr(lbl) for lbl in labels)
        conflicts.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=ident.uid_ref,
                resource_type="pam_folder_permission",
                title=f"{folder_kind}:{ident.logical_key}",
                keeper_uid=folder_uid,
                reason=(
                    f"permissions: duplicate desired folder permission entries for "
                    f"{ident.logical_key!r}: {listed}"
                ),
            )
        )

    entries: list[_NormalizedFolderPermissionEntry] = []
    for perm, grantee, ident in raw_items:
        if ident in dup_keys:
            continue
        entries.append(
            _NormalizedFolderPermissionEntry(
                identity=ident,
                folder_kind=folder_kind,
                folder_key=folder_key,
                folder_uid=folder_uid,
                grantee=grantee,
                manage_records=bool(perm.get("manage_records")),
                manage_users=bool(perm.get("manage_users")),
            )
        )
    return tuple(entries), tuple(conflicts)


@dataclass(frozen=True)
class _LiveRotationScript:
    """Resolved live script field entry backed by its ``FileRecord`` metadata."""

    file_uid: str
    entry: dict[str, Any]
    effective_name: str
    raw_name: str | None
    raw_title: str | None
    size: int | None
    meta_digest: str | None
    match_keys: frozenset[str]


@dataclass(frozen=True)
class _ReconciledRotationScript:
    """Pre-write reconciliation verdict for one desired script entry."""

    action: str  # "noop", "upload", or "replace"
    desired: _DesiredRotationScript
    live: _LiveRotationScript | None = None
    observed_sha256: str | None = None
    observed_size: int | None = None
    live_command: str = ""
    live_record_refs: tuple[str, ...] = ()


def _stream_hash_attachment_file(
    params: Any,
    record_uid: str,
    attachment_name: str,
) -> tuple[str, int] | None:
    """Stream-download a named record attachment and return ``(sha256_hex, byte_count)``.

    Does not swallow exceptions; download/read errors propagate so callers fail closed.
    """
    kc_att = commander_module("keepercommander.attachment")
    prepare_dl = (
        getattr(kc_att, "prepare_attachment_download", None) if kc_att is not None else None
    )
    if not callable(prepare_dl):
        return None
    for dl_req in prepare_dl(params, str(record_uid), attachment_name):
        dl_to_stream = getattr(dl_req, "download_to_stream", None)
        if not callable(dl_to_stream):
            continue

        class _HashingStream:
            def __init__(self) -> None:
                self.hasher = hashlib.sha256()
                self.count = 0

            def write(self, chunk: bytes) -> int:
                self.hasher.update(chunk)
                self.count += len(chunk)
                return len(chunk)

            def flush(self) -> None:
                return None

        sink = _HashingStream()
        dl_to_stream(params, sink)
        return sink.hasher.hexdigest(), sink.count
    return None


def _resolve_confined_regular_path(
    raw_path: str,
    *,
    base_dir: Path,
    uid_ref: str = "",
    resource_type: str = "",
) -> str:
    """Validate *raw_path* is a symlink-free regular file confined inside *base_dir*."""
    raw_clean = raw_path.strip()
    resolved_base = base_dir.expanduser().resolve()
    try:
        resolved = confined_path(raw_clean, resolved_base, label="attachment path")
        cur = resolved_base
        for part in Path(raw_clean).parts:
            if part in ("", "."):
                continue
            if part == "..":
                raise ValueError("attachment path escapes the manifest directory")
            cur = cur / part
            if cur.is_symlink():
                raise ValueError("attachment path must not be or traverse a symlink")
    except ValueError as exc:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=str(exc),
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="use a symlink-free relative attachment path inside the manifest directory",
        ) from exc

    file_path = str(resolved)
    try:
        st = os.lstat(file_path)
    except OSError as exc:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=f"attachments: file missing on disk: {file_path!r}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="ensure attachment paths exist before apply",
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=f"attachments: path must be a regular non-symlink file: {file_path!r}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="use a regular file inside the manifest directory",
        )
    return file_path


def capture_confined_file_digest(
    raw_path: str,
    *,
    base_dir: Path,
    uid_ref: str = "",
    resource_type: str = "",
    require_non_empty: bool = False,
    label: str = "attachment",
) -> tuple[str, bytes, int, str]:
    """Read a symlink-free confined regular file once and return ``(path, bytes, size, sha256)``."""
    resolved_base = base_dir.expanduser().resolve()
    file_path = _resolve_confined_regular_path(
        raw_path,
        base_dir=resolved_base,
        uid_ref=uid_ref,
        resource_type=resource_type,
    )
    root = WorkspaceRoot(resolved_base, label="manifest")
    try:
        file_bytes, file_stat = read_bytes_with_stat(root, file_path, label=label)
    finally:
        root.close()
    file_size = int(file_stat.st_size)
    if require_non_empty and file_size <= 0:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=f"scripts: file must be non-empty: {os.path.basename(file_path)!r}",
            uid_ref=uid_ref,
            resource_type=resource_type,
            next_action="provide a non-empty rotation script file",
        )
    return file_path, file_bytes, file_size, hashlib.sha256(file_bytes).hexdigest()


def _script_sidecar_reason(
    *,
    operation: str,
    expected_name: str,
    retention: str,
    archive_record_uid: str | None,
    live_file_uid: str | None,
    unverified_note: str | None = None,
) -> str:
    """Build operator-facing plan reason with retention / sole-link server-GC disclosure."""
    if operation == "replace" and retention == "unlink_sole_link_gc_risk":
        base = (
            f"replace {expected_name}"
            + (f" ({live_file_uid})" if live_file_uid else "")
            + ": Keeper Cloud automatically removes sole-linked v4 FileRecords on unlink "
            "(sole-link server-GC risk). Configure script_archive_record_uid on this pamUser "
            "(private, unshared v3 record) to retain replaced script versions."
        )
    elif operation == "replace" and retention == "archived_to_private_record":
        base = (
            f"replace {expected_name}"
            + (f" ({live_file_uid})" if live_file_uid else "")
            + ": prior version will be retained "
            f"(retention=archived_to_private_record, script_archive_record_uid={archive_record_uid})"
        )
    elif retention == "archived_to_private_record":
        base = (
            f"{operation} {expected_name}: "
            f"retention=archived_to_private_record, script_archive_record_uid={archive_record_uid}"
        )
    elif operation == "noop":
        base = f"converged (retention={retention})"
    else:
        base = (
            f"{operation} {expected_name}: retention=unlink_sole_link_gc_risk "
            "(configure script_archive_record_uid to archive future replacements)"
        )
    if unverified_note:
        return f"{base}; unverified: {unverified_note}"
    return base


def _live_attachment_metadata(rec: Any, expected_name: str) -> dict[str, Any] | None:
    """Find live attachment metadata dict matching *expected_name* in a cached record."""
    if not isinstance(rec, Mapping):
        return None
    att_rows: list[Any] = []
    if isinstance(rec.get("attachments"), list):
        att_rows.extend(rec["attachments"])
    if rec.get("data_unencrypted") is not None:
        data = _parse_data_unencrypted(rec)
        if isinstance(data, Mapping) and isinstance(data.get("attachments"), list):
            att_rows.extend(data["attachments"])
    for item in att_rows:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or item.get("title") or "").strip()
        if name.casefold() == expected_name.casefold():
            return dict(item)
    return None


def _sidecar_update_revision(
    params: Any,
    target_uid: str | None,
    *,
    live_record: LiveRecord | None = None,
    before_sha256: str | None = None,
    fallback_token: str | None = None,
) -> Any:
    """Return a truthful revision token for UPDATE sidecar rows (for prepared-plan authority)."""
    if params is not None and target_uid:
        cached = _cached_record_revision(params, target_uid)
        if isinstance(cached, int) and not isinstance(cached, bool):
            return cached
    if live_record is not None:
        rec_rev = getattr(live_record, "revision", None)
        if isinstance(rec_rev, int) and not isinstance(rec_rev, bool):
            return rec_rev
        if isinstance(rec_rev, str) and rec_rev.strip():
            return rec_rev.strip()
    if before_sha256:
        return f"sha256:{before_sha256}"
    if fallback_token:
        return fallback_token
    return "unverified-offline"


def _manifest_mapping(manifest: Any) -> dict[str, Any]:
    if isinstance(manifest, Mapping):
        return dict(manifest)
    dump = getattr(manifest, "model_dump", None)
    if callable(dump):
        dumped = dump(mode="python", exclude_none=True)
        if isinstance(dumped, Mapping):
            return dict(dumped)
    return {}


def _find_manifest_user_extra_archive_uid(
    manifest_source: Mapping[str, Any],
    *,
    user_uid_ref: str,
    user_title: str,
) -> Any:
    for res in manifest_source.get("resources") or []:
        if not isinstance(res, Mapping):
            continue
        for usr in res.get("users") or []:
            if not isinstance(usr, Mapping) or usr.get("type") != "pamUser":
                continue
            u_ref = _non_empty_str(usr.get("uid_ref")) or ""
            u_title = _non_empty_str(usr.get("title")) or ""
            if (user_uid_ref and u_ref == user_uid_ref) or (
                not user_uid_ref and user_title and u_title == user_title
            ):
                return usr.get("script_archive_record_uid")
    return None


def _resolve_plan_sidecar_base_dir(
    provider: Any,
    manifest_dict: Mapping[str, Any],
) -> Path:
    for key in ("_manifest_path", "__manifest_path__"):
        raw = manifest_dict.get(key)
        if isinstance(raw, (str, os.PathLike)) and str(raw).strip():
            return Path(raw).expanduser().resolve(strict=False).parent
    vault_handler_fn = getattr(provider, "_vault_handler", None)
    if callable(vault_handler_fn):
        try:
            return vault_handler_fn()._resolve_manifest_base_dir()
        except (AttributeError, CapabilityError, OSError, RuntimeError, TypeError, ValueError):
            pass
    raw_apply = getattr(provider, "_apply_manifest_path", None)
    if isinstance(raw_apply, (str, os.PathLike)) and str(raw_apply).strip():
        return Path(raw_apply).expanduser().resolve(strict=False).parent
    return Path.cwd()


def _plan_rotation_script_rows(
    manifest_dict: Mapping[str, Any],
    manifest_source: Mapping[str, Any],
    live_records: Sequence[LiveRecord],
    changes_by_ref: Mapping[str, Change],
    *,
    base_dir: Path,
    params: Any,
    ambiguous_change_refs: frozenset[str] = frozenset(),
) -> list[Change]:
    rows: list[Change] = []
    rec_cache = getattr(params, "record_cache", None) if params is not None else None
    has_live_cache = isinstance(rec_cache, Mapping)
    for resource in manifest_dict.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        for user in resource.get("users") or []:
            if not isinstance(user, Mapping) or user.get("type") != "pamUser":
                continue
            file_scripts = user.get("scripts") or []
            legacy_scripts = user.get("rotation_scripts") or []
            if not file_scripts and not legacy_scripts:
                continue
            user_uid_ref = _non_empty_str(user.get("uid_ref")) or ""
            user_title = _non_empty_str(user.get("title")) or user_uid_ref
            title_collision_with_marked = False
            if user_uid_ref:
                matches = [
                    r for r in live_records if (r.marker or {}).get("uid_ref") == user_uid_ref
                ]
            else:
                title_candidates = [
                    r
                    for r in live_records
                    if r.resource_type == "pamUser"
                    and str((r.marker or {}).get("title") or r.title or "") == user_title
                ]
                marked_candidates = [
                    r for r in title_candidates if _non_empty_str((r.marker or {}).get("uid_ref"))
                ]
                title_collision_with_marked = bool(marked_candidates)
                matches = [
                    r
                    for r in title_candidates
                    if not _non_empty_str((r.marker or {}).get("uid_ref"))
                ]
            if user_uid_ref and user_uid_ref in ambiguous_change_refs:
                rows.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=f"{user_uid_ref}:rotation_scripts",
                        resource_type="pam_rotation_script",
                        title=user_title,
                        reason=(
                            f"duplicate plan changes share uid_ref={user_uid_ref!r}; "
                            "refusing to bind rotation scripts ambiguously"
                        ),
                    )
                )
                continue
            if title_collision_with_marked:
                rows.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=f"{user_title}:rotation_scripts",
                        resource_type="pam_rotation_script",
                        title=user_title,
                        reason=(
                            f"title fallback for pamUser {user_title!r} collided with a live "
                            "record carrying a non-empty marker.uid_ref; pin uid_ref explicitly"
                        ),
                    )
                )
                continue
            user_change = changes_by_ref.get(user_uid_ref)
            user_uid: str | None = None
            ambiguous_user = len(matches) > 1
            if len(matches) == 1 and matches[0].keeper_uid:
                user_uid = matches[0].keeper_uid
            elif user_change is not None and user_change.keeper_uid:
                user_uid = user_change.keeper_uid

            legacy_entries, legacy_conflicts = _normalize_legacy_rotation_scripts(
                legacy_scripts,
                user_uid_ref=user_uid_ref,
                user_uid=user_uid,
                user_title=user_title,
                fail_closed=False,
            )
            rows.extend(legacy_conflicts)
            for leg in legacy_entries:
                script_uid = leg.script_uid
                rows.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=leg.identity.uid_ref,
                        resource_type="pam_rotation_script",
                        title=f"{user_title}: {script_uid}",
                        keeper_uid=user_uid,
                        after={
                            "target_uid": user_uid,
                            "target_uid_ref": user_uid_ref,
                            "logical_key": script_uid,
                            "source_path": None,
                            "source_sha256": None,
                            "source_size": None,
                            "script_command": None,
                            "additional_credentials_uid_refs": [],
                            "resolved_credential_uids": [],
                            "retention": "unlink_sole_link_gc_risk",
                            "script_archive_record_uid": None,
                            "live_file_uid": None,
                            "operation": "legacy_fail_closed",
                        },
                        reason=(
                            "legacy rotation_scripts[] entry is fail-closed; migrate to "
                            "scripts[].file for digest-bound planning and readback verification"
                        ),
                    )
                )

            if not file_scripts:
                continue

            raw_archive_uid = user.get("script_archive_record_uid")
            if raw_archive_uid is None and manifest_source:
                raw_archive_uid = _find_manifest_user_extra_archive_uid(
                    manifest_source,
                    user_uid_ref=user_uid_ref,
                    user_title=user_title,
                )
            archive_record_uid: str | None = (
                str(raw_archive_uid).strip()
                if isinstance(raw_archive_uid, str) and raw_archive_uid.strip()
                else None
            )
            retention = (
                "archived_to_private_record" if archive_record_uid else "unlink_sole_link_gc_risk"
            )

            normalized_scripts, script_conflicts = _normalize_rotation_scripts(
                file_scripts,
                user_uid_ref=user_uid_ref,
                user_uid=user_uid,
                user_title=user_title,
                live_records=live_records,
                changes_by_ref=changes_by_ref,
                base_dir=base_dir,
                retention=retention,
                archive_record_uid=archive_record_uid,
                fail_closed=False,
            )
            rows.extend(script_conflicts)
            if not normalized_scripts:
                continue

            entry_by_key = MappingProxyType(
                {entry.identity.logical_key: entry for entry in normalized_scripts}
            )
            desired_scripts = tuple(
                entry.desired_script
                for entry in normalized_scripts
                if entry.desired_script is not None
            )

            if ambiguous_user:
                for entry in normalized_scripts:
                    rows.append(
                        Change(
                            kind=ChangeKind.CONFLICT,
                            uid_ref=entry.identity.uid_ref,
                            resource_type="pam_rotation_script",
                            title=f"{user_title}: {entry.expected_name}",
                            keeper_uid=user_uid,
                            reason=f"ambiguous live pamUser matches for uid_ref={user_uid_ref!r}",
                        )
                    )
                continue

            can_reconcile_live = (
                user_uid is not None
                and has_live_cache
                and isinstance(rec_cache, Mapping)
                and user_uid in rec_cache
                and len(desired_scripts) == len(normalized_scripts)
            )
            if can_reconcile_live:
                assert user_uid is not None
                try:
                    reconciled, _pre_all_refs = _reconcile_rotation_scripts(
                        desired_scripts,
                        params,
                        user_uid=user_uid,
                        user_uid_ref=user_uid_ref,
                    )
                except CapabilityError as exc:
                    for entry in normalized_scripts:
                        after = {
                            k: v for k, v in entry.to_meta_dict().items() if k != "expected_name"
                        }
                        after["live_file_uid"] = None
                        after["operation"] = "conflict"
                        rows.append(
                            Change(
                                kind=ChangeKind.CONFLICT,
                                uid_ref=entry.identity.uid_ref,
                                resource_type="pam_rotation_script",
                                title=f"{user_title}: {entry.expected_name}",
                                keeper_uid=user_uid,
                                after=after,
                                reason=exc.reason,
                            )
                        )
                    continue
                for item in reconciled:
                    lk = item.desired.logical_key
                    entry = entry_by_key[lk]
                    meta = entry.to_meta_dict()
                    live_file_uid = item.live.file_uid if item.live is not None else None
                    before_dict: dict[str, Any] = {}
                    if item.live is not None:
                        before_dict = {
                            "file_uid": item.live.file_uid,
                            "name": item.live.effective_name,
                            "size": item.observed_size,
                            "sha256": item.observed_sha256,
                            "command": item.live_command,
                            "record_ref": list(item.live_record_refs),
                        }
                    after_dict = {k: v for k, v in meta.items() if k != "expected_name"}
                    after_dict["live_file_uid"] = live_file_uid
                    after_dict["operation"] = item.action
                    kind_map = {
                        "upload": ChangeKind.CREATE,
                        "replace": ChangeKind.UPDATE,
                        "noop": ChangeKind.NOOP,
                    }
                    row_rev = (
                        _sidecar_update_revision(
                            params,
                            user_uid,
                            live_record=matches[0] if len(matches) == 1 else None,
                            before_sha256=item.observed_sha256,
                            fallback_token=f"sha256:{meta['source_sha256']}",
                        )
                        if item.action == "replace"
                        else None
                    )
                    rows.append(
                        Change(
                            kind=kind_map[item.action],
                            uid_ref=entry.identity.uid_ref,
                            resource_type="pam_rotation_script",
                            title=f"{user_title}: {entry.expected_name}",
                            keeper_uid=user_uid,
                            before=before_dict,
                            after=after_dict,
                            reason=_script_sidecar_reason(
                                operation=item.action,
                                expected_name=entry.expected_name,
                                retention=retention,
                                archive_record_uid=archive_record_uid,
                                live_file_uid=live_file_uid,
                            ),
                            revision=row_rev,
                        )
                    )
                continue

            # Offline / no-live-params or parent pamUser is CREATE: never emit silent NOOP.
            for entry in normalized_scripts:
                meta = entry.to_meta_dict()
                after_dict = {k: v for k, v in meta.items() if k != "expected_name"}
                after_dict["live_file_uid"] = None
                if user_uid is None:
                    op = "upload"
                    ckind = ChangeKind.CREATE
                    note = None
                else:
                    op = "replace"
                    ckind = ChangeKind.UPDATE
                    note = "offline mode or live record_cache unavailable"
                after_dict["operation"] = op
                row_rev = (
                    _sidecar_update_revision(
                        params,
                        user_uid,
                        live_record=matches[0] if len(matches) == 1 else None,
                        fallback_token=f"sha256:{meta['source_sha256']}",
                    )
                    if ckind is ChangeKind.UPDATE
                    else None
                )
                rows.append(
                    Change(
                        kind=ckind,
                        uid_ref=entry.identity.uid_ref,
                        resource_type="pam_rotation_script",
                        title=f"{user_title}: {entry.expected_name}",
                        keeper_uid=user_uid,
                        after=after_dict,
                        reason=_script_sidecar_reason(
                            operation=op,
                            expected_name=entry.expected_name,
                            retention=retention,
                            archive_record_uid=archive_record_uid,
                            live_file_uid=None,
                            unverified_note=note,
                        ),
                        revision=row_rev,
                    )
                )
    return rows


def _plan_resource_attachment_rows(
    manifest_dict: Mapping[str, Any],
    live_records: Sequence[LiveRecord],
    changes_by_ref: Mapping[str, Change],
    *,
    base_dir: Path,
    params: Any,
    ambiguous_change_refs: frozenset[str] = frozenset(),
) -> list[Change]:
    rows: list[Change] = []
    rec_cache = getattr(params, "record_cache", None) if params is not None else None
    has_live_cache = isinstance(rec_cache, Mapping)
    for resource in manifest_dict.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        rtype = resource.get("type")
        if rtype not in _RESOURCE_ATTACHMENT_RESOURCE_TYPES:
            continue
        paths = resource.get("attachments") or []
        if not paths:
            continue
        uid_ref = _non_empty_str(resource.get("uid_ref")) or ""
        title_res = str(resource.get("title") or uid_ref).strip()
        title_collision_with_marked = False
        if uid_ref:
            matches = [
                r
                for r in live_records
                if _non_empty_str((r.marker or {}).get("uid_ref")) == uid_ref
            ]
        elif isinstance(rtype, str) and title_res:
            title_candidates = [
                r
                for r in live_records
                if (r.resource_type or "") == rtype and str(r.title or "").strip() == title_res
            ]
            marked_candidates = [
                r for r in title_candidates if _non_empty_str((r.marker or {}).get("uid_ref"))
            ]
            title_collision_with_marked = bool(marked_candidates)
            matches = [
                r for r in title_candidates if not _non_empty_str((r.marker or {}).get("uid_ref"))
            ]
        else:
            matches = []
        if uid_ref and uid_ref in ambiguous_change_refs:
            rows.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=f"{uid_ref}:attachments",
                    resource_type="pam_resource_attachment",
                    title=title_res,
                    reason=(
                        f"duplicate plan changes share uid_ref={uid_ref!r}; "
                        "refusing to bind resource attachments ambiguously"
                    ),
                )
            )
            continue
        if title_collision_with_marked:
            rows.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=f"{title_res}:attachments",
                    resource_type="pam_resource_attachment",
                    title=title_res,
                    reason=(
                        f"title fallback for {rtype!r} {title_res!r} collided with a live "
                        "record carrying a non-empty marker.uid_ref; pin uid_ref explicitly"
                    ),
                )
            )
            continue
        res_change = changes_by_ref.get(uid_ref)
        res_uid: str | None = None
        if len(matches) == 1 and matches[0].keeper_uid:
            res_uid = matches[0].keeper_uid
        elif res_change is not None and res_change.keeper_uid:
            res_uid = res_change.keeper_uid

        normalized_attachments, att_conflicts = _normalize_resource_attachments(
            paths,
            uid_ref=uid_ref,
            res_uid=res_uid,
            title_res=title_res,
            rtype=str(rtype),
            base_dir=base_dir,
            fail_closed=False,
        )
        rows.extend(att_conflicts)
        for att in normalized_attachments:
            expected_name = att.expected_name
            logical_key = att.identity.logical_key
            file_path = att.file_path
            file_size = att.file_size
            file_sha = att.file_sha256
            if len(matches) > 1:
                rows.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=att.identity.uid_ref,
                        resource_type="pam_resource_attachment",
                        title=f"{title_res}: {expected_name}",
                        keeper_uid=res_uid,
                        reason=f"ambiguous live {rtype!r} matches for uid_ref={uid_ref!r}",
                    )
                )
                continue
            after_base: dict[str, Any] = {
                "target_uid": res_uid,
                "target_uid_ref": uid_ref,
                "logical_key": logical_key,
                "source_path": file_path,
                "source_sha256": file_sha,
                "source_size": file_size,
            }
            if (
                res_uid is not None
                and has_live_cache
                and isinstance(rec_cache, Mapping)
                and res_uid in rec_cache
            ):
                live_meta = _live_attachment_metadata(rec_cache.get(res_uid), expected_name)
                try:
                    stream_info = _stream_hash_attachment_file(params, res_uid, expected_name)
                except Exception as exc:  # noqa: BLE001
                    rows.append(
                        Change(
                            kind=ChangeKind.CONFLICT,
                            uid_ref=att.identity.uid_ref,
                            resource_type="pam_resource_attachment",
                            title=f"{title_res}: {expected_name}",
                            keeper_uid=res_uid,
                            after={**after_base, "operation": "conflict"},
                            reason=(
                                f"attachments: failed to stream-read live attachment "
                                f"{expected_name!r} on {res_uid!r}: {exc}"
                            ),
                        )
                    )
                    continue
                if stream_info is not None:
                    obs_sha, obs_size = stream_info
                    before_dict = {
                        "file_uid": (
                            str(live_meta.get("id") or live_meta.get("file_uid") or "")
                            if live_meta
                            else ""
                        ),
                        "name": expected_name,
                        "size": obs_size,
                        "sha256": obs_sha,
                    }
                    if obs_sha == file_sha and obs_size == file_size:
                        rows.append(
                            Change(
                                kind=ChangeKind.NOOP,
                                uid_ref=att.identity.uid_ref,
                                resource_type="pam_resource_attachment",
                                title=f"{title_res}: {expected_name}",
                                keeper_uid=res_uid,
                                before=before_dict,
                                after={**after_base, "operation": "noop"},
                                reason="converged",
                            )
                        )
                    else:
                        rows.append(
                            Change(
                                kind=ChangeKind.UPDATE,
                                uid_ref=att.identity.uid_ref,
                                resource_type="pam_resource_attachment",
                                title=f"{title_res}: {expected_name}",
                                keeper_uid=res_uid,
                                before=before_dict,
                                after={**after_base, "operation": "replace"},
                                reason=f"attachment {expected_name} content drifted",
                                revision=_sidecar_update_revision(
                                    params,
                                    res_uid,
                                    live_record=matches[0] if len(matches) == 1 else None,
                                    before_sha256=obs_sha,
                                    fallback_token=f"sha256:{file_sha}",
                                ),
                            )
                        )
                elif live_meta is not None:
                    rows.append(
                        Change(
                            kind=ChangeKind.CONFLICT,
                            uid_ref=att.identity.uid_ref,
                            resource_type="pam_resource_attachment",
                            title=f"{title_res}: {expected_name}",
                            keeper_uid=res_uid,
                            after={**after_base, "operation": "conflict"},
                            reason=(
                                f"unverified: live attachment {expected_name!r} present on "
                                f"{res_uid!r} but stream readback unavailable"
                            ),
                        )
                    )
                else:
                    rows.append(
                        Change(
                            kind=ChangeKind.CREATE,
                            uid_ref=att.identity.uid_ref,
                            resource_type="pam_resource_attachment",
                            title=f"{title_res}: {expected_name}",
                            keeper_uid=res_uid,
                            after={**after_base, "operation": "upload"},
                            reason=f"upload attachment {expected_name}",
                        )
                    )
                continue

            if res_uid is None:
                rows.append(
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref=att.identity.uid_ref,
                        resource_type="pam_resource_attachment",
                        title=f"{title_res}: {expected_name}",
                        keeper_uid=None,
                        after={**after_base, "operation": "upload"},
                        reason=f"upload attachment {expected_name}",
                    )
                )
            else:
                rows.append(
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref=att.identity.uid_ref,
                        resource_type="pam_resource_attachment",
                        title=f"{title_res}: {expected_name}",
                        keeper_uid=res_uid,
                        after={**after_base, "operation": "replace"},
                        reason=(
                            f"update attachment {expected_name}; "
                            "unverified: offline mode or live record_cache unavailable"
                        ),
                        revision=_sidecar_update_revision(
                            params,
                            res_uid,
                            live_record=matches[0] if len(matches) == 1 else None,
                            fallback_token=f"sha256:{file_sha}",
                        ),
                    )
                )
    return rows


def _plan_folder_permission_rows(
    provider: Any,
    manifest_dict: Mapping[str, Any],
    live_records: Sequence[LiveRecord],
    changes_by_ref: Mapping[str, Change],
    *,
    params: Any,
    ambiguous_change_refs: frozenset[str] = frozenset(),
) -> list[Change]:
    rows: list[Change] = []
    blocks = manifest_dict.get("shared_folders") or {}
    if not isinstance(blocks, Mapping):
        return rows
    sf_cache = getattr(params, "shared_folder_cache", None) if params is not None else None
    has_sf_cache = isinstance(sf_cache, Mapping)
    for kind in ("resources", "users"):
        block = blocks.get(kind)
        if not isinstance(block, Mapping):
            continue
        permissions = block.get("permissions") or []
        if not isinstance(permissions, list) or not permissions:
            continue
        folder_key = str(block.get("uid_ref") or f"shared_folders.{kind}").strip()
        if folder_key in ambiguous_change_refs:
            rows.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=f"{folder_key}:permissions",
                    resource_type="pam_folder_permission",
                    title=folder_key,
                    reason=(
                        f"duplicate plan changes share uid_ref={folder_key!r}; "
                        "refusing to bind folder permissions ambiguously"
                    ),
                )
            )
            continue
        folder_uid: str | None = _non_empty_str(block.get("keeper_uid"))
        if not folder_uid and folder_key in changes_by_ref:
            folder_uid = changes_by_ref[folder_key].keeper_uid
        if not folder_uid:
            for rec in live_records:
                if rec.resource_type in ("shared_folder", "folder") and (
                    (rec.marker or {}).get("uid_ref") == folder_key
                ):
                    folder_uid = rec.keeper_uid
                    break
        if not folder_uid:
            attr = (
                "last_resolved_folder_uid"
                if kind == "resources"
                else "last_resolved_users_folder_uid"
            )
            folder_uid = _non_empty_str(getattr(provider, attr, None))
        normalized_perms, perm_conflicts = _normalize_folder_permissions(
            permissions,
            folder_kind=kind,
            folder_key=folder_key,
            folder_uid=folder_uid,
        )
        rows.extend(perm_conflicts)
        for perm_entry in normalized_perms:
            grantee = perm_entry.grantee
            manage_records = perm_entry.manage_records
            manage_users = perm_entry.manage_users
            after_dict: dict[str, Any] = {
                "folder_uid": folder_uid,
                "grantee": grantee,
                "manage_records": manage_records,
                "manage_users": manage_users,
            }
            uid_ref = perm_entry.identity.uid_ref
            title = f"{kind}:{grantee}"
            if (
                folder_uid
                and has_sf_cache
                and isinstance(sf_cache, Mapping)
                and folder_uid in sf_cache
            ):
                sf_entry = sf_cache.get(folder_uid)
                raw_users = sf_entry.get("users") if isinstance(sf_entry, Mapping) else None
                users_list = raw_users if isinstance(raw_users, list) else []
                matched_user = next(
                    (
                        u
                        for u in users_list
                        if isinstance(u, Mapping)
                        and str(u.get("username") or "").casefold() == grantee.casefold()
                    ),
                    None,
                )
                if matched_user is None:
                    rows.append(
                        Change(
                            kind=ChangeKind.CREATE,
                            uid_ref=uid_ref,
                            resource_type="pam_folder_permission",
                            title=title,
                            keeper_uid=folder_uid,
                            after={**after_dict, "operation": "grant"},
                            reason=f"grant {grantee} on {kind} folder {folder_uid}",
                        )
                    )
                else:
                    live_mr = bool(matched_user.get("manage_records"))
                    live_mu = bool(matched_user.get("manage_users"))
                    before_dict = {
                        "folder_uid": folder_uid,
                        "grantee": grantee,
                        "manage_records": live_mr,
                        "manage_users": live_mu,
                    }
                    if (live_mr, live_mu) == (manage_records, manage_users):
                        rows.append(
                            Change(
                                kind=ChangeKind.NOOP,
                                uid_ref=uid_ref,
                                resource_type="pam_folder_permission",
                                title=title,
                                keeper_uid=folder_uid,
                                before=before_dict,
                                after={**after_dict, "operation": "noop"},
                                reason="converged",
                            )
                        )
                    else:
                        rows.append(
                            Change(
                                kind=ChangeKind.UPDATE,
                                uid_ref=uid_ref,
                                resource_type="pam_folder_permission",
                                title=title,
                                keeper_uid=folder_uid,
                                before=before_dict,
                                after={**after_dict, "operation": "update"},
                                reason=(
                                    f"update {grantee} on {kind} folder {folder_uid}: "
                                    f"manage_records={live_mr}->{manage_records}, "
                                    f"manage_users={live_mu}->{manage_users}"
                                ),
                                revision=(
                                    f"folder:{folder_uid}:mr={int(live_mr)}:mu={int(live_mu)}"
                                ),
                            )
                        )
            elif not folder_uid:
                rows.append(
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref=uid_ref,
                        resource_type="pam_folder_permission",
                        title=title,
                        keeper_uid=None,
                        after={**after_dict, "operation": "grant"},
                        reason=(
                            f"grant {grantee} on {kind} folder; "
                            "unverified: folder_uid not yet resolved"
                        ),
                    )
                )
            else:
                rows.append(
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref=uid_ref,
                        resource_type="pam_folder_permission",
                        title=title,
                        keeper_uid=folder_uid,
                        after={**after_dict, "operation": "grant"},
                        reason=(
                            f"grant {grantee} on {kind} folder {folder_uid}; "
                            "unverified: offline mode or live shared_folder_cache unavailable"
                        ),
                        revision=f"folder:{folder_uid}:unverified",
                    )
                )
    return rows


_SIDECAR_VAULT_UID_22_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _canonical_sidecar_digest(payload: Any) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()


def _plan_unsupported_sidecar_field_rows(
    manifest_dict: Mapping[str, Any],
) -> list[Change]:
    """Defensively emit CONFLICT rows for unsupported fields passed via raw dicts."""
    rows: list[Change] = []
    for cfg in manifest_dict.get("pam_configurations") or []:
        if not isinstance(cfg, Mapping):
            continue
        uid_ref = _non_empty_str(cfg.get("uid_ref")) or ""
        title = str(cfg.get("title") or uid_ref).strip()
        for field_name in ("scripts", "attachments"):
            if cfg.get(field_name):
                rows.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=f"{uid_ref}:unsupported:{field_name}" if uid_ref else None,
                        resource_type="pam_configuration",
                        title=title,
                        reason=(
                            f"pam_configurations[].{field_name} is unsupported and cannot be "
                            "planned or applied"
                        ),
                    )
                )
    for resource in manifest_dict.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        uid_ref = _non_empty_str(resource.get("uid_ref")) or ""
        rtype = _non_empty_str(resource.get("type")) or "resource"
        title = str(resource.get("title") or uid_ref).strip()
        if resource.get("scripts"):
            rows.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=f"{uid_ref}:unsupported:scripts" if uid_ref else None,
                    resource_type=rtype,
                    title=title,
                    reason=(
                        "resources[].scripts is unsupported; attach rotation scripts on "
                        "resources[].users[].scripts instead"
                    ),
                )
            )
        for user in resource.get("users") or []:
            if not isinstance(user, Mapping):
                continue
            if user.get("attachments"):
                u_ref = _non_empty_str(user.get("uid_ref")) or ""
                u_title = str(user.get("title") or u_ref).strip()
                rows.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=f"{u_ref}:unsupported:attachments" if u_ref else None,
                        resource_type=str(user.get("type") or "pamUser"),
                        title=u_title,
                        reason="pamUser.attachments is unsupported and cannot be planned or applied",
                    )
                )
    for user in manifest_dict.get("users") or []:
        if not isinstance(user, Mapping):
            continue
        u_ref = _non_empty_str(user.get("uid_ref")) or ""
        u_title = str(user.get("title") or u_ref).strip()
        u_type = str(user.get("type") or "pamUser")
        for field_name in (
            "scripts",
            "rotation_scripts",
            "script_archive_record_uid",
            "attachments",
        ):
            if user.get(field_name):
                rows.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=f"{u_ref}:unsupported:{field_name}" if u_ref else None,
                        resource_type=u_type,
                        title=u_title,
                        reason=(
                            f"top-level users[].{field_name} is unsupported; "
                            "nest pamUser entries under resources[].users[] instead"
                        ),
                    )
                )
    return rows


def _strict_sidecar_parent_match(
    uid_ref: str,
    live_records: Sequence[LiveRecord],
    changes_by_ref: Mapping[str, Change],
    *,
    ambiguous_change_refs: frozenset[str] = frozenset(),
) -> tuple[str | None, str | None]:
    """Return ``(keeper_uid, conflict_reason)`` using strict marker-only ownership matching."""
    if not uid_ref:
        return None, "missing uid_ref for strict ownership matching"
    if uid_ref in ambiguous_change_refs:
        return None, f"duplicate plan changes share uid_ref={uid_ref!r}"
    parent_change = changes_by_ref.get(uid_ref)
    if parent_change is not None and parent_change.kind is ChangeKind.DELETE:
        return None, f"target uid_ref={uid_ref!r} is scheduled for DELETE"
    matches = [
        r for r in live_records if _non_empty_str((r.marker or {}).get("uid_ref")) == uid_ref
    ]
    if len(matches) > 1:
        return None, f"ambiguous live records for uid_ref={uid_ref!r} ({len(matches)} matches)"
    if len(matches) == 1:
        live = matches[0]
        if live.owned is False:
            return None, f"target record {live.keeper_uid!r} has owned=False"
        marker = live.marker or {}
        if marker.get("manager") and not is_accepted_manager(marker.get("manager")):
            return None, (
                f"target record {live.keeper_uid!r} is owned by foreign manager "
                f"{marker.get('manager')!r}"
            )
        return live.keeper_uid or None, None
    if parent_change is not None and parent_change.keeper_uid:
        return parent_change.keeper_uid, None
    return None, None


def _plan_workflow_settings_rows(
    manifest_dict: Mapping[str, Any],
    live_records: Sequence[LiveRecord],
    changes_by_ref: Mapping[str, Change],
    *,
    ambiguous_change_refs: frozenset[str] = frozenset(),
) -> list[Change]:
    """Emit explicit ``pam_workflow_settings`` sidecar plan rows with digest & readback status."""
    rows: list[Change] = []
    for resource in manifest_dict.get("resources") or []:
        if not isinstance(resource, Mapping):
            continue
        ws = resource.get("workflow_settings")
        if not isinstance(ws, Mapping) or not ws:
            continue
        uid_ref = _non_empty_str(resource.get("uid_ref")) or ""
        rtype = _non_empty_str(resource.get("type")) or "pamMachine"
        title = str(resource.get("title") or uid_ref).strip()
        sidecar_ref = f"{uid_ref}:workflow_settings" if uid_ref else "workflow_settings"
        desired_digest = _canonical_sidecar_digest(dict(ws))
        res_uid, conflict_reason = _strict_sidecar_parent_match(
            uid_ref,
            live_records,
            changes_by_ref,
            ambiguous_change_refs=ambiguous_change_refs,
        )
        after_base: dict[str, Any] = {
            "target_uid": res_uid,
            "target_uid_ref": uid_ref,
            "target_resource_type": rtype,
            "workflow_settings": copy.deepcopy(dict(ws)),
            "desired_digest": desired_digest,
            "readback_status": "unverified-live",
        }
        if conflict_reason is not None:
            rows.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=sidecar_ref,
                    resource_type="pam_workflow_settings",
                    title=f"{title}: workflow_settings",
                    keeper_uid=res_uid,
                    after=after_base,
                    reason=conflict_reason,
                )
            )
            continue
        tz = ws.get("allowed_timezone")
        if isinstance(tz, str) and tz.strip():
            rows.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=sidecar_ref,
                    resource_type="pam_workflow_settings",
                    title=f"{title}: workflow_settings",
                    keeper_uid=res_uid,
                    after=after_base,
                    reason=(
                        "workflow_settings.allowed_timezone is unsupported by Commander "
                        "`pam workflow` (no --timezone option)"
                    ),
                )
            )
            continue
        kind = ChangeKind.UPDATE if res_uid else ChangeKind.CREATE
        rows.append(
            Change(
                kind=kind,
                uid_ref=sidecar_ref,
                resource_type="pam_workflow_settings",
                title=f"{title}: workflow_settings",
                keeper_uid=res_uid,
                after=after_base,
                revision=f"workflow:{desired_digest[:12]}:unverified-live",
                reason=(
                    "inline workflow_settings configured; readback_status=unverified-live "
                    "(Commander get omits workflow readback)"
                ),
            )
        )
    return rows


def _plan_tunnel_settings_rows(
    manifest_dict: Mapping[str, Any],
    live_records: Sequence[LiveRecord],
    changes_by_ref: Mapping[str, Change],
    *,
    ambiguous_change_refs: frozenset[str] = frozenset(),
) -> list[Change]:
    """Emit explicit ``pam_tunnel_settings`` sidecar plan rows for KeeperDB Proxy."""
    rows: list[Change] = []
    for resource in manifest_dict.get("resources") or []:
        if not isinstance(resource, Mapping) or resource.get("type") != "pamDatabase":
            continue
        ts = resource.get("tunnel_settings")
        if not isinstance(ts, Mapping) or not ts.get("db_proxy_enabled"):
            continue
        uid_ref = _non_empty_str(resource.get("uid_ref")) or ""
        title = str(resource.get("title") or uid_ref).strip()
        sidecar_ref = f"{uid_ref}:tunnel_settings" if uid_ref else "tunnel_settings"
        db_proxy_ref = str(ts.get("db_proxy_uid_ref") or "").strip()
        local_port = ts.get("db_proxy_local_port")
        canonical_ts = {
            "db_proxy_enabled": True,
            "db_proxy_uid_ref": db_proxy_ref,
            "db_proxy_local_port": local_port,
        }
        desired_digest = _canonical_sidecar_digest(canonical_ts)
        res_uid, conflict_reason = _strict_sidecar_parent_match(
            uid_ref,
            live_records,
            changes_by_ref,
            ambiguous_change_refs=ambiguous_change_refs,
        )
        after_base: dict[str, Any] = {
            "target_uid": res_uid,
            "target_uid_ref": uid_ref,
            **canonical_ts,
            "db_proxy_local_port_applied": False,
            "desired_digest": desired_digest,
            "readback_status": "unverified-live",
        }
        if conflict_reason is not None:
            rows.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=sidecar_ref,
                    resource_type="pam_tunnel_settings",
                    title=f"{title}: tunnel_settings",
                    keeper_uid=res_uid,
                    after=after_base,
                    reason=conflict_reason,
                )
            )
            continue
        if not db_proxy_ref or not _SIDECAR_VAULT_UID_22_RE.match(db_proxy_ref):
            rows.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref=sidecar_ref,
                    resource_type="pam_tunnel_settings",
                    title=f"{title}: tunnel_settings",
                    keeper_uid=res_uid,
                    after=after_base,
                    reason=(
                        "tunnel_settings.db_proxy_uid_ref must be a valid 22-char Keeper "
                        "tunnel record UID before apply"
                    ),
                )
            )
            continue
        kind = ChangeKind.UPDATE if res_uid else ChangeKind.CREATE
        rows.append(
            Change(
                kind=kind,
                uid_ref=sidecar_ref,
                resource_type="pam_tunnel_settings",
                title=f"{title}: tunnel_settings",
                keeper_uid=res_uid,
                after=after_base,
                revision=f"tunnel:{desired_digest[:12]}:unverified-live",
                reason=(
                    "enable KeeperDB Proxy via `pam tunnel edit --keeper-db-proxy on`; "
                    "readback_status=unverified-live; db_proxy_local_port_applied=False"
                ),
            )
        )
    return rows


def plan_sidecar_reconciliations_for_provider(
    provider: Any,
    manifest: Any,
    live_records: Sequence[LiveRecord],
    changes: Sequence[Change],
) -> list[Change]:
    """Compute read-only sidecar ``Change`` rows without triggering login or writes."""
    manifest_dict = _manifest_mapping(manifest)
    manifest_source: Mapping[str, Any] = {}
    raw_source = getattr(provider, "_manifest_source", None)
    if isinstance(raw_source, Mapping):
        manifest_source = raw_source
    changes_by_ref: dict[str, Change] = {}
    ambiguous_refs_mut: set[str] = set()
    for change in changes:
        if not change.uid_ref:
            continue
        key = str(change.uid_ref)
        if key in ambiguous_refs_mut:
            continue
        if key in changes_by_ref:
            ambiguous_refs_mut.add(key)
            del changes_by_ref[key]
        else:
            changes_by_ref[key] = change
    ambiguous_change_refs = frozenset(ambiguous_refs_mut)
    base_dir = _resolve_plan_sidecar_base_dir(provider, manifest_dict)
    get_cached = getattr(provider, "_get_cached_keeper_params", None)
    if callable(get_cached):
        params = get_cached()
    else:
        params = getattr(provider, "_keeper_params", None) or getattr(
            provider, "_last_in_process_params", None
        )
    out: list[Change] = []
    out.extend(_plan_unsupported_sidecar_field_rows(manifest_dict))
    out.extend(
        _plan_rotation_script_rows(
            manifest_dict,
            manifest_source,
            live_records,
            changes_by_ref,
            base_dir=base_dir,
            params=params,
            ambiguous_change_refs=ambiguous_change_refs,
        )
    )
    out.extend(
        _plan_resource_attachment_rows(
            manifest_dict,
            live_records,
            changes_by_ref,
            base_dir=base_dir,
            params=params,
            ambiguous_change_refs=ambiguous_change_refs,
        )
    )
    out.extend(
        _plan_folder_permission_rows(
            provider,
            manifest_dict,
            live_records,
            changes_by_ref,
            params=params,
            ambiguous_change_refs=ambiguous_change_refs,
        )
    )
    out.extend(
        _plan_workflow_settings_rows(
            manifest_dict,
            live_records,
            changes_by_ref,
            ambiguous_change_refs=ambiguous_change_refs,
        )
    )
    out.extend(
        _plan_tunnel_settings_rows(
            manifest_dict,
            live_records,
            changes_by_ref,
            ambiguous_change_refs=ambiguous_change_refs,
        )
    )
    return out


_SCRIPT_DOWNLOAD_RETRY_DELAYS: tuple[float, ...] = (0.0, 1.0, 2.0, 3.0, 4.0)
_SOLE_LINK_GC_NOTICE_TEMPLATE = (
    "Rotation script {title!r} (uid={uid}) was automatically removed by Keeper Cloud "
    "when its last link was unlinked (sole-linked v4 FileRecord garbage collection). "
    "Configure script_archive_record_uid on this pamUser (an operator-owned private, "
    "unshared v3 record) if replaced script versions must be retained in Keeper."
)


def _verify_planned_credential_uids(
    *,
    plan_ref: str,
    planned_after: Mapping[str, Any],
    raw_cred_refs: Sequence[Any],
    resolved_creds: Sequence[str],
    live_records: Sequence[LiveRecord],
    planned_changes: Sequence[Change],
) -> None:
    """Verify resolved credential UIDs match the plan, allowing same-plan CREATE refs."""
    planned_creds = list(planned_after.get("resolved_credential_uids") or [])
    planned_cred_refs = [
        str(r).strip() for r in (planned_after.get("additional_credentials_uid_refs") or [])
    ]
    raw_clean_refs = [str(r).strip() for r in raw_cred_refs]
    if planned_cred_refs and raw_clean_refs != planned_cred_refs:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                f"scripts: plan drift on additional_credentials_uid_refs for {plan_ref!r} "
                f"(planned={planned_cred_refs!r}, actual={raw_clean_refs!r})"
            ),
            uid_ref=plan_ref,
            resource_type="pam_rotation_script",
            next_action="re-run plan before apply",
        )
    explicit_pending = {
        str(r).strip()
        for r in (planned_after.get("pending_create_credential_uid_refs") or [])
        if str(r).strip()
    }
    if not explicit_pending:
        create_refs = {
            str(ch.uid_ref)
            for ch in planned_changes
            if ch.uid_ref and ch.kind is ChangeKind.CREATE and not ch.keeper_uid
        }
        explicit_pending = {r for r in raw_clean_refs if r in create_refs}
    if not explicit_pending:
        if list(resolved_creds) != planned_creds:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: plan drift on resolved_credential_uids for {plan_ref!r} "
                    f"(planned={planned_creds!r}, actual={list(resolved_creds)!r})"
                ),
                uid_ref=plan_ref,
                resource_type="pam_rotation_script",
                next_action="re-run plan before apply",
            )
        return
    if len(raw_clean_refs) != len(resolved_creds):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                f"scripts: plan drift on resolved_credential_uids for {plan_ref!r} "
                f"(planned={planned_creds!r}, actual={list(resolved_creds)!r})"
            ),
            uid_ref=plan_ref,
            resource_type="pam_rotation_script",
            next_action="re-run plan before apply",
        )
    planned_iter = iter(planned_creds)
    for ref_clean, actual_uid in zip(raw_clean_refs, resolved_creds, strict=True):
        if ref_clean in explicit_pending:
            matches = [r for r in live_records if (r.marker or {}).get("uid_ref") == ref_clean]
            if len(matches) != 1 or matches[0].keeper_uid != actual_uid:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"scripts: pending CREATE credential ref {ref_clean!r} for {plan_ref!r} "
                        "did not resolve uniquely to its newly created live record"
                    ),
                    uid_ref=plan_ref,
                    resource_type="pam_rotation_script",
                    next_action="re-run plan before apply",
                )
            continue
        expected_uid = next(planned_iter, None)
        if actual_uid != expected_uid:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: plan drift on resolved_credential_uids for {plan_ref!r} "
                    f"(planned={planned_creds!r}, actual={list(resolved_creds)!r})"
                ),
                uid_ref=plan_ref,
                resource_type="pam_rotation_script",
                next_action="re-run plan before apply",
            )
    if next(planned_iter, None) is not None:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                f"scripts: plan drift on resolved_credential_uids for {plan_ref!r} "
                f"(planned={planned_creds!r}, actual={list(resolved_creds)!r})"
            ),
            uid_ref=plan_ref,
            resource_type="pam_rotation_script",
            next_action="re-run plan before apply",
        )


def _stream_hash_script_file(
    params: Any,
    file_uid: str,
    *,
    retry_delays: tuple[float, ...] = (0.0,),
) -> tuple[str, int] | None:
    """Stream-download *file_uid* via pinned Commander and return ``(sha256_hex, byte_count)``.

    Retries strictly when ``prepare_attachment_download`` yields 0 items (post-upload
    eventual consistency on ``vault/files_download``). Returns ``None`` only when
    ``prepare_attachment_download`` is unavailable or yields no downloadable stream
    after *retry_delays*; download/read exceptions propagate so callers can fail closed.
    """
    kc_att = commander_module("keepercommander.attachment")
    prepare_dl = (
        getattr(kc_att, "prepare_attachment_download", None) if kc_att is not None else None
    )
    if not callable(prepare_dl):
        return None
    delays = retry_delays if retry_delays else (0.0,)
    for attempt_idx, delay in enumerate(delays):
        if delay > 0:
            time.sleep(delay)
        saw_item = False
        for dl_req in prepare_dl(params, file_uid):
            saw_item = True
            dl_to_stream = getattr(dl_req, "download_to_stream", None)
            if not callable(dl_to_stream):
                continue

            class _HashingStream:
                def __init__(self) -> None:
                    self.hasher = hashlib.sha256()
                    self.count = 0

                def write(self, chunk: bytes) -> int:
                    self.hasher.update(chunk)
                    self.count += len(chunk)
                    return len(chunk)

                def flush(self) -> None:
                    return None

            sink = _HashingStream()
            dl_to_stream(params, sink)
            return sink.hasher.hexdigest(), sink.count
        if saw_item or attempt_idx + 1 >= len(delays):
            return None
    return None


def _read_strict_live_script_entries(
    pre_rec: Any,
    *,
    user_uid: str,
    user_uid_ref: str,
) -> list[dict[str, Any]]:
    """Extract live script field entries strictly, failing closed on malformed payloads."""
    if not isinstance(pre_rec, Mapping):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=f"scripts: pamUser {user_uid!r} missing from live record_cache",
            uid_ref=user_uid_ref,
            resource_type="pamUser",
            next_action="refresh vault state via sync_down before applying rotation scripts",
        )
    raw_uid = pre_rec.get("record_uid")
    if raw_uid is not None and str(raw_uid) != user_uid:
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                f"scripts: live record_uid {raw_uid!r} did not match expected pamUser {user_uid!r}"
            ),
            uid_ref=user_uid_ref,
            resource_type="pamUser",
            next_action="refresh vault state and verify target pamUser UID",
        )
    entries: list[dict[str, Any]] = []
    if pre_rec.get("data_unencrypted") is not None:
        data = _parse_data_unencrypted(pre_rec)
        if data is None:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=f"scripts: pamUser {user_uid!r} data_unencrypted is unreadable",
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the pamUser record in Keeper before applying scripts",
            )
        fields = data.get("fields")
        if fields is not None and not isinstance(fields, list):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=f"scripts: pamUser {user_uid!r} fields payload is malformed",
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the pamUser record fields in Keeper before applying scripts",
            )
        for field_entry in fields or []:
            if not isinstance(field_entry, Mapping) or field_entry.get("type") != "script":
                continue
            values = field_entry.get("value")
            if not isinstance(values, list):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=f"scripts: pamUser {user_uid!r} script field value is not a list",
                    uid_ref=user_uid_ref,
                    resource_type="pamUser",
                    next_action="inspect the pamUser script field in Keeper",
                )
            for item in values:
                if isinstance(item, Mapping):
                    entries.append(dict(item))
                elif isinstance(item, str) and item.strip():
                    entries.append({"fileRef": item.strip()})
                else:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=f"scripts: pamUser {user_uid!r} contains unreadable script entry",
                        uid_ref=user_uid_ref,
                        resource_type="pamUser",
                        next_action="inspect and clean malformed script entries in Keeper",
                    )
    raw_scripts = pre_rec.get("rotation_scripts")
    if raw_scripts is not None:
        if not isinstance(raw_scripts, list):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=f"scripts: pamUser {user_uid!r} rotation_scripts payload is not a list",
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the pamUser record in Keeper",
            )
        for item in raw_scripts:
            if isinstance(item, Mapping):
                entries.append(dict(item))
            elif isinstance(item, str) and item.strip():
                entries.append({"fileRef": item.strip()})
            else:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=f"scripts: pamUser {user_uid!r} contains unreadable script entry",
                    uid_ref=user_uid_ref,
                    resource_type="pamUser",
                    next_action="inspect and clean malformed script entries in Keeper",
                )
    return entries


def _resolve_live_rotation_scripts(
    raw_entries: list[dict[str, Any]],
    rec_cache: Mapping[str, Any],
    *,
    user_uid: str,
    user_uid_ref: str,
) -> list[_LiveRotationScript]:
    """Resolve every live script field entry to its cached ``FileRecord`` metadata."""
    resolved: list[_LiveRotationScript] = []
    for entry in raw_entries:
        raw_ref = entry.get("fileRef") or entry.get("script_uid")
        if not isinstance(raw_ref, str) or not raw_ref.strip():
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=f"scripts: live script entry on pamUser {user_uid!r} is missing fileRef",
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect and remove malformed script entries in Keeper",
            )
        file_uid = raw_ref.strip()
        file_rec = rec_cache.get(file_uid)
        if not isinstance(file_rec, Mapping):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: live script fileRef {file_uid!r} on pamUser {user_uid!r} "
                    "is unreadable or missing from record_cache"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="refresh vault state or inspect the referenced script FileRecord",
            )
        raw_file_uid = file_rec.get("record_uid")
        if raw_file_uid is not None and str(raw_file_uid) != file_uid:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: FileRecord record_uid {raw_file_uid!r} did not match "
                    f"live script fileRef {file_uid!r}"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="refresh vault state and verify the script FileRecord UID",
            )
        meta = parse_script_file_metadata(file_rec)
        if meta is None:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(f"scripts: live script FileRecord {file_uid!r} metadata is unreadable"),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the script FileRecord in Keeper before re-applying",
            )
        eff_name = _entry_name(meta)
        raw_name = (
            meta.get("name") if isinstance(meta.get("name"), str) and meta.get("name") else None
        )
        raw_title = (
            meta.get("title") if isinstance(meta.get("title"), str) and meta.get("title") else None
        )
        match_keys = frozenset(
            n.casefold() for n in (eff_name, raw_name, raw_title) if isinstance(n, str) and n
        )
        if not eff_name or not match_keys:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(f"scripts: live script FileRecord {file_uid!r} has no readable name/title"),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the script FileRecord in Keeper before re-applying",
            )
        raw_size = _entry_size(meta)
        parsed_size: int | None
        if isinstance(raw_size, int) and not isinstance(raw_size, bool):
            parsed_size = raw_size
        elif isinstance(raw_size, str):
            try:
                parsed_size = int(raw_size)
            except ValueError:
                parsed_size = None
        else:
            parsed_size = None
        raw_digest = _entry_digest(meta)
        meta_digest = raw_digest if isinstance(raw_digest, str) else None
        resolved.append(
            _LiveRotationScript(
                file_uid=file_uid,
                entry=entry,
                effective_name=eff_name,
                raw_name=raw_name,
                raw_title=raw_title,
                size=parsed_size,
                meta_digest=meta_digest,
                match_keys=match_keys,
            )
        )
    return resolved


def _reconcile_rotation_scripts(
    desired_scripts: Sequence[_DesiredRotationScript],
    params: Any,
    *,
    user_uid: str,
    user_uid_ref: str,
) -> tuple[list[_ReconciledRotationScript], frozenset[str]]:
    """Reconcile the full desired script set against live ``pamUser`` state before any write.

    Returns ``(plan_items, pre_all_refs)``. Fails closed on duplicate desired names,
    unreadable or unowned matching live entries, missing attachment stream readback
    (never trusting ``FileRecord`` metadata digest/size alone), metadata/stream
    conflicts, and duplicate/ambiguous live matches.
    Single owned entries whose bytes/metadata differ are planned as ``"replace"``
    (upload new first, unlink old by exact ``fileRef`` UID, retain and report the
    old ``FileRecord`` without deleting it).
    """
    seen_keys: dict[str, str] = {}
    for desired in desired_scripts:
        key = desired.logical_key
        if key in seen_keys:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: duplicate desired rotation script entries for "
                    f"{desired.intent.expected_name!r} (conflicts with {seen_keys[key]!r})"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="keep only one scripts[].file entry per filename per pamUser",
            )
        seen_keys[key] = desired.intent.expected_name

    rec_cache = getattr(params, "record_cache", None)
    if not isinstance(rec_cache, Mapping):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=f"scripts: live record_cache unavailable for pamUser {user_uid!r}",
            uid_ref=user_uid_ref,
            resource_type="pamUser",
            next_action="refresh vault state via sync_down before applying rotation scripts",
        )
    pre_rec = rec_cache.get(user_uid)
    raw_entries = _read_strict_live_script_entries(
        pre_rec, user_uid=user_uid, user_uid_ref=user_uid_ref
    )
    live_scripts = _resolve_live_rotation_scripts(
        raw_entries, rec_cache, user_uid=user_uid, user_uid_ref=user_uid_ref
    )
    pre_all_refs = frozenset(ls.file_uid for ls in live_scripts)

    plan_items: list[_ReconciledRotationScript] = []
    for desired in desired_scripts:
        intent = desired.intent
        matches = [ls for ls in live_scripts if desired.logical_key in ls.match_keys]
        if len(matches) == 0:
            plan_items.append(_ReconciledRotationScript(action="upload", desired=desired))
            continue
        if len(matches) > 1:
            match_uids = ", ".join(sorted(ls.file_uid for ls in matches))
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: ambiguous duplicate live rotation scripts matching "
                    f"{intent.expected_name!r} on pamUser {user_uid!r}: {match_uids}"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action=(
                    "remove duplicate script entries explicitly via "
                    "'pam rotation script delete --script=<fileRef> -- <user_uid>' before re-applying"
                ),
            )
        live = matches[0]
        try:
            require_owned_script_link(
                params,
                parent_uid=user_uid,
                file_uid=live.file_uid,
            )
        except (OwnershipError, PermissionError) as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: live rotation script {intent.expected_name!r} "
                    f"(fileRef={live.file_uid}) {exc}"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="use a rotation script FileRecord owned by the signed-in Keeper account",
            ) from exc
        try:
            stream_info = _stream_hash_script_file(params, live.file_uid)
        except Exception as exc:  # noqa: BLE001
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: failed to read live rotation script {intent.expected_name!r} "
                    f"(fileRef={live.file_uid}) content for reconciliation: {exc}"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="verify attachment read access for the existing script before retrying",
            ) from exc
        if stream_info is None:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: stream download unavailable for existing rotation script "
                    f"{intent.expected_name!r} (fileRef={live.file_uid}) on pamUser {user_uid!r}; "
                    "refusing to trust FileRecord metadata without streamed byte proof"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action=(
                    "ensure attachment stream readback is available for the existing script "
                    "before retrying"
                ),
            )
        observed_sha, observed_size = stream_info
        if live.meta_digest is not None and live.meta_digest != observed_sha:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: live script {live.file_uid!r} metadata digest conflicts with "
                    "streamed content digest"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the script FileRecord in Keeper before re-applying",
            )
        if live.size is not None and live.size != observed_size:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    f"scripts: live script {live.file_uid!r} metadata size conflicts with "
                    "streamed content size"
                ),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the script FileRecord in Keeper before re-applying",
            )
        raw_live_cmd = live.entry.get("command")
        if raw_live_cmd is None:
            live_cmd = ""
        elif isinstance(raw_live_cmd, str):
            live_cmd = raw_live_cmd
        else:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(f"scripts: live script {live.file_uid!r} has non-string command metadata"),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the script field entry in Keeper before re-applying",
            )
        raw_live_creds = live.entry.get("recordRef")
        if raw_live_creds is None:
            live_creds: frozenset[str] = frozenset()
        elif isinstance(raw_live_creds, (list, tuple)) and all(
            isinstance(r, str) and r for r in raw_live_creds
        ):
            live_creds = frozenset(raw_live_creds)
        else:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(f"scripts: live script {live.file_uid!r} has malformed recordRef metadata"),
                uid_ref=user_uid_ref,
                resource_type="pamUser",
                next_action="inspect the script field entry in Keeper before re-applying",
            )

        diffs: list[str] = []
        if live.effective_name != intent.expected_name or (
            live.raw_name is not None and live.raw_name != intent.expected_name
        ):
            diffs.append("name")
        if observed_size != intent.expected_size:
            diffs.append("size")
        if observed_sha != intent.expected_sha256:
            diffs.append("sha256")
        if live_cmd != (intent.script_command or ""):
            diffs.append("command")
        if live_creds != frozenset(intent.add_credentials):
            diffs.append("recordRef")
        if diffs:
            plan_items.append(
                _ReconciledRotationScript(
                    action="replace",
                    desired=desired,
                    live=live,
                    observed_sha256=observed_sha,
                    observed_size=observed_size,
                    live_command=live_cmd,
                    live_record_refs=tuple(sorted(live_creds)),
                )
            )
            continue
        plan_items.append(
            _ReconciledRotationScript(
                action="noop",
                desired=desired,
                live=live,
                observed_sha256=observed_sha,
                observed_size=observed_size,
                live_command=live_cmd,
                live_record_refs=tuple(sorted(live_creds)),
            )
        )
    return plan_items, pre_all_refs


def _assert_final_script_set(
    params: Any,
    *,
    user_uid: str,
    expected_refs: frozenset[str],
    user_uid_ref: str,
) -> None:
    """Prove post-write ``script`` field matches the exact expected whole set."""
    post_cache = getattr(params, "record_cache", None)
    post_rec = post_cache.get(user_uid) if isinstance(post_cache, Mapping) else None
    post_refs = extract_script_file_refs(post_rec)
    if post_refs != expected_refs:
        missing = sorted(expected_refs - post_refs)
        extra = sorted(post_refs - expected_refs)
        raise UncertainWriteEffectError(
            reason=(
                f"scripts: post-write script set drift on pamUser {user_uid!r} "
                f"(missing={missing}, extra={extra})"
            ),
            uid_ref=user_uid_ref,
            resource_type="pamUser",
            next_action="inspect PAM rotation scripts in Keeper before retrying",
        )


def _has_explicit_password(fields: list[Any]) -> bool:
    """True when any password field already carries a non-empty value."""
    for field in fields:
        if isinstance(field, dict) and field.get("type") == "password" and field.get("value"):
            return True
    return False


def _has_field_generate(fields: list[Any]) -> bool:
    """True when any password field requests field-level ``generate: true``."""
    for field in fields:
        if (
            isinstance(field, Mapping)
            and str(field.get("type") or "").strip().casefold() == "password"
            and bool(field.get("generate"))
        ):
            return True
    return False


def _strip_field_generate(fields: list[Any]) -> list[Any]:
    """Return a copy of *fields* without manifest-only ``generate`` metadata keys."""
    cleaned: list[Any] = []
    for field in fields:
        if isinstance(field, Mapping) and "generate" in field:
            cleaned.append({k: v for k, v in field.items() if k != "generate"})
        else:
            cleaned.append(field)
    return cleaned


_INSTALL_COMMANDER_NEXT_ACTION = (
    "install Commander Python package in the same interpreter as the SDK"
)
_CANONICAL_KEEPER_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _is_canonical_keeper_uid(value: Any) -> bool:
    if not isinstance(value, str) or not _CANONICAL_KEEPER_UID_RE.fullmatch(value):
        return False
    try:
        raw = base64.urlsafe_b64decode((value + "==").encode("ascii"))
    except (ValueError, TypeError):
        return False
    return len(raw) == 16


def _require_canonical_vault_uid(
    uid: Any,
    *,
    label: str,
    uid_ref: str = "",
    resource_type: str | None = None,
) -> str:
    if not _is_canonical_keeper_uid(uid):
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                f"{label} must be a canonical 22-character Keeper UID; "
                "names, paths, and non-canonical identifiers are refused"
            ),
            uid_ref=uid_ref,
            resource_type=resource_type or "",
            next_action="pin an exact 22-character Keeper UID owned by the signed-in account",
        )
    return str(uid)


def _enrich_property_file_live_record(
    record: LiveRecord,
    item: Mapping[str, Any],
) -> LiveRecord:
    """Attach parsed ``property_groups`` and strip raw ``keyValuePairs`` fields."""
    if record.resource_type != PROPERTY_FILE_RECORD_TYPE:
        return record
    payload = dict(record.payload)
    payload["property_groups"] = parse_property_groups_from_record_item(item)
    if "fields" in payload:
        payload["fields"] = strip_key_value_pairs_fields(payload.get("fields"))
    if "custom" in payload:
        payload["custom"] = strip_key_value_pairs_fields(payload.get("custom"))
    return replace(record, payload=payload)


class _VaultRecordsMixin:
    """Record operations and rotation/attachment methods for VaultHandler."""

    _discover: Any
    _ensure_keepercommander_version_for_apply: Any
    _get_folder_uid: Any
    _get_keeper_params: Any
    _get_manifest_source: Any
    _patch_login_record_data: Any
    _rotation_apply_is_enabled: Any
    _run_cmd: Any
    _with_keeper_session_refresh: Any

    def _record_owned_by_user(self, record_uid: str, item: Mapping[str, Any] | None = None) -> bool:
        """True only when Commander reports the logged-in user as the record owner.

        Unknown owners count as not owned, so an unverified record is never adopted.
        When in-process params are unavailable (subprocess/Service Mode), fall back
        strictly to ``user_permissions.owner`` from ``get --format json`` when present.
        """
        try:
            params = self._get_keeper_params()
        except CapabilityError:
            if isinstance(item, Mapping):
                perms = item.get("user_permissions")
                if isinstance(perms, Mapping) and perms.get("owner") is True:
                    return True
            return False
        owners = getattr(params, "record_owner_cache", None)
        if not owners:
            try:
                _gw_sync_vault_session(params)
            except (PermissionError, OwnershipError):
                raise
            except (CapabilityError, AttributeError, TypeError, OSError):
                pass
        return self._vault_record_owner_verified(params, record_uid)

    @staticmethod
    def _vault_record_owner_verified(params: Any, keeper_uid: str) -> bool:
        """Use Commander's server-derived owner flag, never record/custom data.

        Sync-down populates RecordOwner.owner for the signed-in account. Its
        account_uid can default to that account even for non-owned records, so
        account UID equality, edit permission, and markers are not owner proof.
        """
        owners = getattr(params, "record_owner_cache", None)
        owner = owners.get(keeper_uid) if isinstance(owners, Mapping) else None
        return getattr(owner, "owner", None) is True

    def _assert_vault_record_owner(self, params: Any, keeper_uid: str) -> None:
        """Validate the exact native snapshot used by a mutation callback."""
        if not self._vault_record_owner_verified(params, keeper_uid):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason="vault record native ownership is unverified; marker/adopt is not proof",
                next_action="use a record owned by the signed-in Keeper account",
            )

    def _require_vault_record_owner(
        self, keeper_uid: str, *, resource_type: str | None = None
    ) -> None:
        """Refresh native ownership immediately before mutating an existing record."""

        def check() -> None:
            params = self._get_keeper_params()
            keeper_api_module().sync_down(params)
            self._assert_vault_record_owner(params, keeper_uid)

        self._with_keeper_session_refresh(check)
        if resource_type is not None:
            LOGGER.info(
                "vault mutation preflight selected uid=%s type=%s owner=current-account",
                keeper_uid,
                resource_type,
            )

    def _reject_vault_delete_in_service_mode(self) -> None:
        is_service_mode = getattr(self, "_is_service_mode", None)
        if callable(is_service_mode) and bool(is_service_mode()):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason=(
                    "vault delete: vault record deletes require an in-process "
                    "Commander session and are not supported in Service Mode"
                ),
                next_action=(
                    "unset KEEPER_SERVICE_MODE and re-run plan and apply with --provider commander"
                ),
            )

    def vault_delete_record(self, keeper_uid: str, *, expected_revision: int | None = None) -> None:
        """Delete using the same freshly verified native session on every attempt."""
        self._reject_vault_delete_in_service_mode()
        if (
            not isinstance(keeper_uid, str)
            or not keeper_uid.strip()
            or keeper_uid != keeper_uid.strip()
        ):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                reason="vault delete: record UID must be a non-blank exact identifier",
                next_action="re-run plan",
            )
        api = keeper_api_module()
        remove_command = record_remove_command_class()

        def remove_once() -> None:
            params = self._get_keeper_params()
            api.sync_down(params)
            self._assert_vault_record_owner(params, keeper_uid)
            # Refuse Commander's title/path fallback if the exact UID disappeared.
            cache = getattr(params, "record_cache", None)
            if not isinstance(cache, Mapping) or keeper_uid not in cache:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason="vault delete: record UID not found in Commander cache after sync",
                    next_action="confirm the record uid and folder scope, then retry",
                )
            expected = _valid_record_revision(expected_revision)
            if expected is None:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason="vault delete: expected record revision is missing or invalid",
                    next_action="re-run plan",
                )
            live_revision = _cached_record_revision(params, keeper_uid)
            if live_revision is None:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason="vault delete: live record revision is missing or invalid after sync",
                    next_action="re-run plan",
                )
            if live_revision != expected:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"vault delete: record revision changed "
                        f"(expected {expected}, got {live_revision})"
                    ),
                    next_action="re-run plan",
                )
            get_folder_uid = getattr(self, "_get_folder_uid", None)
            folder_uid = get_folder_uid() if callable(get_folder_uid) else None
            scope = startup_scope_from_params(params, startup_folder_uid=folder_uid)
            owner_ok = require_verified_owner_flag(
                getattr(params, "record_owner_cache", None), keeper_uid
            )
            _verified, lease = acquire_write_lease(
                [{"uid": keeper_uid, "title": keeper_uid}],
                id_key=lambda item: str(item["uid"]),
                name_key=lambda item: str(item["title"]),
                action="delete",
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type="record",
                observed_revision=str(live_revision),
                owner_proof=owner_ok,
                target_id=keeper_uid,
                entity_label="vault record",
            )

            def _readback_after_delete(
                _uid: str,
                _out: Any,
                *,
                bypass_cache: bool = True,  # noqa: ARG001
            ) -> Any:
                api.sync_down(params)
                return params

            delete_intent = VaultRecordDeleteIntent(target_uid=keeper_uid)
            delete_authority = IntentAuthorityIssuer.issue_direct_cli(
                delete_intent,
                canonical_bytes=json.dumps(
                    {
                        "action": "record-rm",
                        "target_uid": keeper_uid,
                        "expected_revision": str(live_revision),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
                params=params,
                scope=scope,
                lease=lease,
                observed_revision=str(live_revision),
            )
            try:
                execute_sealed_operation(
                    delete_authority,
                    scope=scope,
                    params=params,
                    lease=lease,
                    readback=_readback_after_delete,
                    command_cls=remove_command,
                    observed_revision=str(live_revision),
                    uid_ref=keeper_uid,
                    resource_type="record",
                )
            finally:
                # Preserve the generic command path's read-cache invalidation,
                # including when a write succeeded but its response was lost.
                _invalidate_sync_down_cache(params)

        self._with_keeper_session_refresh(remove_once)

    def discover_marker_records(self) -> list[LiveRecord]:
        folder_uid = self._get_folder_uid()
        if not folder_uid:
            return []

        def sync_params() -> Any:
            params = self._get_keeper_params()
            keeper_api_module().sync_down(params)
            return params

        params = self._with_keeper_session_refresh(sync_params)
        if folder_uid == "/":
            from keeper_manifest.providers._commander_mixins.adoption import (  # noqa: PLC0415
                root_records,
            )

            return [
                replace(
                    enriched,
                    revision=_cached_record_revision(params, enriched.keeper_uid),
                    payload={
                        **enriched.payload,
                        "_vault_owner_verified": enriched.owned,
                    },
                )
                for row in root_records(params)
                if row.marker
                for enriched in (_enrich_property_file_live_record(row, row.payload),)
            ]
        payload = _gw_list_vault_folder_json(self._run_cmd, folder_uid)
        entries = _load_json(payload, command="ls --format json")
        if not isinstance(entries, list):
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="ls --format json",
                reason="Commander returned non-array JSON from `ls --format json`",
                next_action=(
                    "upgrade Commander to >= 18.0 or verify the vault folder UID is correct"
                ),
            )
        records: list[LiveRecord] = []
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("type") != "record":
                continue
            keeper_uid = entry.get("uid")
            if not keeper_uid:
                continue
            # Capture revision before reading the record body.
            cached_revision = _cached_record_revision(params, str(keeper_uid))
            item_payload = _gw_get_vault_object_json(self._run_cmd, str(keeper_uid))
            item = _load_json(item_payload, command="get --format json")
            if not isinstance(item, dict):
                continue
            record = _record_from_get(item, listing_entry={**entry, "folder_uid": folder_uid})
            if record is not None and record.marker:
                record = _enrich_property_file_live_record(record, item)
                # Overwrite any same-named custom field; this is provider evidence.
                owner_verified = self._vault_record_owner_verified(params, str(keeper_uid))
                records.append(
                    replace(
                        record,
                        owned=owner_verified,
                        revision=cached_revision,
                        payload={
                            **record.payload,
                            "_vault_owner_verified": owner_verified,
                        },
                    )
                )
        return records

    def vault_apply_keeper_fill_create(self, after: dict[str, Any]) -> str:
        """Reject keeper_fill create: no Commander verb writes the keeper_fill record-type yet.

        Keeper Commander 17.2.x exposes ``record-add`` only for typed records; the
        ``keeper_fill`` block has no analogous create verb. The schema-honesty
        slice routes the change here rather than silently dropping it through the
        login-record path. See audit `notes/keeper-manifest-improvement-audit.md` F2;
        schema marker for ``keeper_fill`` flipped to ``scaffold-only`` in the same
        slice. Raise rather than fake support.
        """
        del after  # not used; retained so the signature matches the call site
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                "keeper_fill create has no Commander writer in the pinned upstream "
                "(17.2.x); manifest declares a keeper_fill block but apply cannot "
                "land it without a tenant-side verb."
            ),
            next_action=(
                "remove the keeper_fill block from the manifest, or wait for the "
                "Commander team to publish a typed keeper_fill writer; track via "
                "schema status `scaffold-only`."
            ),
        )

    def vault_apply_keeper_fill_update(self, keeper_uid: str, patch: dict[str, Any]) -> None:
        """Reject keeper_fill update for the same reason as create (see above)."""
        del keeper_uid, patch
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                "keeper_fill update has no Commander writer in the pinned upstream "
                "(17.2.x); apply cannot land manifest drift onto the live keeper_fill "
                "record-type."
            ),
            next_action=(
                "remove the keeper_fill block from the manifest, or wait for upstream "
                "support; schema status is `scaffold-only`."
            ),
        )

    def vault_apply_record_type_reject(self) -> None:
        """Reject record_type create/update: no Commander writer for type definitions."""
        raise CapabilityError.from_command(
            family="keeper-vault.v1",
            reason=(
                "no Commander writer for record_type definitions in the pinned upstream "
                "(17.2.x); plan can surface `record_types[]` but apply cannot land them in-vault."
            ),
            next_action=(
                "treat `record_types` as preview-gated (schema status `preview-gated`); use "
                "plan/mock/discovery only until an upstream record-type apply verb exists."
            ),
            resource_type="record_type",
        )

    def vault_apply_login_body_update(
        self,
        keeper_uid: str,
        patch: dict[str, Any],
        *,
        expected_revision: int | str | None = None,
    ) -> None:
        """Push manifest field drift onto an existing v3 record via RecordEditCommand."""
        if not patch:
            return
        has_raw_kv_patch = has_key_value_pairs_field(patch.get("fields")) or (
            has_key_value_pairs_field(patch.get("custom"))
        )
        if has_raw_kv_patch:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="record-update",
                reason=(
                    "refusing raw keyValuePairs write in patch; "
                    "propertyFile updates must declare property_groups"
                ),
                resource_type=PROPERTY_FILE_RECORD_TYPE,
                next_action="declare property_groups instead of raw keyValuePairs fields",
            )
        is_property_file_patch = "property_groups" in patch
        if is_property_file_patch:
            keeper_uid = _require_canonical_vault_uid(
                keeper_uid,
                label="vault_apply_login_body_update keeper_uid",
                resource_type=PROPERTY_FILE_RECORD_TYPE,
            )
            if expected_revision is None or (
                isinstance(expected_revision, str) and not expected_revision.strip()
            ):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="record-update",
                    reason=(
                        f"propertyFile update requires a non-null expected_revision "
                        f"for {keeper_uid}"
                    ),
                    resource_type=PROPERTY_FILE_RECORD_TYPE,
                    next_action="re-run plan to capture the live record revision before apply",
                )
            if property_groups_contain_redacted_sentinel(patch.get("property_groups")):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="record-update",
                    reason="refusing to apply redacted property_groups sentinel to Vault",
                    resource_type=PROPERTY_FILE_RECORD_TYPE,
                    next_action="hydrate property_groups from the manifest source before applying",
                )
        try:
            # Probe the parent package first: the historical code used
            # ``from keepercommander import api`` whose failure mode keyed
            # off the top-level package import.
            commander_module("keepercommander")
            api = keeper_api_module()
            record_edit_command_cls = record_edit_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="RecordEditCommand",
                exc=exc,
                reason=f"cannot update vault record body: keepercommander unavailable: {exc.reason}",
                next_action=_INSTALL_COMMANDER_NEXT_ACTION,
            ) from exc

        known_secrets: set[str] = extract_structured_secrets(patch)
        if is_property_file_patch:
            known_secrets.update(collect_property_group_secrets(patch.get("property_groups")))

        def run_edit() -> None:
            params = self._get_keeper_params()
            api.sync_down(params)
            self._assert_vault_record_owner(params, keeper_uid)
            cache = getattr(params, "record_cache", None) or {}
            if keeper_uid not in cache:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=f"vault update: record {keeper_uid} not found in Commander cache after sync",
                    next_action="confirm the record uid and folder scope, then retry",
                )
            rec = cache[keeper_uid]
            cached_rev_check = _cached_record_revision(params, keeper_uid)
            raw_rev_check = _valid_record_revision(rec.get("revision"))
            live_rev_check = cached_rev_check if cached_rev_check is not None else raw_rev_check
            if expected_revision is not None and (
                live_rev_check is None or str(live_rev_check) != str(expected_revision)
            ):
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="record-update",
                    reason=(
                        f"vault update revision precondition failed for {keeper_uid}: "
                        f"expected revision {expected_revision!r}, live revision {live_rev_check!r}"
                    ),
                    resource_type=(
                        PROPERTY_FILE_RECORD_TYPE if is_property_file_patch else "record"
                    ),
                    next_action="re-run plan to inspect concurrent edits before retrying apply",
                )
            version = int(rec.get("version") or 0)
            # Commander ``RecordEditCommand`` only accepts ``rv == 3`` for the
            # ``--data`` JSON path we use (see keepercommander ``recordv3.py``).
            if version != 3:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=(
                        f"vault update: record {keeper_uid} must be record version 3 for JSON edit "
                        f"(got version={version})"
                    ),
                    next_action="use v3 typed records in the scoped folder for keeper-vault",
                )
            raw = rec.get("data_unencrypted")
            if raw is None:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="RecordEditCommand",
                    reason=f"vault update: record {keeper_uid} has no decrypted data in cache",
                    next_action="retry after a successful Commander sync_down",
                )
            raw_str = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
            existing = json.loads(raw_str or "{}")
            known_secrets.update(extract_structured_secrets(existing))
            is_property_file_record = (
                is_property_file_patch or existing.get("type") == PROPERTY_FILE_RECORD_TYPE
            )
            if is_property_file_record:
                _require_canonical_vault_uid(
                    keeper_uid,
                    label="vault_apply_login_body_update keeper_uid",
                    resource_type=PROPERTY_FILE_RECORD_TYPE,
                )
                if expected_revision is None or (
                    isinstance(expected_revision, str) and not expected_revision.strip()
                ):
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        command="record-update",
                        reason=(
                            f"propertyFile update requires a non-null expected_revision "
                            f"for {keeper_uid}"
                        ),
                        resource_type=PROPERTY_FILE_RECORD_TYPE,
                        next_action="re-run plan to capture the live record revision before apply",
                    )
            effective_patch = dict(patch)
            merged_property_groups: list[dict[str, Any]] | None = None
            if is_property_file_patch:
                if existing.get("type") != PROPERTY_FILE_RECORD_TYPE:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        command="record-update",
                        reason=(
                            f"property_groups patch requires record type "
                            f"{PROPERTY_FILE_RECORD_TYPE!r}, got {existing.get('type')!r}"
                        ),
                        resource_type=PROPERTY_FILE_RECORD_TYPE,
                        next_action="only declare property_groups on propertyFile records",
                    )
                existing_groups = parse_property_groups_from_record_item(existing)
                known_secrets.update(collect_property_group_secrets(existing_groups))
                raw_desired_groups = effective_patch.pop("property_groups")
                resolved_groups, resolved_secrets = resolve_property_groups_secret_refs(
                    raw_desired_groups
                )
                known_secrets.update(resolved_secrets)
                merged_property_groups = reconcile_property_group_ids(
                    existing_groups,
                    resolved_groups,
                    generate_id=True,
                )
                known_secrets.update(collect_property_group_secrets(merged_property_groups))
            merged = self._patch_login_record_data(existing, effective_patch)
            if merged_property_groups is not None:
                merged.pop("property_groups", None)
                other_fields = strip_key_value_pairs_fields(merged.get("fields"))
                merged["fields"] = [
                    {"type": PROPERTY_FILE_FIELD_TYPE, "value": merged_property_groups},
                    *other_fields,
                ]
                if isinstance(merged.get("custom"), list):
                    merged["custom"] = strip_key_value_pairs_fields(merged.get("custom"))
            known_secrets.update(extract_structured_secrets(merged))
            expected_custom_json: str | None = None
            has_preserved_reserved_markers = False
            if "custom" in patch and isinstance(patch.get("custom"), list):
                from keeper_manifest.core._diff_fields import (  # noqa: PLC0415
                    _vault_keep_live_custom_secrets,
                )
                from keeper_manifest.core.field_names import (  # noqa: PLC0415
                    canonical_collision_key,
                    extract_field_label,
                    has_disallowed_field_label_char,
                )
                from keeper_manifest.core.metadata import (  # noqa: PLC0415
                    is_ownership_marker_label,
                    is_reserved_system_label,
                )

                raw_patch_keys: set[str] = set()
                for idx, entry in enumerate(patch["custom"]):
                    if not isinstance(entry, Mapping):
                        raise ValueError(f"custom patch entry at index {idx} must be a mapping")
                    raw_label = extract_field_label(entry)
                    if raw_label is None:
                        raise ValueError(
                            f"custom patch entry at index {idx} has an empty or invalid label"
                        )
                    if is_reserved_system_label(raw_label):
                        raise ValueError(
                            f"custom patch entry label {raw_label!r} is reserved for internal "
                            "system metadata"
                        )
                    if has_disallowed_field_label_char(raw_label):
                        raise ValueError(
                            f"custom patch entry at index {idx} has an empty or invalid label"
                        )
                    ckey = canonical_collision_key(raw_label)
                    if not ckey or ckey in raw_patch_keys:
                        raise ValueError(
                            f"custom patch entry label {raw_label!r} is invalid or collides "
                            "with another custom field"
                        )
                    raw_patch_keys.add(ckey)

                existing_custom_raw = existing.get("custom")
                existing_custom = (
                    existing_custom_raw if isinstance(existing_custom_raw, list) else []
                )
                expected_patch_custom = _vault_keep_live_custom_secrets(
                    patch["custom"],
                    existing_custom,
                )
                desired_by_key: dict[str, Mapping[str, Any]] = {}
                for idx, entry in enumerate(expected_patch_custom):
                    if not isinstance(entry, Mapping):
                        raise ValueError(f"custom patch entry at index {idx} must be a mapping")
                    raw_label = extract_field_label(entry)
                    ckey = canonical_collision_key(raw_label)
                    if not ckey or ckey in desired_by_key:
                        raise ValueError(
                            f"custom patch entry label {raw_label!r} is invalid or collides "
                            "with another custom field"
                        )
                    desired_by_key[ckey] = entry

                live_reserved: list[dict[str, Any]] = []
                ownership_count = 0
                for entry in existing.get("custom") or []:
                    if not isinstance(entry, dict):
                        continue
                    raw_label = extract_field_label(entry)
                    if is_reserved_system_label(raw_label):
                        if is_ownership_marker_label(raw_label):
                            ownership_count += 1
                            if ownership_count > 1:
                                raise ValueError(
                                    "existing record has duplicate ownership markers; "
                                    "refusing update"
                                )
                        live_reserved.append(entry)

                merged_custom = merged.get("custom")
                if not isinstance(merged_custom, list):
                    raise ValueError("merged record custom fields must be a list")
                merged_by_key: dict[str, dict[str, Any]] = {}
                for entry in merged_custom:
                    if not isinstance(entry, dict):
                        raise ValueError("merged record custom entry must be a mapping")
                    raw_label = extract_field_label(entry)
                    if raw_label is None:
                        continue
                    if is_reserved_system_label(raw_label):
                        continue
                    ckey = canonical_collision_key(raw_label)
                    if ckey:
                        if ckey in merged_by_key:
                            raise ValueError(
                                f"merged custom fields contain duplicate label {raw_label!r}"
                            )
                        merged_by_key[ckey] = entry
                for ckey, desired_entry in desired_by_key.items():
                    if merged_by_key.get(ckey) != dict(desired_entry):
                        raise ValueError(
                            "merged custom fields dropped or altered a declared custom field"
                        )
                merged_reserved = [
                    entry
                    for entry in merged_custom
                    if isinstance(entry, dict)
                    and is_reserved_system_label(extract_field_label(entry))
                ]
                if merged_reserved != live_reserved:
                    raise ValueError(
                        "merged custom fields altered or dropped preserved system markers"
                    )
                has_preserved_reserved_markers = bool(live_reserved)
                # Bind expected_custom_json directly to the validated desired user fields
                # plus untouched live reserved markers (and any unmatched existing user fields).
                unmatched_existing_user = [
                    entry
                    for entry in existing_custom
                    if isinstance(entry, dict)
                    and not is_reserved_system_label(extract_field_label(entry))
                    and canonical_collision_key(extract_field_label(entry)) not in desired_by_key
                ]
                bound_custom = [
                    *unmatched_existing_user,
                    *[dict(entry) for entry in expected_patch_custom],
                    *live_reserved,
                ]
                expected_custom_json = json.dumps(
                    bound_custom, sort_keys=True, separators=(",", ":")
                )
            if merged == existing:
                return
            scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
            cached_rev = _cached_record_revision(params, keeper_uid)
            raw_rev = rec.get("revision") if isinstance(rec, Mapping) else None
            observed_rev = (
                str(cached_rev)
                if cached_rev is not None
                else (
                    str(raw_rev)
                    if raw_rev is not None and str(raw_rev).strip()
                    else "verified-owner-preflight"
                )
            )
            owner_ok = require_verified_owner_flag(
                getattr(params, "record_owner_cache", None), keeper_uid
            )
            _verified, lease = acquire_write_lease(
                [{"uid": keeper_uid, "title": keeper_uid}],
                id_key=lambda item: str(item["uid"]),
                name_key=lambda item: str(item["title"]),
                action="update",
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type="record",
                observed_revision=observed_rev,
                owner_proof=owner_ok,
                target_id=keeper_uid,
                entity_label="vault record",
            )
            merged_bytes = json.dumps(merged, sort_keys=True, separators=(",", ":")).encode("utf-8")
            merged_sha256 = hashlib.sha256(merged_bytes).hexdigest()
            expected_type = merged.get("type") if "type" in merged and merged.get("type") else None
            update_intent = VaultRecordUpdateIntent(
                target_uid=keeper_uid,
                folder_uid=self._get_folder_uid() or "",
                update_mode="edit_command",
                expected_record_type=(str(expected_type) if expected_type is not None else None),
                expected_title=(str(merged["title"]) if "title" in patch else None),
                expected_notes=(
                    str(merged["notes"])
                    if "notes" in patch and merged.get("notes") is not None
                    else None
                ),
                expected_fields_json=(
                    json.dumps(merged.get("fields", []), sort_keys=True, separators=(",", ":"))
                    if "fields" in patch or merged_property_groups is not None
                    else None
                ),
                expected_custom_json=expected_custom_json,
                expected_data_sha256=merged_sha256,
                require_v3=True,
                allow_reserved_custom_markers=has_preserved_reserved_markers,
            )
            update_authority = IntentAuthorityIssuer.issue_direct_cli(
                update_intent,
                canonical_bytes=merged_bytes,
                params=params,
                scope=scope,
                lease=lease,
                observed_revision=observed_rev,
            )

            def _readback_after_edit(
                _uid: str,
                _out: Any,
                *,
                bypass_cache: bool = True,  # noqa: ARG001
            ) -> Any:
                api.sync_down(params)
                return params

            execute_sealed_operation(
                update_authority,
                scope=scope,
                params=params,
                lease=lease,
                readback=_readback_after_edit,
                command_cls=record_edit_command_cls,
                observed_revision=observed_rev,
                uid_ref=keeper_uid,
                resource_type="record",
            )

        try:
            self._with_keeper_session_refresh(run_edit)
        except (CapabilityError, PermissionError, OwnershipError):
            raise
        except Exception as exc:
            clean_msg = redact_command_output(None, str(exc), extra_secrets=known_secrets)
            raise CapabilityError.from_command(
                action="vault_apply_login_body_update",
                command="record-update",
                exc=exc,
                reason=f"vault_apply_login_body_update failed: {type(exc).__name__}: {clean_msg}",
                next_action="inspect Commander stderr/stdout and the manifest patch fields, then retry",
            ) from exc

    def vault_add_login_record(self, after: dict[str, Any]) -> str:
        """Create a vault typed record in the configured shared folder (in-process)."""
        from keeper_manifest.providers._commander_handlers import (
            vault as _vault_mod,
        )

        try:
            record_add_command_cls = _vault_mod.record_add_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                command="RecordAddCommand",
                exc=exc,
                reason=f"cannot create vault record: keepercommander unavailable: {exc.reason}",
                next_action=_INSTALL_COMMANDER_NEXT_ACTION,
            ) from exc

        fields = list(after.get("fields") or [])
        should_generate = (
            bool(after.get("generate")) or _has_field_generate(fields)
        ) and not _has_explicit_password(fields)
        record_type = commander_vault_record_type(after.get("type") or "login")
        known_secrets = extract_structured_secrets(after)
        custom_entries = list(after.get("custom") or [])
        clean_fields = _strip_field_generate(fields)
        if record_type == PROPERTY_FILE_RECORD_TYPE:
            raw_groups = after.get("property_groups")
            if raw_groups is not None:
                if property_groups_contain_redacted_sentinel(raw_groups):
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        command="record-add",
                        reason="refusing to create propertyFile with redacted sentinel value",
                        resource_type=PROPERTY_FILE_RECORD_TYPE,
                        next_action="hydrate property_groups from the manifest source before apply",
                    )
                known_secrets.update(collect_property_group_secrets(raw_groups))
                resolved_groups, resolved_secrets = resolve_property_groups_secret_refs(raw_groups)
                known_secrets.update(resolved_secrets)
                materialized_groups = reconcile_property_group_ids(
                    [], resolved_groups, generate_id=True
                )
            else:
                materialized_groups = reconcile_property_group_ids([], [], generate_id=True)
            known_secrets.update(collect_property_group_secrets(materialized_groups))
            clean_fields = [
                {"type": PROPERTY_FILE_FIELD_TYPE, "value": materialized_groups},
                *strip_key_value_pairs_fields(clean_fields),
            ]
            custom_entries = strip_key_value_pairs_fields(custom_entries)
        record_data: dict[str, Any] = {
            "type": record_type,
            "title": str(after.get("title") or ""),
            "fields": clean_fields,
            "custom": custom_entries,
        }
        notes = after.get("notes")
        if isinstance(notes, str) and notes.strip():
            record_data["notes"] = notes
        known_secrets |= extract_structured_secrets(record_data)

        folder_uid = _require_canonical_vault_uid(
            self._get_folder_uid(),
            label="vault_add_login_record folder_uid",
            resource_type=str(after.get("type") or "login"),
        )

        def _preflight_folder() -> Any:
            from keeper_manifest.providers._commander_cli_helpers import (  # noqa: PLC0415
                _pam_shared_folder_owner_uids,
            )
            from keeper_manifest.providers._commander_handlers._sharing_discover import (  # noqa: PLC0415
                _SharingDiscoverMixin,
            )

            params = self._get_keeper_params()
            api = keeper_api_module()
            api.sync_down(params)
            folders = getattr(params, "folder_cache", None)
            node = folders.get(folder_uid) if isinstance(folders, Mapping) else None
            node_type = getattr(node, "type", None)
            if node_type == "user_folder":
                owned = _SharingDiscoverMixin._sharing_native_folder_owned(
                    params, folder_uid, "sharing_folder", {}
                )
            elif node_type == "shared_folder":
                owner_uids = _pam_shared_folder_owner_uids(params)
                owned = _SharingDiscoverMixin._sharing_native_folder_owned(
                    params, folder_uid, "sharing_shared_folder", owner_uids
                )
            else:
                owned = False
            if not owned:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="record-add",
                    reason=(
                        f"vault_add_login_record target folder {folder_uid!r} is missing from "
                        "folder_cache or native ownership is unverified"
                    ),
                    next_action="pin an owned 22-character user_folder or shared_folder UID",
                )
            return params

        try:
            verified_params = self._with_keeper_session_refresh(_preflight_folder)
            scope = startup_scope_from_params(verified_params, startup_folder_uid=folder_uid)
            uid_ref_label = str(after.get("uid_ref") or record_data["title"] or folder_uid)
            create_lease = acquire_create_lease(
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type=str(record_data["type"]),
                uid_ref=uid_ref_label,
                native_uid=folder_uid,
                owner_proof=True,
            )
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            create_intent = VaultRecordCreateIntent(
                folder_uid=folder_uid,
                record_type=str(record_data["type"]),
                title=str(record_data["title"]),
                fields_json=json.dumps(
                    record_data["fields"], sort_keys=True, separators=(",", ":")
                ),
                custom_json=json.dumps(
                    record_data["custom"], sort_keys=True, separators=(",", ":")
                ),
                notes=record_data.get("notes"),
                generate=should_generate,
                labels=after.get("labels"),
                uid_ref=uid_ref_label,
            )
            create_canonical = json.dumps(
                record_data, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            create_authority = IntentAuthorityIssuer.issue_direct_cli(
                create_intent,
                canonical_bytes=create_canonical,
                params=verified_params,
                scope=scope,
                lease=create_lease,
                observed_revision="create",
            )

            def _readback_after_create(
                _uid: str,
                _out: Any,
                *,
                bypass_cache: bool = True,  # noqa: ARG001
            ) -> Any:
                keeper_api_module().sync_down(verified_params)
                return verified_params

            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                verified = execute_sealed_operation(
                    create_authority,
                    scope=scope,
                    params=verified_params,
                    lease=create_lease,
                    readback=_readback_after_create,
                    command_cls=record_add_command_cls,
                    uid_ref=uid_ref_label,
                    resource_type=str(record_data["type"]),
                )
        except (CapabilityError, PermissionError, OwnershipError):
            raise
        except Exception as exc:
            clean_msg = redact_command_output(None, str(exc), extra_secrets=known_secrets)
            raise CapabilityError.from_command(
                action="vault_add_login_record",
                command="record-add",
                exc=exc,
                reason=f"vault_add_login_record failed: {type(exc).__name__}: {clean_msg}",
                next_action="verify folder permissions and login session, then retry",
            ) from exc

        return str(verified.target_id)

    def apply_rotation_settings(
        self,
        plan: Plan,
        live_records: list[LiveRecord],
        *,
        pre_existing_uids: frozenset[str] = frozenset(),
        created_uids_by_ref: Mapping[str, str] | None = None,
    ) -> list[ApplyOutcome]:
        if not self._rotation_apply_is_enabled():
            return []
        try:
            argvs = build_pam_rotation_edit_argvs(
                self._get_manifest_source(),
                plan=plan,
                live_records=live_records,
                manifest_name=plan.manifest_name,
                pre_existing_uids=pre_existing_uids,
                created_uids_by_ref=created_uids_by_ref,
                require_owned=True,
                only_planned_changes=True,
            )
        except ValueError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                exc=exc,
                reason=f"cannot apply resources[].users[].rotation_settings: {exc}",
                next_action=(
                    "confirm pam project import/extend created the nested pamUser, "
                    "parent resource, admin user, and PAM configuration; then rerun plan/apply"
                ),
            ) from exc

        live_by_uid = {record.keeper_uid: record for record in live_records}
        outcomes: list[ApplyOutcome] = []
        for argv in argvs:
            record_uid = _argv_value(argv, "--record") or ""
            live = live_by_uid.get(record_uid)
            uid_ref = _non_empty_str((live.marker or {}).get("uid_ref")) if live else ""
            checked_uids: set[str] = set()
            for flag, fallback_type in (
                ("--record", "pamUser"),
                ("--resource", "resource"),
                ("--config", "pam_configuration"),
                ("--admin-user", "pamUser"),
            ):
                raw_uid = _argv_value(argv, flag)
                if not raw_uid:
                    continue
                target_uid = _require_canonical_vault_uid(
                    raw_uid,
                    label=f"rotation_settings {flag}",
                    uid_ref=uid_ref or "",
                    resource_type=fallback_type,
                )
                if target_uid in checked_uids:
                    continue
                target_live = live_by_uid.get(target_uid)
                if target_live is None or target_live.owned is not True:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=(
                            f"rotation_settings: {flag} {target_uid!r} native ownership "
                            "is unverified; marker/title is not proof"
                        ),
                        uid_ref=uid_ref or "",
                        resource_type=fallback_type,
                        next_action="use records owned by the signed-in Keeper account",
                    )
                self._require_vault_record_owner(
                    target_uid,
                    resource_type=target_live.resource_type or fallback_type,
                )
                checked_uids.add(target_uid)
            params = self._get_keeper_params()
            scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
            cached_rev = _cached_record_revision(params, record_uid)
            observed_rev = str(cached_rev) if cached_rev is not None else "verified-owner-preflight"
            owner_ok = require_verified_owner_flag(
                getattr(params, "record_owner_cache", None), record_uid
            )
            _verified, lease = acquire_write_lease(
                [{"uid": record_uid, "title": record_uid}],
                id_key=lambda item: str(item["uid"]),
                name_key=lambda item: str(item["title"]),
                action="update",
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type="pamUser",
                observed_revision=observed_rev,
                owner_proof=owner_ok,
                target_id=record_uid,
                entity_label="rotation target",
            )

            rotation_enabled: bool | None = None
            if "--enable" in argv:
                rotation_enabled = True
            elif "--disable" in argv:
                rotation_enabled = False
            rotation_intent = PamRotationEditIntent(
                target_uid=record_uid,
                config_uid=_argv_value(argv, "--config"),
                resource_uid=_argv_value(argv, "--resource"),
                admin_uid=_argv_value(argv, "--admin-user"),
                rotation_profile=_argv_value(argv, "--rotation-profile"),
                schedule_json=_argv_value(argv, "--schedulejson"),
                schedule_cron=_argv_value(argv, "--schedulecron"),
                on_demand="--on-demand" in argv,
                pwd_complexity=_argv_value(argv, "--complexity"),
                enabled=rotation_enabled,
                schedule_only="--schedule-only" in argv,
                force="--force" in argv,
            )
            rotation_canonical = json.dumps(
                {"action": "pam-rotation-edit", "argv": list(argv)},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            rotation_authority = IntentAuthorityIssuer.issue_direct_cli(
                rotation_intent,
                canonical_bytes=rotation_canonical,
                params=params,
                scope=scope,
                lease=lease,
                observed_revision=observed_rev,
            )

            def _load_rotation_acl_edges() -> tuple[dict[str, Any], ...] | None:
                if rotation_intent.rotation_profile is None and rotation_intent.admin_uid is None:
                    return None
                graph_roots: list[str] = []
                for uid_cand in (
                    rotation_intent.config_uid,
                    rotation_intent.resource_uid,
                    record_uid,
                ):
                    if uid_cand and uid_cand not in graph_roots:
                        graph_roots.append(uid_cand)
                try:
                    from keeper_manifest.providers._commander_handlers import (  # noqa: PLC0415
                        pam_core as _pam_core_mod,
                    )

                    get_keeper_tokens = _pam_core_mod.tunnel_get_keeper_tokens()
                    dag_cls = tunnel_dag_class()
                    enc_session, enc_tx_key, tx_key = get_keeper_tokens(params)
                except (
                    CapabilityError,
                    ImportError,
                    AttributeError,
                    KeyError,
                    OSError,
                    RuntimeError,
                    TypeError,
                    ValueError,
                ):
                    return None
                collected: list[dict[str, Any]] = []
                seen: set[tuple[str, str, str]] = set()
                saw_graph = False
                for root_uid in graph_roots:
                    try:
                        tdag = dag_cls(
                            params,
                            enc_session,
                            enc_tx_key,
                            root_uid,
                            transmission_key=tx_key,
                        )
                    except (
                        AttributeError,
                        KeyError,
                        LookupError,
                        OSError,
                        RuntimeError,
                        TypeError,
                        ValueError,
                    ):
                        continue
                    linking_dag = getattr(tdag, "linking_dag", None)
                    if not getattr(linking_dag, "has_graph", False):
                        continue
                    saw_graph = True
                    for vertex in getattr(linking_dag, "vertices", None) or ():
                        tail_uid = getattr(vertex, "uid", None)
                        if not isinstance(tail_uid, str) or not tail_uid:
                            continue
                        for edge in getattr(vertex, "edges", None) or ():
                            if getattr(edge, "active", True) is False:
                                continue
                            edge_type = getattr(edge, "edge_type", None)
                            et_name = getattr(edge_type, "name", None)
                            is_acl = (
                                et_name.casefold() == "acl"
                                if isinstance(et_name, str)
                                else str(edge_type or "").strip().casefold() == "acl"
                            )
                            if not is_acl:
                                continue
                            head_uid = getattr(edge, "head_uid", None)
                            if not isinstance(head_uid, str) or not head_uid:
                                continue
                            try:
                                content = getattr(edge, "content_as_dict", None) or {}
                            except (AttributeError, KeyError, LookupError, TypeError, ValueError):
                                continue
                            if not isinstance(content, Mapping):
                                continue
                            edge_key = (root_uid, tail_uid, head_uid)
                            if edge_key in seen:
                                continue
                            seen.add(edge_key)
                            collected.append(
                                {
                                    "tail": tail_uid,
                                    "head": head_uid,
                                    "edge_type": "acl",
                                    "contents": dict(content),
                                    "active": True,
                                }
                            )
                return tuple(collected) if saw_graph else None

            def _readback_rotation_target(
                _target_id: Any, _write_out: Any, *, bypass_cache: bool = True
            ) -> Any:
                _ = bypass_cache
                api = keeper_api_module()
                if hasattr(api, "sync_down"):
                    api.sync_down(params)
                acl_edges = _load_rotation_acl_edges()
                if acl_edges is None:
                    return params
                return RotationReadbackSnapshot(params=params, acl_edges=acl_edges)

            execute_sealed_operation(
                rotation_authority,
                scope=scope,
                params=params,
                lease=lease,
                readback=_readback_rotation_target,
                run_cmd=self._run_cmd,
                observed_revision=observed_rev,
                uid_ref=uid_ref or "",
                resource_type="pamUser",
            )
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid_ref or "",
                    keeper_uid=record_uid,
                    action="rotation",
                    details={
                        "command": list(
                            lookup_sealed_contract(rotation_intent).build_command(rotation_intent)
                        )
                    },
                )
            )
        return outcomes

    def _resolve_manifest_base_dir(self) -> Path:
        candidates: list[Any] = [
            getattr(self, "_apply_manifest_path", None),
            getattr(getattr(self, "_state_owner", None), "_apply_manifest_path", None),
        ]
        closure = getattr(self._get_manifest_source, "__closure__", None) or ()
        for cell in closure:
            try:
                contents = cell.cell_contents
            except ValueError:
                continue
            cand = getattr(contents, "_apply_manifest_path", None)
            if cand:
                candidates.append(cand)
        try:
            source = self._get_manifest_source()
        except Exception:  # noqa: BLE001
            source = None
        if isinstance(source, Mapping):
            for key in ("_manifest_path", "__manifest_path__"):
                if source.get(key):
                    candidates.append(source.get(key))
        try:
            import click  # noqa: PLC0415

            ctx = click.get_current_context(silent=True)
        except Exception:  # noqa: BLE001
            ctx = None
        if ctx is not None:
            obj = getattr(ctx, "obj", None)
            if isinstance(obj, Mapping):
                for key in ("_merged_manifest_base_path", "_prebuilt_manifest_path"):
                    if obj.get(key):
                        candidates.append(obj.get(key))
            params = getattr(ctx, "params", None)
            if isinstance(params, Mapping):
                for key in ("manifest_path", "manifest"):
                    if params.get(key):
                        candidates.append(params.get(key))
        for raw in candidates:
            if isinstance(raw, (str, os.PathLike)) and str(raw).strip():
                return Path(raw).expanduser().resolve(strict=False).parent
        return Path.cwd()

    def apply_rotation_scripts(
        self,
        live_records: list[LiveRecord],
        *,
        planned_changes: Sequence[Change] | None = None,
    ) -> list[ApplyOutcome]:
        """Apply ``scripts`` (staged file upload) and ``rotation_scripts`` (fail-closed) for pamUsers.

        - When *planned_changes* is provided, execute ONLY actionable planned
          ``pam_rotation_script`` rows and re-verify source SHA-256, byte size,
          target UID, resolved credential UIDs, script command, and
          ``script_archive_record_uid`` BEFORE any write or unlink.
        - When *planned_changes* is ``None``, preserve direct-call compatibility.
        """
        planned_script_rows: dict[str, Change] = {}
        planned_actionable_refs: frozenset[str] = frozenset()
        if planned_changes is not None:
            planned_script_rows, planned_actionable_refs = _index_planned_sidecar_rows(
                planned_changes,
                resource_type="pam_rotation_script",
                family_label="scripts",
            )
            if not planned_actionable_refs:
                return []

        source = self._get_manifest_source()
        outcomes: list[ApplyOutcome] = []
        matched_planned_refs: set[str] = set()
        # Phase 1: upfront full preflight validation across ALL users & scripts
        # before any lease acquisition, upload, archive link, or unlink.
        prepared_users_list: list[_PreparedUserScripts] = []
        for resource in source.get("resources") or []:
            if not isinstance(resource, dict):
                continue
            for user in resource.get("users") or []:
                if not isinstance(user, dict):
                    continue
                if user.get("type") != "pamUser":
                    continue
                file_scripts = user.get("scripts") or []
                legacy_scripts = user.get("rotation_scripts") or []
                if not file_scripts and not legacy_scripts:
                    continue
                user_uid_ref = _non_empty_str(user.get("uid_ref")) or ""
                user_title = _non_empty_str(user.get("title")) or ""
                if planned_changes is not None:
                    user_prefix = f"{user_uid_ref}:"
                    has_actionable_for_user = any(
                        ref.startswith(f"{user_prefix}script:")
                        or ref.startswith(f"{user_prefix}rotation_script:")
                        for ref in planned_actionable_refs
                    )
                    if not has_actionable_for_user:
                        continue
                if user_uid_ref:
                    matches = [
                        r for r in live_records if (r.marker or {}).get("uid_ref") == user_uid_ref
                    ]
                else:
                    matches = [
                        r
                        for r in live_records
                        if r.resource_type == "pamUser"
                        and str((r.marker or {}).get("title") or r.title or "") == user_title
                    ]
                if len(matches) > 1:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=(
                            f"rotation_scripts: ambiguous live pamUser matches for "
                            f"uid_ref={user_uid_ref!r} title={user_title!r}"
                        ),
                        uid_ref=user_uid_ref,
                        resource_type="pamUser",
                        next_action="deduplicate conflicting pamUser records and pin uid_ref",
                    )
                live = matches[0] if len(matches) == 1 else None
                if live is None or not live.keeper_uid:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=(
                            f"rotation_scripts: cannot resolve pamUser '{user_title}' "
                            "to a live Keeper UID - run plan/import first"
                        ),
                        uid_ref=user_uid_ref,
                        resource_type="pamUser",
                        next_action=(
                            "ensure the pamUser exists in the vault before applying "
                            "rotation_scripts"
                        ),
                    )
                if live.owned is not True:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=(
                            f"rotation_scripts: pamUser {live.keeper_uid!r} native ownership "
                            "is unverified; marker/title is not proof"
                        ),
                        uid_ref=user_uid_ref,
                        resource_type="pamUser",
                        next_action="use a pamUser record owned by the signed-in Keeper account",
                    )
                user_uid = _require_canonical_vault_uid(
                    live.keeper_uid,
                    label="rotation_scripts user_uid",
                    uid_ref=user_uid_ref,
                    resource_type="pamUser",
                )
                self._require_vault_record_owner(user_uid, resource_type="pamUser")

                legacy_entries, _legacy_conflicts = _normalize_legacy_rotation_scripts(
                    legacy_scripts,
                    user_uid_ref=user_uid_ref,
                    user_uid=user_uid,
                    user_title=user_title,
                    fail_closed=True,
                    planned_actionable_refs=(
                        planned_actionable_refs if planned_changes is not None else None
                    ),
                )
                prepared_legacy_list: list[tuple[_NormalizedLegacyScriptEntry, Change | None]] = []
                for leg in legacy_entries:
                    legacy_plan_ref = leg.identity.uid_ref
                    legacy_plan_row: Change | None = None
                    if planned_changes is not None:
                        legacy_plan_row = planned_script_rows[legacy_plan_ref]
                        if (
                            legacy_plan_row.keeper_uid is not None
                            and legacy_plan_row.keeper_uid != user_uid
                        ):
                            raise CapabilityError.from_command(
                                family="keeper-vault.v1",
                                reason=(
                                    f"scripts: plan drift on target_uid for {legacy_plan_ref!r} "
                                    f"(planned={legacy_plan_row.keeper_uid!r}, live={user_uid!r})"
                                ),
                                uid_ref=legacy_plan_ref,
                                resource_type="pam_rotation_script",
                                next_action="re-run plan before apply",
                            )
                        matched_planned_refs.add(legacy_plan_ref)
                    self._require_vault_record_owner(leg.script_uid, resource_type="pamScript")
                    prepared_legacy_list.append((leg, legacy_plan_row))

                raw_arch_user = user.get("script_archive_record_uid")
                arch_user = (
                    str(raw_arch_user).strip()
                    if isinstance(raw_arch_user, str) and raw_arch_user.strip()
                    else None
                )
                retention = (
                    "archived_to_private_record" if arch_user else "unlink_sole_link_gc_risk"
                )
                normalized_scripts: tuple[_NormalizedScriptEntry, ...] = ()
                if file_scripts:
                    normalized_scripts, _script_conflicts = _normalize_rotation_scripts(
                        file_scripts,
                        user_uid_ref=user_uid_ref,
                        user_uid=user_uid,
                        user_title=user_title,
                        live_records=live_records,
                        changes_by_ref=None,
                        base_dir=self._resolve_manifest_base_dir(),
                        retention=retention,
                        archive_record_uid=arch_user,
                        fail_closed=True,
                        planned_actionable_refs=(
                            planned_actionable_refs if planned_changes is not None else None
                        ),
                    )
                planned_row_by_key_mut: dict[str, Change] = {}
                if planned_changes is not None:
                    for entry in normalized_scripts:
                        plan_ref = entry.identity.uid_ref
                        planned_row = planned_script_rows.get(plan_ref)
                        if planned_row is None or plan_ref not in planned_actionable_refs:
                            continue
                        p_after = planned_row.after or {}
                        if (
                            planned_row.keeper_uid is not None
                            and planned_row.keeper_uid != user_uid
                        ):
                            raise CapabilityError.from_command(
                                family="keeper-vault.v1",
                                reason=(
                                    f"scripts: plan drift on target_uid for {plan_ref!r} "
                                    f"(planned={planned_row.keeper_uid!r}, live={user_uid!r})"
                                ),
                                uid_ref=plan_ref,
                                resource_type="pam_rotation_script",
                                next_action="re-run plan before apply",
                            )
                        if p_after.get("target_uid") not in (None, "", user_uid):
                            raise CapabilityError.from_command(
                                family="keeper-vault.v1",
                                reason=(
                                    f"scripts: plan drift on after.target_uid for {plan_ref!r} "
                                    f"(planned={p_after.get('target_uid')!r}, live={user_uid!r})"
                                ),
                                uid_ref=plan_ref,
                                resource_type="pam_rotation_script",
                                next_action="re-run plan before apply",
                            )
                        if p_after.get("source_sha256") != entry.file_sha256:
                            raise CapabilityError.from_command(
                                family="keeper-vault.v1",
                                reason=(
                                    f"scripts: plan drift on source_sha256 for {plan_ref!r} "
                                    f"(planned={p_after.get('source_sha256')!r}, "
                                    f"actual={entry.file_sha256!r})"
                                ),
                                uid_ref=plan_ref,
                                resource_type="pam_rotation_script",
                                next_action="re-run plan to bind updated script bytes before apply",
                            )
                        if p_after.get("source_size") != entry.file_size:
                            raise CapabilityError.from_command(
                                family="keeper-vault.v1",
                                reason=(
                                    f"scripts: plan drift on source_size for {plan_ref!r} "
                                    f"(planned={p_after.get('source_size')!r}, "
                                    f"actual={entry.file_size!r})"
                                ),
                                uid_ref=plan_ref,
                                resource_type="pam_rotation_script",
                                next_action="re-run plan to bind updated script bytes before apply",
                            )
                        _verify_planned_credential_uids(
                            plan_ref=plan_ref,
                            planned_after=p_after,
                            raw_cred_refs=entry.additional_credentials_uid_refs,
                            resolved_creds=list(entry.resolved_credential_uids),
                            live_records=live_records,
                            planned_changes=planned_changes,
                        )
                        if arch_user != p_after.get("script_archive_record_uid"):
                            raise CapabilityError.from_command(
                                family="keeper-vault.v1",
                                reason=(
                                    f"scripts: plan drift on script_archive_record_uid for {plan_ref!r} "
                                    f"(planned={p_after.get('script_archive_record_uid')!r}, "
                                    f"actual={arch_user!r})"
                                ),
                                uid_ref=plan_ref,
                                resource_type="pam_rotation_script",
                                next_action="re-run plan before apply",
                            )
                        if entry.script_command != p_after.get("script_command"):
                            raise CapabilityError.from_command(
                                family="keeper-vault.v1",
                                reason=(f"scripts: plan drift on script_command for {plan_ref!r}"),
                                uid_ref=plan_ref,
                                resource_type="pam_rotation_script",
                                next_action="re-run plan before apply",
                            )
                        planned_row_by_key_mut[entry.identity.logical_key] = planned_row
                        matched_planned_refs.add(plan_ref)

                desired_scripts_tuple = tuple(
                    entry.desired_script
                    for entry in normalized_scripts
                    if entry.desired_script is not None
                )
                if prepared_legacy_list or desired_scripts_tuple:
                    prepared_users_list.append(
                        _PreparedUserScripts(
                            user=MappingProxyType(dict(user)),
                            user_uid=user_uid,
                            user_uid_ref=user_uid_ref,
                            prepared_legacy=tuple(prepared_legacy_list),
                            normalized_scripts=normalized_scripts,
                            desired_scripts=desired_scripts_tuple,
                            planned_row_by_key=MappingProxyType(planned_row_by_key_mut),
                        )
                    )

        prepared_users: tuple[_PreparedUserScripts, ...] = tuple(prepared_users_list)

        if planned_changes is not None:
            unmatched = sorted(planned_actionable_refs - matched_planned_refs)
            if unmatched:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"scripts: plan drift — actionable planned rotation script rows "
                        f"not found in manifest source: {unmatched}"
                    ),
                    uid_ref=unmatched[0],
                    resource_type="pam_rotation_script",
                    next_action="re-run plan against the current manifest before apply",
                )

        # Phase 2: execute writes only from the immutable preflighted desired sets.
        for prep in prepared_users:
            user = prep.user
            user_uid = prep.user_uid
            user_uid_ref = prep.user_uid_ref
            prepared_legacy = prep.prepared_legacy
            desired_scripts = prep.desired_scripts
            planned_row_by_key = prep.planned_row_by_key
            for leg_entry, legacy_plan_row in prepared_legacy:
                script_uid = leg_entry.script_uid
                script_intent = PamRotationScriptAddIntent(
                    target_uid=user_uid,
                    script_uid=script_uid,
                )
                assert_effect_projections_satisfiable(
                    lookup_sealed_contract(script_intent), script_intent
                )
                params = self._get_keeper_params()
                scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
                cached_rev = _cached_record_revision(params, user_uid)
                observed_rev = (
                    str(cached_rev) if cached_rev is not None else "verified-owner-preflight"
                )
                owner_ok = require_verified_owner_flag(
                    getattr(params, "record_owner_cache", None), user_uid
                )
                _verified, lease = acquire_write_lease(
                    [{"uid": user_uid, "title": user_uid}],
                    id_key=lambda item: str(item["uid"]),
                    name_key=lambda item: str(item["title"]),
                    action="update",
                    tenant_id=scope.tenant_id,
                    mc_context_id=scope.mc_context_id,
                    resource_type="pamUser",
                    observed_revision=observed_rev,
                    owner_proof=owner_ok,
                    target_id=user_uid,
                    entity_label="pamUser rotation script target",
                )

                script_canonical = json.dumps(
                    {
                        "action": "pam-rotation-script-add",
                        "target_uid": user_uid,
                        "script_uid": script_uid,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                script_authority = IntentAuthorityIssuer.issue_direct_cli(
                    script_intent,
                    canonical_bytes=script_canonical,
                    params=params,
                    scope=scope,
                    lease=lease,
                    observed_revision=observed_rev,
                )

                def _readback_rotation_script_target(
                    _target_id: Any, _write_out: Any, *, bypass_cache: bool = True
                ) -> Any:
                    _ = bypass_cache
                    api = keeper_api_module()
                    if hasattr(api, "sync_down"):
                        api.sync_down(params)
                    return params

                execute_sealed_operation(
                    script_authority,
                    scope=scope,
                    params=params,
                    lease=lease,
                    readback=_readback_rotation_script_target,
                    run_cmd=self._run_cmd,
                    observed_revision=observed_rev,
                    uid_ref=user_uid_ref or "",
                    resource_type="pamUser",
                )
                if legacy_plan_row is not None:
                    outcomes.append(
                        verified_outcome(
                            legacy_plan_row,
                            legacy_plan_row.kind.value,
                            {"script_uid": script_uid},
                            keeper_uid=user_uid,
                        )
                    )
                else:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=user_uid_ref or "",
                            keeper_uid=user_uid,
                            action="rotation_script",
                            details={"script_uid": script_uid},
                        )
                    )
            if not desired_scripts:
                continue
            params = self._get_keeper_params()
            raw_archive_uid = user.get("script_archive_record_uid")
            archive_record_uid: str | None = None
            if raw_archive_uid is not None:
                archive_record_uid = _require_canonical_vault_uid(
                    raw_archive_uid,
                    label="scripts script_archive_record_uid",
                    uid_ref=user_uid_ref or "",
                    resource_type="pamUser",
                )
                if archive_record_uid == user_uid:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=(
                            "scripts: script_archive_record_uid must differ from "
                            f"pamUser UID {user_uid!r}"
                        ),
                        uid_ref=user_uid_ref or "",
                        resource_type="pamUser",
                        next_action=(
                            "set script_archive_record_uid to a separate operator-owned "
                            "private, unshared v3 record UID"
                        ),
                    )
                try:
                    require_owned_record(params, archive_record_uid)
                    require_private_unshared_archive_record(params, archive_record_uid)
                    arch_rec_cache = getattr(params, "record_cache", None)
                    snapshot_archive_record_state(
                        arch_rec_cache.get(archive_record_uid)
                        if isinstance(arch_rec_cache, Mapping)
                        else None
                    )
                except (OwnershipError, PermissionError) as exc:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        reason=(f"scripts: script_archive_record_uid {archive_record_uid!r} {exc}"),
                        uid_ref=user_uid_ref or "",
                        resource_type="pamUser",
                        next_action=(
                            "set script_archive_record_uid to an operator-owned private, "
                            "unshared v3 record UID"
                        ),
                    ) from exc
            reconciled, pre_all_refs = _reconcile_rotation_scripts(
                desired_scripts,
                params,
                user_uid=user_uid,
                user_uid_ref=user_uid_ref or "",
            )
            expected_final_refs = set(pre_all_refs)
            did_upload = False
            for item in reconciled:
                script_upload_intent = item.desired.intent
                script_bytes = item.desired.script_bytes
                expected_name = script_upload_intent.expected_name
                expected_sha = script_upload_intent.expected_sha256
                if item.action == "noop":
                    assert item.live is not None
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=user_uid_ref or "",
                            keeper_uid=user_uid,
                            action="noop",
                            details={
                                "file": expected_name,
                                "sha256": expected_sha,
                                "script_uid": item.live.file_uid,
                                "status": "converged",
                                "reused_existing": True,
                            },
                        )
                    )
                    continue
                scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
                cached_rev = _cached_record_revision(params, user_uid)
                observed_rev = (
                    str(cached_rev) if cached_rev is not None else "verified-owner-preflight"
                )
                owner_ok = require_verified_owner_flag(
                    getattr(params, "record_owner_cache", None), user_uid
                )
                rec_cache_pre = getattr(params, "record_cache", None)
                pre_rec = (
                    rec_cache_pre.get(user_uid) if isinstance(rec_cache_pre, Mapping) else None
                )
                pre_refs = extract_script_file_refs(pre_rec)
                _verified, lease = acquire_write_lease(
                    [{"uid": user_uid, "title": user_uid}],
                    id_key=lambda row: str(row["uid"]),
                    name_key=lambda row: str(row["title"]),
                    action="update",
                    tenant_id=scope.tenant_id,
                    mc_context_id=scope.mc_context_id,
                    resource_type="pamUser",
                    observed_revision=observed_rev,
                    owner_proof=owner_ok,
                    target_id=user_uid,
                    entity_label="pamUser rotation script target",
                )
                upload_authority = IntentAuthorityIssuer.issue_direct_cli(
                    script_upload_intent,
                    canonical_bytes=script_bytes,
                    params=params,
                    scope=scope,
                    lease=lease,
                    observed_revision=observed_rev,
                )

                def _readback_script_upload_target(
                    target_id: Any,
                    _write_out: Any,
                    *,
                    bypass_cache: bool = True,
                    _pre: frozenset[str] = pre_refs,
                ) -> ScriptUploadReadbackSnapshot:
                    _ = bypass_cache
                    api = keeper_api_module()
                    if hasattr(api, "sync_down"):
                        api.sync_down(params)
                    post_cache = getattr(params, "record_cache", None)
                    post_rec = (
                        post_cache.get(str(target_id)) if isinstance(post_cache, Mapping) else None
                    )
                    post_refs = extract_script_file_refs(post_rec)
                    new_refs = post_refs - _pre
                    if len(new_refs) != 1:
                        return ScriptUploadReadbackSnapshot(
                            params=params,
                            pre_script_refs=_pre,
                        )
                    new_uid = next(iter(new_refs))
                    try:
                        stream_info = _stream_hash_script_file(
                            params,
                            new_uid,
                            retry_delays=_SCRIPT_DOWNLOAD_RETRY_DELAYS,
                        )
                    except Exception as exc:  # noqa: BLE001
                        raise UncertainWriteEffectError(
                            reason=(
                                f"pam-rotation-script-add: stream readback failed for "
                                f"fileRef={new_uid!r} on pamUser {target_id!r} after "
                                f"upload: {exc}"
                            ),
                            uid_ref=user_uid_ref or "",
                            resource_type="pamUser",
                            next_action=(
                                f"inspect newly uploaded script fileRef={new_uid} on "
                                f"pamUser {target_id!r} in Keeper before retrying"
                            ),
                        ) from exc
                    if stream_info is not None:
                        stream_sha, stream_size = stream_info
                        return ScriptUploadReadbackSnapshot(
                            params=params,
                            pre_script_refs=_pre,
                            verified_sha256=stream_sha,
                            verified_file_uid=new_uid,
                            verified_size=stream_size,
                        )
                    return ScriptUploadReadbackSnapshot(
                        params=params,
                        pre_script_refs=_pre,
                        verified_file_uid=new_uid,
                    )

                verified = execute_sealed_operation(
                    upload_authority,
                    scope=scope,
                    params=params,
                    lease=lease,
                    readback=_readback_script_upload_target,
                    run_cmd=self._run_cmd,
                    observed_revision=observed_rev,
                    uid_ref=user_uid_ref or "",
                    resource_type="pamUser",
                )
                did_upload = True
                new_file_uid = (
                    verified.readback.verified_file_uid
                    if isinstance(verified.readback, ScriptUploadReadbackSnapshot)
                    else None
                )
                if new_file_uid:
                    expected_final_refs.add(new_file_uid)
                details: dict[str, Any] = {
                    "file": expected_name,
                    "sha256": expected_sha,
                }
                if new_file_uid:
                    details["script_uid"] = new_file_uid
                if item.action == "replace":
                    assert item.live is not None
                    old_file_uid = item.live.file_uid
                    old_title = item.live.raw_title or item.live.effective_name
                    if not new_file_uid or new_file_uid == old_file_uid:
                        raise UncertainWriteEffectError(
                            reason=(
                                f"scripts: replacement upload for {expected_name!r} on "
                                f"pamUser {user_uid!r} did not yield a distinct new fileRef "
                                f"(old={old_file_uid!r}, new={new_file_uid!r})"
                            ),
                            uid_ref=user_uid_ref or "",
                            resource_type="pamUser",
                            next_action=(f"inspect pamUser {user_uid!r} in Keeper before retrying"),
                        )
                    prior_archive_refs: frozenset[str] = frozenset()
                    prior_archive_hash: str | None = None
                    old_stream_sha: str | None = None
                    if archive_record_uid is not None:
                        try:
                            require_owned_record(params, archive_record_uid)
                            require_private_unshared_archive_record(params, archive_record_uid)
                            old_stream_info = _stream_hash_script_file(params, old_file_uid)
                            if old_stream_info is None:
                                raise CapabilityError.from_command(
                                    family="keeper-vault.v1",
                                    reason=(
                                        f"scripts: stream download unavailable for old script "
                                        f"{old_file_uid!r} prior to archive link"
                                    ),
                                    uid_ref=user_uid_ref or "",
                                    resource_type="archive_record",
                                    next_action=("verify attachment read access before retrying"),
                                )
                            old_stream_sha, _old_stream_size = old_stream_info
                            arch_cache_pre = getattr(params, "record_cache", None)
                            arch_rec_pre = (
                                arch_cache_pre.get(archive_record_uid)
                                if isinstance(arch_cache_pre, Mapping)
                                else None
                            )
                            prior_archive_refs, prior_archive_hash = snapshot_archive_record_state(
                                arch_rec_pre
                            )
                            archive_intent = PamRotationScriptArchiveLinkIntent(
                                target_uid=archive_record_uid,
                                parent_user_uid=user_uid,
                                script_file_ref=old_file_uid,
                                prior_file_refs=tuple(sorted(prior_archive_refs)),
                                prior_non_fileref_sha256=prior_archive_hash,
                                expected_script_sha256=old_stream_sha,
                            )
                            arch_scope = startup_scope_from_params(
                                params, startup_folder_uid=self._get_folder_uid()
                            )
                            arch_cached_rev = _cached_record_revision(params, archive_record_uid)
                            arch_observed_rev = (
                                str(arch_cached_rev)
                                if arch_cached_rev is not None
                                else "verified-owner-preflight"
                            )
                            arch_owner_ok = require_verified_owner_flag(
                                getattr(params, "record_owner_cache", None),
                                archive_record_uid,
                            )
                            _arch_verified, arch_lease = acquire_write_lease(
                                [{"uid": archive_record_uid, "title": archive_record_uid}],
                                id_key=lambda row: str(row["uid"]),
                                name_key=lambda row: str(row["title"]),
                                action="update",
                                tenant_id=arch_scope.tenant_id,
                                mc_context_id=arch_scope.mc_context_id,
                                resource_type="archive_record",
                                observed_revision=arch_observed_rev,
                                owner_proof=arch_owner_ok,
                                target_id=archive_record_uid,
                                entity_label="rotation script archive record",
                            )
                            archive_canonical = json.dumps(
                                {
                                    "action": "pam-rotation-script-archive-link",
                                    "target_uid": archive_record_uid,
                                    "parent_user_uid": user_uid,
                                    "script_file_ref": old_file_uid,
                                    "prior_file_refs": list(archive_intent.prior_file_refs),
                                    "prior_non_fileref_sha256": prior_archive_hash,
                                    "expected_script_sha256": old_stream_sha,
                                },
                                sort_keys=True,
                                separators=(",", ":"),
                            ).encode("utf-8")
                            archive_authority = IntentAuthorityIssuer.issue_direct_cli(
                                archive_intent,
                                canonical_bytes=archive_canonical,
                                params=params,
                                scope=arch_scope,
                                lease=arch_lease,
                                observed_revision=arch_observed_rev,
                            )

                            def _readback_archive_link_target(
                                _target_id: Any,
                                _write_out: Any,
                                *,
                                bypass_cache: bool = True,
                                _old_uid: str = old_file_uid,
                            ) -> ArchiveLinkReadbackSnapshot:
                                _ = bypass_cache
                                api = keeper_api_module()
                                if hasattr(api, "sync_down"):
                                    api.sync_down(params)
                                stream_after = _stream_hash_script_file(
                                    params,
                                    _old_uid,
                                    retry_delays=_SCRIPT_DOWNLOAD_RETRY_DELAYS,
                                )
                                return ArchiveLinkReadbackSnapshot(
                                    params=params,
                                    verified_script_sha256=(
                                        stream_after[0] if stream_after is not None else None
                                    ),
                                )

                            execute_sealed_operation(
                                archive_authority,
                                scope=arch_scope,
                                params=params,
                                lease=arch_lease,
                                readback=_readback_archive_link_target,
                                observed_revision=arch_observed_rev,
                                uid_ref=user_uid_ref or "",
                                resource_type="archive_record",
                            )
                        except UncertainWriteEffectError:
                            raise
                        except Exception as exc:  # noqa: BLE001
                            raise UncertainWriteEffectError(
                                reason=(
                                    f"scripts: replacement uploaded new fileRef={new_file_uid!r} "
                                    f"for {expected_name!r} on pamUser {user_uid!r}, but "
                                    f"archiving old fileRef={old_file_uid!r} to "
                                    f"{archive_record_uid!r} failed before unlink: {exc}"
                                ),
                                uid_ref=user_uid_ref or "",
                                resource_type="archive_record",
                                next_action=(
                                    f"inspect archive record {archive_record_uid!r} and "
                                    f"pamUser {user_uid!r} in Keeper before retrying"
                                ),
                            ) from exc
                    delete_intent = PamRotationScriptDeleteIntent(
                        target_uid=user_uid,
                        script_file_ref=old_file_uid,
                    )
                    try:
                        del_scope = startup_scope_from_params(
                            params, startup_folder_uid=self._get_folder_uid()
                        )
                        del_cached_rev = _cached_record_revision(params, user_uid)
                        del_observed_rev = (
                            str(del_cached_rev)
                            if del_cached_rev is not None
                            else "verified-owner-preflight"
                        )
                        del_owner_ok = require_verified_owner_flag(
                            getattr(params, "record_owner_cache", None), user_uid
                        )
                        _del_verified, del_lease = acquire_write_lease(
                            [{"uid": user_uid, "title": user_uid}],
                            id_key=lambda row: str(row["uid"]),
                            name_key=lambda row: str(row["title"]),
                            action="update",
                            tenant_id=del_scope.tenant_id,
                            mc_context_id=del_scope.mc_context_id,
                            resource_type="pamUser",
                            observed_revision=del_observed_rev,
                            owner_proof=del_owner_ok,
                            target_id=user_uid,
                            entity_label="pamUser rotation script target",
                        )
                        delete_canonical = json.dumps(
                            {
                                "action": "pam-rotation-script-delete",
                                "target_uid": user_uid,
                                "script_file_ref": old_file_uid,
                            },
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8")
                        delete_authority = IntentAuthorityIssuer.issue_direct_cli(
                            delete_intent,
                            canonical_bytes=delete_canonical,
                            params=params,
                            scope=del_scope,
                            lease=del_lease,
                            observed_revision=del_observed_rev,
                        )

                        def _readback_script_delete_target(
                            _target_id: Any, _write_out: Any, *, bypass_cache: bool = True
                        ) -> Any:
                            _ = bypass_cache
                            api = keeper_api_module()
                            if hasattr(api, "sync_down"):
                                api.sync_down(params)
                            return params

                        execute_sealed_operation(
                            delete_authority,
                            scope=del_scope,
                            params=params,
                            lease=del_lease,
                            readback=_readback_script_delete_target,
                            run_cmd=self._run_cmd,
                            observed_revision=del_observed_rev,
                            uid_ref=user_uid_ref or "",
                            resource_type="pamUser",
                        )
                    except Exception as exc:  # noqa: BLE001
                        raise UncertainWriteEffectError(
                            reason=(
                                f"scripts: replacement uploaded new fileRef={new_file_uid!r} "
                                f"for {expected_name!r} on pamUser {user_uid!r}, but unlinking "
                                f"old fileRef={old_file_uid!r} failed or could not be "
                                f"verified: {exc}"
                            ),
                            uid_ref=user_uid_ref or "",
                            resource_type="pamUser",
                            next_action=(
                                f"inspect pamUser {user_uid!r} in Keeper "
                                f"(both new={new_file_uid} and old={old_file_uid} may be "
                                f"attached); unlink old explicitly via "
                                f"'pam rotation script delete --script={old_file_uid} "
                                f"-- {user_uid}' before retrying"
                            ),
                        ) from exc
                    post_cache_after_del = getattr(params, "record_cache", None)
                    post_user_rec = (
                        post_cache_after_del.get(user_uid)
                        if isinstance(post_cache_after_del, Mapping)
                        else None
                    )
                    if not isinstance(post_cache_after_del, Mapping) or not isinstance(
                        post_user_rec, Mapping
                    ):
                        raise UncertainWriteEffectError(
                            reason=(
                                f"scripts: replacement uploaded new fileRef={new_file_uid!r} "
                                f"for {expected_name!r} on pamUser {user_uid!r}, but fresh "
                                "record_cache omitted the pamUser after unlink"
                            ),
                            uid_ref=user_uid_ref or "",
                            resource_type="pamUser",
                            next_action=(
                                f"inspect both new={new_file_uid} and old={old_file_uid} "
                                f"on pamUser {user_uid!r} in Keeper before retrying"
                            ),
                        )
                    post_refs_after_del = extract_script_file_refs(post_user_rec)
                    if (
                        new_file_uid not in post_refs_after_del
                        or old_file_uid in post_refs_after_del
                    ):
                        raise UncertainWriteEffectError(
                            reason=(
                                f"scripts: replacement script set drift after unlink on "
                                f"pamUser {user_uid!r} "
                                f"(new_present={new_file_uid in post_refs_after_del}, "
                                f"old_present={old_file_uid in post_refs_after_del})"
                            ),
                            uid_ref=user_uid_ref or "",
                            resource_type="pamUser",
                            next_action=(
                                f"inspect both new={new_file_uid} and old={old_file_uid} "
                                f"on pamUser {user_uid!r} in Keeper before retrying"
                            ),
                        )
                    expected_final_refs.discard(old_file_uid)
                    if archive_record_uid is not None:
                        try:
                            require_private_unshared_archive_record(params, archive_record_uid)
                            post_arch_refs, post_arch_hash = snapshot_archive_record_state(
                                post_cache_after_del.get(archive_record_uid)
                            )
                        except Exception as exc:  # noqa: BLE001
                            raise UncertainWriteEffectError(
                                reason=(
                                    f"scripts: post-unlink archive record verification failed "
                                    f"for {archive_record_uid!r}: {exc}"
                                ),
                                uid_ref=user_uid_ref or "",
                                resource_type="archive_record",
                                next_action=(
                                    f"inspect archive record {archive_record_uid!r} and "
                                    f"old script {old_file_uid!r} in Keeper"
                                ),
                            ) from exc
                        expected_arch_refs = prior_archive_refs | {old_file_uid}
                        if (
                            old_file_uid not in post_arch_refs
                            or post_arch_refs != expected_arch_refs
                            or post_arch_hash != prior_archive_hash
                        ):
                            raise UncertainWriteEffectError(
                                reason=(
                                    f"scripts: archive record {archive_record_uid!r} drifted "
                                    f"after unlinking old script {old_file_uid!r} from "
                                    f"pamUser {user_uid!r}"
                                ),
                                uid_ref=user_uid_ref or "",
                                resource_type="archive_record",
                                next_action=(
                                    f"inspect archive record {archive_record_uid!r} in Keeper "
                                    "before retrying"
                                ),
                            )
                        if not isinstance(post_cache_after_del.get(old_file_uid), Mapping):
                            raise UncertainWriteEffectError(
                                reason=(
                                    f"scripts: archived script FileRecord {old_file_uid!r} "
                                    f"is missing from fresh record_cache after unlink despite "
                                    f"archive link on {archive_record_uid!r}"
                                ),
                                uid_ref=user_uid_ref or "",
                                resource_type="archive_record",
                                next_action=(
                                    f"inspect archive record {archive_record_uid!r} and "
                                    f"FileRecord {old_file_uid!r} in Keeper"
                                ),
                            )
                        try:
                            post_old_stream = _stream_hash_script_file(params, old_file_uid)
                        except Exception as exc:  # noqa: BLE001
                            raise UncertainWriteEffectError(
                                reason=(
                                    f"scripts: post-unlink stream verification failed for "
                                    f"archived script {old_file_uid!r}: {exc}"
                                ),
                                uid_ref=user_uid_ref or "",
                                resource_type="archive_record",
                                next_action=(f"inspect FileRecord {old_file_uid!r} in Keeper"),
                            ) from exc
                        if post_old_stream is None or post_old_stream[0] != old_stream_sha:
                            raise UncertainWriteEffectError(
                                reason=(
                                    f"scripts: archived script {old_file_uid!r} post-unlink "
                                    "stream SHA-256 verification failed"
                                ),
                                uid_ref=user_uid_ref or "",
                                resource_type="archive_record",
                                next_action=(f"inspect FileRecord {old_file_uid!r} in Keeper"),
                            )
                        archived_entry = {
                            "uid": old_file_uid,
                            "title": old_title,
                            "archive_record_uid": archive_record_uid,
                            "retention": "archived_to_private_record",
                        }
                        details["archived_files"] = [dict(archived_entry)]
                        details["unlinked_retained_files"] = [dict(archived_entry)]
                        details["orphaned_files"] = []
                        details["server_removed_files"] = []
                        details["notifications"] = []
                        details["unlinked_files"] = [dict(archived_entry)]
                    elif isinstance(post_cache_after_del.get(old_file_uid), Mapping):
                        retained_entry = {
                            "uid": old_file_uid,
                            "title": old_title,
                            "retention": "retained_by_server",
                        }
                        details["orphaned_files"] = [
                            {
                                **retained_entry,
                                "note": (
                                    "unlinked from this pamUser; may still be referenced "
                                    "elsewhere; not deleted by apply"
                                ),
                            }
                        ]
                        details["unlinked_retained_files"] = [dict(retained_entry)]
                        details["server_removed_files"] = []
                        details["unlinked_files"] = [dict(retained_entry)]
                        details["notifications"] = []
                    else:
                        removed_note = _SOLE_LINK_GC_NOTICE_TEMPLATE.format(
                            title=old_title,
                            uid=old_file_uid,
                        )
                        removed_entry = {
                            "uid": old_file_uid,
                            "title": old_title,
                            "retention": "removed_by_server",
                            "note": removed_note,
                        }
                        LOGGER.warning("%s", removed_note)
                        details["orphaned_files"] = []
                        details["unlinked_retained_files"] = []
                        details["server_removed_files"] = [dict(removed_entry)]
                        details["unlinked_files"] = [dict(removed_entry)]
                        details["notifications"] = [removed_note]
                planned_item_row = planned_row_by_key.get(item.desired.logical_key)
                if planned_item_row is not None:
                    outcomes.append(
                        verified_outcome(
                            planned_item_row,
                            planned_item_row.kind.value,
                            details,
                            keeper_uid=user_uid,
                        )
                    )
                else:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=user_uid_ref or "",
                            keeper_uid=user_uid,
                            action="rotation_script",
                            details=details,
                        )
                    )
            if did_upload:
                _assert_final_script_set(
                    params,
                    user_uid=user_uid,
                    expected_refs=frozenset(expected_final_refs),
                    user_uid_ref=user_uid_ref or "",
                )
        return outcomes

    def apply_resource_attachments(
        self,
        _live_records: list[LiveRecord],
        *,
        planned_changes: Sequence[Change] | None = None,
    ) -> list[ApplyOutcome]:
        """Upload ``resources[].attachments`` paths via Commander ``upload-attachment``.

        When *planned_changes* is provided, execute ONLY actionable planned
        ``pam_resource_attachment`` rows and re-verify source SHA-256, byte size,
        and target UID BEFORE any write.
        """
        planned_att_rows: dict[str, Change] = {}
        planned_actionable_refs: frozenset[str] = frozenset()
        if planned_changes is not None:
            planned_att_rows, planned_actionable_refs = _index_planned_sidecar_rows(
                planned_changes,
                resource_type="pam_resource_attachment",
                family_label="attachments",
            )
            if not planned_actionable_refs:
                return []

        source = self._get_manifest_source()
        if not any(
            isinstance(r, dict)
            and r.get("type") in _RESOURCE_ATTACHMENT_RESOURCE_TYPES
            and (r.get("attachments") or [])
            for r in (source.get("resources") or [])
        ):
            if planned_actionable_refs:
                unmatched = sorted(planned_actionable_refs)
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"attachments: plan drift — actionable planned attachment rows "
                        f"missing from manifest source: {unmatched}"
                    ),
                    uid_ref=unmatched[0],
                    resource_type="pam_resource_attachment",
                    next_action="re-run plan against the current manifest before apply",
                )
            return []

        try:
            live_records = self._discover()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-vault.v1",
                exc=exc,
                reason=f"attachments: discover() refresh failed: {exc.reason}",
                next_action=exc.next_action,
                context={**exc.context},
            ) from exc

        outcomes: list[ApplyOutcome] = []
        matched_planned_refs: set[str] = set()
        # Phase 1: upfront full preflight validation across ALL resources & attachments
        # before any lease acquisition or upload.
        prepared_attachments_list: list[_PreparedAttachment] = []
        for resource in source.get("resources") or []:
            if not isinstance(resource, dict):
                continue
            rtype = resource.get("type")
            if rtype not in _RESOURCE_ATTACHMENT_RESOURCE_TYPES:
                continue
            paths = resource.get("attachments") or []
            if not paths:
                continue
            uid_ref = _non_empty_str(resource.get("uid_ref")) or ""
            title_res = str(resource.get("title") or "").strip()
            if planned_changes is not None:
                res_prefix = f"{uid_ref}:attachment:"
                if not any(ref.startswith(res_prefix) for ref in planned_actionable_refs):
                    continue
            if uid_ref:
                matches = [
                    r
                    for r in live_records
                    if _non_empty_str((r.marker or {}).get("uid_ref")) == uid_ref
                ]
            elif isinstance(rtype, str) and title_res:
                matches = [
                    r
                    for r in live_records
                    if (r.resource_type or "") == rtype and str(r.title or "").strip() == title_res
                ]
            else:
                matches = []
            if len(matches) > 1:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"attachments: ambiguous live {rtype!r} matches for "
                        f"uid_ref={uid_ref!r} title={title_res!r}"
                    ),
                    uid_ref=uid_ref,
                    resource_type=str(rtype),
                    next_action="deduplicate conflicting records and pin uid_ref",
                )
            live = matches[0] if len(matches) == 1 else None
            if live is None or not live.keeper_uid:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"attachments: cannot resolve {rtype!r} uid_ref={uid_ref!r} "
                        f"title={title_res!r} to a live Keeper UID - run plan/import first"
                    ),
                    uid_ref=uid_ref,
                    resource_type=str(rtype),
                    next_action=(
                        "ensure the resource exists in the vault before uploading attachments"
                    ),
                )
            if live.owned is not True:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"attachments: record {live.keeper_uid!r} native ownership is unverified; "
                        "marker/title is not proof"
                    ),
                    uid_ref=uid_ref,
                    resource_type=str(rtype),
                    next_action="upload attachments only to records owned by the signed-in account",
                )
            keeper_uid = _require_canonical_vault_uid(
                live.keeper_uid,
                label="attachments keeper_uid",
                uid_ref=uid_ref,
                resource_type=str(rtype),
            )
            self._require_vault_record_owner(keeper_uid, resource_type=str(rtype))
            normalized_attachments, _att_conflicts = _normalize_resource_attachments(
                paths,
                uid_ref=uid_ref,
                res_uid=keeper_uid,
                title_res=title_res,
                rtype=str(rtype),
                base_dir=self._resolve_manifest_base_dir(),
                fail_closed=True,
                planned_actionable_refs=(
                    planned_actionable_refs if planned_changes is not None else None
                ),
            )
            for att_entry in normalized_attachments:
                planned_att_row: Change | None = None
                if planned_changes is not None:
                    plan_ref = att_entry.identity.uid_ref
                    planned_att_row = planned_att_rows.get(plan_ref)
                    if planned_att_row is None or plan_ref not in planned_actionable_refs:
                        continue
                    p_after = planned_att_row.after or {}
                    if (
                        planned_att_row.keeper_uid is not None
                        and planned_att_row.keeper_uid != keeper_uid
                    ):
                        raise CapabilityError.from_command(
                            family="keeper-vault.v1",
                            reason=(
                                f"attachments: plan drift on target_uid for {plan_ref!r} "
                                f"(planned={planned_att_row.keeper_uid!r}, live={keeper_uid!r})"
                            ),
                            uid_ref=plan_ref,
                            resource_type="pam_resource_attachment",
                            next_action="re-run plan before apply",
                        )
                    if p_after.get("target_uid") not in (None, "", keeper_uid):
                        raise CapabilityError.from_command(
                            family="keeper-vault.v1",
                            reason=(
                                f"attachments: plan drift on after.target_uid for {plan_ref!r} "
                                f"(planned={p_after.get('target_uid')!r}, live={keeper_uid!r})"
                            ),
                            uid_ref=plan_ref,
                            resource_type="pam_resource_attachment",
                            next_action="re-run plan before apply",
                        )
                    if p_after.get("source_sha256") != att_entry.file_sha256:
                        raise CapabilityError.from_command(
                            family="keeper-vault.v1",
                            reason=(
                                f"attachments: plan drift on source_sha256 for {plan_ref!r} "
                                f"(planned={p_after.get('source_sha256')!r}, "
                                f"actual={att_entry.file_sha256!r})"
                            ),
                            uid_ref=plan_ref,
                            resource_type="pam_resource_attachment",
                            next_action="re-run plan to bind updated attachment bytes before apply",
                        )
                    if p_after.get("source_size") != att_entry.file_size:
                        raise CapabilityError.from_command(
                            family="keeper-vault.v1",
                            reason=(
                                f"attachments: plan drift on source_size for {plan_ref!r} "
                                f"(planned={p_after.get('source_size')!r}, "
                                f"actual={att_entry.file_size!r})"
                            ),
                            uid_ref=plan_ref,
                            resource_type="pam_resource_attachment",
                            next_action="re-run plan to bind updated attachment bytes before apply",
                        )
                    matched_planned_refs.add(plan_ref)
                prepared_attachments_list.append(
                    _PreparedAttachment(
                        entry=att_entry,
                        rtype=str(rtype),
                        keeper_uid=keeper_uid,
                        planned_att_row=planned_att_row,
                    )
                )

        prepared_attachments: tuple[_PreparedAttachment, ...] = tuple(prepared_attachments_list)

        if planned_changes is not None:
            unmatched = sorted(planned_actionable_refs - matched_planned_refs)
            if unmatched:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    reason=(
                        f"attachments: plan drift — actionable planned attachment rows "
                        f"not found in manifest source: {unmatched}"
                    ),
                    uid_ref=unmatched[0],
                    resource_type="pam_resource_attachment",
                    next_action="re-run plan against the current manifest before apply",
                )

        # Phase 2: execute writes only from the immutable preflighted desired set.
        for att_prep in prepared_attachments:
            att_entry = att_prep.entry
            uid_ref = att_entry.target_uid_ref
            rtype = att_prep.rtype
            keeper_uid = att_prep.keeper_uid
            file_path = att_entry.file_path
            expected_name = att_entry.expected_name
            att_bytes = att_entry.att_bytes
            att_size = att_entry.file_size
            expected_sha = att_entry.file_sha256
            planned_att_row = att_prep.planned_att_row
            argv = ["upload-attachment", keeper_uid, "--file", file_path]
            params = self._get_keeper_params()
            scope = startup_scope_from_params(params, startup_folder_uid=self._get_folder_uid())
            cached_rev = _cached_record_revision(params, keeper_uid)
            observed_rev = str(cached_rev) if cached_rev is not None else "verified-owner-preflight"
            owner_ok = require_verified_owner_flag(
                getattr(params, "record_owner_cache", None), keeper_uid
            )
            _verified, lease = acquire_write_lease(
                [{"uid": keeper_uid, "title": keeper_uid}],
                id_key=lambda item: str(item["uid"]),
                name_key=lambda item: str(item["title"]),
                action="update",
                tenant_id=scope.tenant_id,
                mc_context_id=scope.mc_context_id,
                resource_type=str(rtype),
                observed_revision=observed_rev,
                owner_proof=owner_ok,
                target_id=keeper_uid,
                entity_label="vault attachment target",
            )

            att_intent = AttachmentUploadIntent(
                target_uid=keeper_uid,
                expected_name=expected_name,
                expected_size=att_size,
                expected_sha256=expected_sha,
            )
            att_authority = IntentAuthorityIssuer.issue_direct_cli(
                att_intent,
                canonical_bytes=att_bytes,
                params=params,
                scope=scope,
                lease=lease,
                observed_revision=observed_rev,
            )

            def _readback_attachment_target(
                target_id: Any,
                _write_out: Any,
                *,
                bypass_cache: bool = True,
                _name: str = expected_name,
            ) -> Any:
                _ = bypass_cache
                api = keeper_api_module()
                if hasattr(api, "sync_down"):
                    api.sync_down(params)
                stream_info = _stream_hash_attachment_file(params, str(target_id), _name)
                if stream_info is not None:
                    obs_sha, obs_size = stream_info
                    return AttachmentReadbackSnapshot(
                        params=params,
                        verified_sha256=obs_sha,
                        verified_name=_name,
                        verified_size=obs_size,
                    )
                return params

            execute_sealed_operation(
                att_authority,
                scope=scope,
                params=params,
                lease=lease,
                readback=_readback_attachment_target,
                run_cmd=self._run_cmd,
                observed_revision=observed_rev,
                uid_ref=uid_ref,
                resource_type=str(rtype),
            )
            att_details = {
                "command": argv,
                "file": os.path.basename(file_path),
                "sha256": expected_sha,
            }
            if planned_att_row is not None:
                outcomes.append(
                    verified_outcome(
                        planned_att_row,
                        planned_att_row.kind.value,
                        att_details,
                        keeper_uid=keeper_uid,
                    )
                )
            else:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid_ref,
                        keeper_uid=keeper_uid,
                        action="attachment",
                        details=att_details,
                    )
                )
        return outcomes

    def apply_pam_user_saas_plugins(
        self,
        plan: Plan,
        live_records: list[LiveRecord],
    ) -> list[ApplyOutcome]:
        """Apply ``resources[].users[].saas_plugins`` via Commander ``pam action saas``."""
        from keeper_manifest.providers._commander.saas import (  # noqa: PLC0415
            _verify_saas_binding_postcondition,
            _verify_saas_command_output,
        )

        source = self._get_manifest_source()
        outcomes: list[ApplyOutcome] = []

        for uid_ref_val, user_uid, argv in build_pam_user_saas_plugin_set_entries(
            source, live_records, plan=plan
        ):
            if argv[:4] == ["pam", "action", "saas", "set"]:
                self._ensure_keepercommander_version_for_apply()
                try:
                    saas_set_command_cls = pam_action_saas_set_command_class()
                except CapabilityError as exc:
                    raise CapabilityError.from_command(
                        family="keeper-vault.v1",
                        command="PAMActionSaasSetCommand",
                        exc=exc,
                        reason=f"Commander PAMActionSaasSetCommand is unavailable: {exc.reason}",
                        uid_ref=uid_ref_val,
                        resource_type="pamUser",
                        next_action=(
                            "upgrade keepercommander to a build with "
                            "keepercommander.commands.pam_saas.set.PAMActionSaasSetCommand"
                        ),
                    ) from exc
                checked_user_uid = _require_canonical_vault_uid(
                    argv[argv.index("--user-uid") + 1],
                    label="saas_plugins user_uid",
                    uid_ref=uid_ref_val,
                    resource_type="pamUser",
                )
                checked_cfg_uid = _require_canonical_vault_uid(
                    argv[argv.index("--config-record-uid") + 1],
                    label="saas_plugins config_record_uid",
                    uid_ref=uid_ref_val,
                    resource_type="pamUser",
                )
                kwargs = {
                    "user_uid": checked_user_uid,
                    "config_record_uid": checked_cfg_uid,
                }

                def _preflight_set(
                    u_uid: str = checked_user_uid, c_uid: str = checked_cfg_uid
                ) -> Any:
                    params = self._get_keeper_params()
                    keeper_api_module().sync_down(params)
                    self._assert_vault_record_owner(params, u_uid)
                    self._assert_vault_record_owner(params, c_uid)
                    return params

                try:
                    verified_params = self._with_keeper_session_refresh(_preflight_set)
                    scope = startup_scope_from_params(
                        verified_params, startup_folder_uid=self._get_folder_uid()
                    )
                    cached_rev = _cached_record_revision(verified_params, checked_user_uid)
                    observed_rev = (
                        str(cached_rev) if cached_rev is not None else "verified-owner-preflight"
                    )
                    owner_ok = require_verified_owner_flag(
                        getattr(verified_params, "record_owner_cache", None), checked_user_uid
                    )
                    _verified, lease = acquire_write_lease(
                        [{"uid": checked_user_uid, "title": checked_user_uid}],
                        id_key=lambda item: str(item["uid"]),
                        name_key=lambda item: str(item["title"]),
                        action="update",
                        tenant_id=scope.tenant_id,
                        mc_context_id=scope.mc_context_id,
                        resource_type="pamUser",
                        observed_revision=observed_rev,
                        owner_proof=owner_ok,
                        target_id=checked_user_uid,
                        entity_label="pamUser saas set target",
                    )
                    buf_out = io.StringIO()
                    buf_err = io.StringIO()
                    with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                        _gw_run_pam_saas_plugin_mutation(
                            params=verified_params,
                            command_cls=saas_set_command_cls,
                            kwargs=kwargs,
                            lease=lease,
                            scope=scope,
                            target_id=checked_user_uid,
                            observed_revision=observed_rev,
                            action="update",
                        )
                    _verify_saas_command_output(
                        action="set",
                        stdout=buf_out.getvalue(),
                        stderr=buf_err.getvalue(),
                        command_cls=saas_set_command_cls,
                        uid_ref=uid_ref_val,
                        resource_type="pamUser",
                    )
                    _verify_saas_binding_postcondition(
                        verified_params,
                        user_uid=checked_user_uid,
                        expected_config_uid=checked_cfg_uid,
                        uid_ref=uid_ref_val,
                        resource_type="pamUser",
                    )
                except (CapabilityError, PermissionError, OwnershipError):
                    raise
                except Exception as exc:
                    clean_msg = redact_command_output(None, str(exc))
                    raise CapabilityError.from_command(
                        family="pamUser",
                        command="pam action saas set",
                        exc=exc,
                        reason=f"pamUser saas_plugins set failed: {type(exc).__name__}: {clean_msg}",
                        uid_ref=uid_ref_val,
                        next_action=(
                            "verify pamUser + SaaS config record UIDs and Commander session permissions"
                        ),
                    ) from exc
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=uid_ref_val,
                        keeper_uid=checked_user_uid,
                        action="saas_plugin_set",
                        details={"command": argv, "kwargs": kwargs},
                    )
                )
            elif argv[:3] == ["pam", "saas", "set"]:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="pam action saas set",
                    reason=(
                        "pamUser saas_plugins without config_record_uid is not supported for live Commander "
                        "apply (inline plugin_name/config only)"
                    ),
                    uid_ref=uid_ref_val,
                    resource_type="pamUser",
                    next_action=(
                        "set config_record_uid on each saas_plugins[] entry to the vault UID of the "
                        "saasConfiguration/login row, or manage bindings via keeper-saas-rotation.v1"
                    ),
                )

        for uid_ref_val, argv in build_pam_user_saas_plugin_remove_argvs(
            plan, source, live_records
        ):
            self._ensure_keepercommander_version_for_apply()
            try:
                saas_remove_command_cls = pam_action_saas_remove_command_class()
            except CapabilityError as exc:
                raise CapabilityError.from_command(
                    family="keeper-vault.v1",
                    command="PAMActionSaasRemoveCommand",
                    exc=exc,
                    reason=f"Commander PAMActionSaasRemoveCommand is unavailable: {exc.reason}",
                    uid_ref=uid_ref_val,
                    resource_type="pamUser",
                    next_action=(
                        "upgrade keepercommander to a build with "
                        "keepercommander.commands.pam_saas.remove.PAMActionSaasRemoveCommand"
                    ),
                ) from exc
            checked_user_uid = _require_canonical_vault_uid(
                argv[argv.index("--user-uid") + 1],
                label="saas_plugins user_uid",
                uid_ref=uid_ref_val,
                resource_type="pamUser",
            )
            checked_res_uid = _require_canonical_vault_uid(
                argv[argv.index("--resource-uid") + 1],
                label="saas_plugins resource_uid",
                uid_ref=uid_ref_val,
                resource_type="pamUser",
            )
            kwargs = {
                "user_uid": checked_user_uid,
                "resource_uid": checked_res_uid,
            }

            def _preflight_remove(
                u_uid: str = checked_user_uid, r_uid: str = checked_res_uid
            ) -> Any:
                params = self._get_keeper_params()
                keeper_api_module().sync_down(params)
                self._assert_vault_record_owner(params, u_uid)
                self._assert_vault_record_owner(params, r_uid)
                return params

            try:
                verified_params = self._with_keeper_session_refresh(_preflight_remove)
                scope = startup_scope_from_params(
                    verified_params, startup_folder_uid=self._get_folder_uid()
                )
                cached_rev = _cached_record_revision(verified_params, checked_user_uid)
                observed_rev = (
                    str(cached_rev) if cached_rev is not None else "verified-owner-preflight"
                )
                owner_ok = require_verified_owner_flag(
                    getattr(verified_params, "record_owner_cache", None), checked_user_uid
                )
                _verified, lease = acquire_write_lease(
                    [{"uid": checked_user_uid, "title": checked_user_uid}],
                    id_key=lambda item: str(item["uid"]),
                    name_key=lambda item: str(item["title"]),
                    action="delete",
                    tenant_id=scope.tenant_id,
                    mc_context_id=scope.mc_context_id,
                    resource_type="pamUser",
                    observed_revision=observed_rev,
                    owner_proof=owner_ok,
                    target_id=checked_user_uid,
                    entity_label="pamUser saas remove target",
                )
                buf_out = io.StringIO()
                buf_err = io.StringIO()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    _gw_run_pam_saas_plugin_mutation(
                        params=verified_params,
                        command_cls=saas_remove_command_cls,
                        kwargs=kwargs,
                        lease=lease,
                        scope=scope,
                        target_id=checked_user_uid,
                        observed_revision=observed_rev,
                        action="delete",
                    )
                _verify_saas_command_output(
                    action="remove",
                    stdout=buf_out.getvalue(),
                    stderr=buf_err.getvalue(),
                    command_cls=saas_remove_command_cls,
                    uid_ref=uid_ref_val,
                    resource_type="pamUser",
                )
                _verify_saas_binding_postcondition(
                    verified_params,
                    user_uid=checked_user_uid,
                    expected_config_uid=None,
                    resource_uid=checked_res_uid,
                    uid_ref=uid_ref_val,
                    resource_type="pamUser",
                )
            except (CapabilityError, PermissionError, OwnershipError):
                raise
            except Exception as exc:
                clean_msg = redact_command_output(None, str(exc))
                raise CapabilityError.from_command(
                    family="pamUser",
                    command="pam action saas remove",
                    exc=exc,
                    reason=f"pamUser saas_plugins remove failed: {type(exc).__name__}: {clean_msg}",
                    uid_ref=uid_ref_val,
                    next_action=(
                        "verify pamUser, parent resource UIDs, and Commander session permissions"
                    ),
                ) from exc
            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid_ref_val,
                    keeper_uid=checked_user_uid,
                    action="saas_plugin_remove",
                    details={"command": argv, "kwargs": kwargs},
                )
            )

        return outcomes
