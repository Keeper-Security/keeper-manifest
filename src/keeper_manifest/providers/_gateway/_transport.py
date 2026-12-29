"""Closed transport dispatch registry for sealed gateway operations."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any, Literal

from keeper_manifest.core.boundaries.fs import private_temp_root, write_bytes_atomic
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.core.safe_text import safe_text
from keeper_manifest.providers._gateway._contract_base import (
    _MISSING,
    SealedIntent,
    SealedOperationContract,
    _fields_match_expected,
)
from keeper_manifest.providers._gateway._contracts_drive import (
    DriveObjectMutateIntent,
    DriveShareMutateIntent,
    _assert_drive_scope_and_target_mc,
    _drive_object_command_name,
    _drive_object_lease_target,
    _drive_share_command_name,
    _verify_drive_folder_owned_strict,
    _verify_drive_record_owned_strict,
)
from keeper_manifest.providers._gateway._contracts_ksm import (
    KsmAppCreateIntent,
    KsmAppDeleteIntent,
    KsmClientMutateIntent,
    KsmShareMutateIntent,
    _assert_ksm_scope_and_target_mc,
    _verify_ksm_app_owned,
)
from keeper_manifest.providers._gateway._contracts_pam import (
    PamRotationScriptArchiveLinkIntent,
    PamRotationScriptUploadIntent,
)
from keeper_manifest.providers._gateway._contracts_sharing import (
    SharingAclMutateIntent,
    _verify_sharing_acl_ownership,
)
from keeper_manifest.providers._gateway._contracts_vault import (
    AttachmentUploadIntent,
    VaultFolderCreateIntent,
    VaultRecordBatchMutateIntent,
    VaultRecordCreateIntent,
    VaultRecordDeleteIntent,
    VaultRecordUpdateIntent,
)
from keeper_manifest.providers._gateway.leases import BatchWriteLease
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    _target_folder_arg,
    assert_scope_preserved,
)
from keeper_manifest.providers._gateway.sharing_effects import (
    mutate_sharing_folder_native,
    run_typed_sharing_mutation_cmd,
)
from keeper_manifest.providers._gateway.vault_effects import (
    ImmutableMarkerPayload,
    batch_update_vault_markers,
    canonical_marker_payload_digest,
    create_shared_folder,
    create_vault_record,
    delete_vault_record,
    run_typed_vault_mutation_cmd,
    update_vault_record,
)
from keeper_manifest.providers._write_leases import (
    CreateLease,
    WriteLease,
    consume_create_lease,
    consume_write_lease,
)


def _build_vault_create_execute_kwargs(intent: VaultRecordCreateIntent) -> dict[str, Any]:
    record_data: dict[str, Any] = {
        "type": intent.record_type,
        "title": intent.title,
        "fields": json.loads(intent.fields_json),
        "custom": json.loads(intent.custom_json),
    }
    if intent.notes is not None and intent.notes.strip():
        record_data["notes"] = intent.notes
    execute_kwargs: dict[str, Any] = {
        "data": json.dumps(record_data),
        "force": False,
        "folder": intent.folder_uid or None,
        "attach": [],
        "labels": intent.labels,
    }
    if intent.generate:
        execute_kwargs["generate"] = True
    return execute_kwargs


def _verify_staged_bytes(
    canonical_bytes: bytes | None,
    *,
    expected_size: int,
    expected_sha256: str,
    intent_name: str,
    verb: str,
) -> bytes:
    if not isinstance(canonical_bytes, bytes):
        raise ValueError(f"{intent_name} requires immutable canonical_bytes")
    if len(canonical_bytes) != expected_size:
        raise PermissionError(
            f"{verb}: canonical_bytes length {len(canonical_bytes)} "
            f"did not match intent expected_size {expected_size}"
        )
    actual_sha = hashlib.sha256(canonical_bytes).hexdigest()
    if actual_sha != expected_sha256:
        raise PermissionError(f"{verb}: canonical_bytes SHA-256 did not match expected_sha256")
    return canonical_bytes


def _dispatch_vault_record_add_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: Any | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (contract, canonical_bytes, run_cmd, observed_revision)
    assert isinstance(intent, VaultRecordCreateIntent)
    if not isinstance(lease, CreateLease):
        raise TypeError("VaultRecordCreateIntent requires a CreateLease")
    if intent.use_add_record_to_folder:
        assert_scope_preserved(
            scope,
            params=params,
            target_folder_uid=_target_folder_arg(intent.folder_uid, scope),
        )
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            keeper_record_management_module,
            keeper_vault_module,
        )

        vault_mod = keeper_vault_module()
        rm_mod = keeper_record_management_module()
        note_rec = vault_mod.TypedRecord()
        note_rec.type_name = intent.record_type
        note_rec.title = intent.title
        note_rec.notes = intent.notes or ""
        consume_create_lease(
            lease,
            resource_type=intent.record_type,
            uid_ref=uid_ref or intent.uid_ref or intent.title,
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
        )
        if intent.folder_uid:
            rm_mod.add_record_to_folder(params, note_rec, folder_uid=intent.folder_uid)
        else:
            rm_mod.add_record_to_folder(params, note_rec)
        return str(getattr(note_rec, "record_uid", "") or "").strip()
    execute_kwargs = _build_vault_create_execute_kwargs(intent)
    return create_vault_record(
        params=params,
        lease=lease,
        scope=scope,
        resource_type=intent.record_type,
        uid_ref=uid_ref or intent.uid_ref or intent.title or intent.folder_uid,
        execute_kwargs=execute_kwargs,
        command_cls=command_cls,
        target_folder_uid=_target_folder_arg(intent.folder_uid, scope),
    )


def _dispatch_vault_record_archive_link_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: Any | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (contract, run_cmd, command_cls, uid_ref)
    assert isinstance(intent, PamRotationScriptArchiveLinkIntent)
    if not isinstance(lease, WriteLease):
        raise TypeError("PamRotationScriptArchiveLinkIntent requires a WriteLease")
    if observed_revision is None:
        raise ValueError("PamRotationScriptArchiveLinkIntent requires observed_revision")
    expected_payload = json.dumps(
        {
            "action": "pam-rotation-script-archive-link",
            "target_uid": intent.target_uid,
            "parent_user_uid": intent.parent_user_uid,
            "script_file_ref": intent.script_file_ref,
            "prior_file_refs": list(intent.prior_file_refs),
            "prior_non_fileref_sha256": intent.prior_non_fileref_sha256,
            "expected_script_sha256": intent.expected_script_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    if canonical_bytes != expected_payload:
        raise PermissionError(
            "pam-rotation-script-archive-link: frozen payload does not match intent"
        )
    from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
        keeper_record_management_module,
        keeper_vault_module,
    )

    vault_mod = keeper_vault_module()
    rm_mod = keeper_record_management_module()
    archive_record = vault_mod.KeeperRecord.load(params, intent.target_uid)
    if archive_record is None or not isinstance(archive_record, vault_mod.TypedRecord):
        raise CapabilityError(
            reason=(
                f"pam-rotation-script-archive-link: archive record {intent.target_uid!r} "
                "could not be loaded as a TypedRecord"
            ),
            resource_type="archive_record",
            next_action="verify the archive record exists and is a v3 TypedRecord",
        )
    if archive_record.get_version() != 3:
        raise CapabilityError(
            reason=(
                f"pam-rotation-script-archive-link: archive record {intent.target_uid!r} "
                f"must be version 3 (got {archive_record.get_version()!r})"
            ),
            resource_type="archive_record",
            next_action="select an operator-owned private, unshared v3 record UID",
        )
    file_ref_field = next(
        (f for f in archive_record.fields if getattr(f, "type", None) == "fileRef"),
        None,
    )
    if file_ref_field is None:
        file_ref_field = vault_mod.TypedField.new_field("fileRef", [])
        archive_record.fields.append(file_ref_field)
    if not isinstance(file_ref_field.value, list):
        raise CapabilityError(
            reason=(
                f"pam-rotation-script-archive-link: archive record {intent.target_uid!r} "
                "fileRef field value is not a list"
            ),
            resource_type="archive_record",
            next_action="inspect the archive record fileRef field in Keeper",
        )
    if intent.script_file_ref not in file_ref_field.value:
        file_ref_field.value.append(intent.script_file_ref)
    return update_vault_record(
        params=params,
        lease=lease,
        scope=scope,
        target_id=intent.target_uid,
        observed_revision=observed_revision,
        record=archive_record,
        record_management_mod=rm_mod,
    )


def _dispatch_vault_record_mutate_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: Any | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (run_cmd, uid_ref)
    assert isinstance(intent, VaultRecordUpdateIntent)
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=_target_folder_arg(intent.folder_uid, scope),
        target_mc=intent.target_mc,
    )
    if intent.update_mode == "edit_command":
        if not isinstance(canonical_bytes, bytes) or not canonical_bytes:
            raise PermissionError(f"{contract.operation_name}: missing frozen JSON payload")
        if hashlib.sha256(canonical_bytes).hexdigest() != intent.expected_data_sha256:
            raise PermissionError(f"{contract.operation_name}: frozen payload SHA-256 mismatch")
        try:
            data_str = canonical_bytes.decode("utf-8")
            parsed_data = json.loads(data_str)
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise PermissionError(
                f"{contract.operation_name}: invalid frozen JSON payload"
            ) from exc
        if not isinstance(parsed_data, Mapping):
            raise PermissionError(
                f"{contract.operation_name}: frozen JSON payload must be an object"
            )
        if (
            intent.expected_record_type is not None
            and parsed_data.get("type") != intent.expected_record_type
        ):
            raise PermissionError(f"{contract.operation_name}: frozen payload type mismatch")
        if intent.expected_title is not None and parsed_data.get("title") != intent.expected_title:
            raise PermissionError(f"{contract.operation_name}: frozen payload title mismatch")
        if intent.expected_notes is not None and parsed_data.get("notes") != intent.expected_notes:
            raise PermissionError(f"{contract.operation_name}: frozen payload notes mismatch")
        if intent.expected_fields_json is not None and not _fields_match_expected(
            parsed_data.get("fields"),
            json.loads(intent.expected_fields_json),
            generated_password_allowed=False,
        ):
            raise PermissionError(f"{contract.operation_name}: frozen payload fields mismatch")
        if intent.expected_custom_json is not None and not _fields_match_expected(
            parsed_data.get("custom"),
            json.loads(intent.expected_custom_json),
            generated_password_allowed=False,
        ):
            raise PermissionError(f"{contract.operation_name}: frozen payload custom mismatch")
        buf_out = io.StringIO()
        buf_err = io.StringIO()
        return_result: dict[str, Any] = {}
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            update_vault_record(
                params=params,
                lease=lease,
                scope=scope,
                target_id=intent.target_uid,
                observed_revision=observed_revision,
                edit_command_cls=command_cls,
                edit_kwargs={
                    "record": intent.target_uid,
                    "data": data_str,
                    "return_result": return_result,
                },
                target_folder_uid=_target_folder_arg(intent.folder_uid, scope),
                target_mc=intent.target_mc,
            )
        if not return_result.get("update_record_v3"):
            from keeper_manifest.core.redact import (  # noqa: PLC0415
                extract_structured_secrets,
                redact_command_output,
            )

            known_secrets = extract_structured_secrets(parsed_data)
            err_tail = redact_command_output(
                None,
                (buf_err.getvalue() or "").strip(),
                extra_secrets=known_secrets,
            )
            reason = (
                "vault update: RecordEditCommand returned without applying a v3 update "
                "(Commander may have logged an error and exited)"
            )
            if err_tail:
                reason = f"{reason}; stderr: {err_tail[:800]}"
            raise CapabilityError.from_command(
                family=contract.family,
                command="RecordEditCommand",
                reason=reason,
                next_action=(
                    "inspect Commander stderr for edit validation errors; "
                    "confirm record type, v3 JSON shape, and account record-types policy, "
                    "then retry"
                ),
            )
        return return_result

    from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
        keeper_record_management_module,
        keeper_vault_module,
    )

    vault_mod = keeper_vault_module()
    rm_mod = keeper_record_management_module()
    record_obj = vault_mod.KeeperRecord.load(params, intent.target_uid)
    if record_obj is None or str(getattr(record_obj, "record_uid", "") or "") != intent.target_uid:
        raise CapabilityError.from_command(
            family=contract.family,
            reason=(
                f"vault update: record {intent.target_uid!r} could not be loaded with matching UID"
            ),
            next_action="inspect live vault record state by exact UID before retrying",
        )
    if intent.require_typed_record and not isinstance(record_obj, vault_mod.TypedRecord):
        raise CapabilityError.from_command(
            family=contract.family,
            reason=f"vault update: record {intent.target_uid!r} is not a TypedRecord",
            next_action="confirm the record type and retry",
        )
    if intent.expected_title is not None and hasattr(record_obj, "title"):
        record_obj.title = intent.expected_title
    if intent.expected_notes is not None:
        record_obj.notes = intent.expected_notes
    if intent.expected_marker_payload is not None:
        from keeper_manifest.core.metadata import (  # noqa: PLC0415
            MARKER_FIELD_LABEL,
            is_ownership_marker_label,
        )

        custom = getattr(record_obj, "custom", None)
        if not isinstance(custom, list):
            raise CapabilityError.from_command(
                family=contract.family,
                reason=f"vault update: record {intent.target_uid!r} custom field list is missing",
                next_action="confirm the record is a TypedRecord and retry",
            )
        marker_matches = [
            fld for fld in custom if is_ownership_marker_label(getattr(fld, "label", None))
        ]
        if len(marker_matches) > 1:
            raise CapabilityError.from_command(
                family=contract.family,
                reason=(
                    f"vault update: record {intent.target_uid!r} has duplicate ownership markers"
                ),
                next_action="inspect live record ownership markers before retrying",
            )
        if marker_matches:
            marker_matches[0].type = "text"
            marker_matches[0].label = MARKER_FIELD_LABEL
            marker_matches[0].value = [intent.expected_marker_payload]
        else:
            custom.append(
                vault_mod.TypedField.new_field(
                    "text", intent.expected_marker_payload, MARKER_FIELD_LABEL
                )
            )
    if intent.replace_field_types and intent.expected_fields_json is not None:
        drop_types = {t.casefold() for t in intent.replace_field_types}
        existing_fields = list(getattr(record_obj, "fields", []) or [])
        kept_fields = [
            fld
            for fld in existing_fields
            if str(getattr(fld, "type", "") or "").casefold() not in drop_types
        ]
        if hasattr(record_obj, "fields"):
            record_obj.fields = kept_fields
        for entry in json.loads(intent.expected_fields_json):
            f_type = str(entry["type"])
            f_vals = entry.get("value", [])
            f_label = entry.get("label")
            val_arg: Any = f_vals[0] if isinstance(f_vals, list) and len(f_vals) == 1 else f_vals
            if f_label is not None:
                record_obj.fields.append(vault_mod.TypedField.new_field(f_type, val_arg, f_label))
            else:
                record_obj.fields.append(vault_mod.TypedField.new_field(f_type, val_arg))
    return update_vault_record(
        params=params,
        lease=lease,
        scope=scope,
        target_id=intent.target_uid,
        observed_revision=observed_revision,
        record=record_obj,
        record_management_mod=rm_mod,
        target_folder_uid=_target_folder_arg(intent.folder_uid, scope),
        target_mc=intent.target_mc,
    )


def _dispatch_vault_record_delete_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: Any | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (canonical_bytes, run_cmd, uid_ref)
    assert isinstance(intent, VaultRecordDeleteIntent)
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    return delete_vault_record(
        params=params,
        lease=lease,
        scope=scope,
        target_id=intent.target_uid,
        observed_revision=observed_revision,
        remove_command_cls=command_cls,
    )


def _dispatch_vault_cli(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: Any | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    if contract.lease_kind == "create":
        if not isinstance(lease, CreateLease):
            raise TypeError(f"{contract.operation_name} requires a CreateLease")
        assert isinstance(intent, VaultFolderCreateIntent)
        if command_cls is not None:
            return create_shared_folder(
                params=params,
                lease=lease,
                scope=scope,
                command_cls=command_cls,
                execute_kwargs={
                    "folder": intent.path,
                    "shared_folder": True,
                    "user_folder": False,
                    "grant": False,
                    "manage_records": intent.manage_records,
                    "manage_users": intent.manage_users,
                    "can_edit": intent.can_edit,
                    "can_share": intent.can_share,
                },
                resource_type=contract.resource_type or "shared_folder",
                uid_ref=uid_ref or intent.path,
                target_folder_uid=intent.expected_parent_uid or None,
            )
        if run_cmd is None or not callable(run_cmd):
            raise ValueError(f"{contract.operation_name}: run_cmd callable is required")
        built_argv = list(contract.build_command(intent))
        return run_typed_vault_mutation_cmd(
            verb=contract.verb,
            argv=built_argv,
            run_cmd=run_cmd,
            lease=lease,
            scope=scope,
            target_id=intent.path,
            action=contract.default_action,
            resource_type=contract.resource_type or "shared_folder",
            uid_ref=intent.path,
            params=params,
        )
    if run_cmd is None or not callable(run_cmd):
        raise ValueError(f"{contract.operation_name}: run_cmd callable is required")
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    target_uid = str(getattr(intent, "target_uid"))
    if isinstance(intent, AttachmentUploadIntent):
        verified_bytes = _verify_staged_bytes(
            canonical_bytes,
            expected_size=intent.expected_size,
            expected_sha256=intent.expected_sha256,
            intent_name="AttachmentUploadIntent",
            verb="upload-attachment",
        )
        with private_temp_root(prefix="km-b5-att-") as tmp_root:
            staged_path = write_bytes_atomic(
                tmp_root,
                intent.expected_name,
                verified_bytes,
                mode=0o400,
                label="staged-attachment",
            )
            staged_argv = [
                "upload-attachment",
                f"--file={staged_path}",
                "--",
                intent.target_uid,
            ]
            return run_typed_vault_mutation_cmd(
                verb=contract.verb,
                argv=staged_argv,
                run_cmd=run_cmd,
                lease=lease,
                scope=scope,
                target_id=target_uid,
                action=contract.default_action,
                observed_revision=observed_revision,
                params=params,
            )
    if isinstance(intent, PamRotationScriptUploadIntent):
        verified_bytes = _verify_staged_bytes(
            canonical_bytes,
            expected_size=intent.expected_size,
            expected_sha256=intent.expected_sha256,
            intent_name="PamRotationScriptUploadIntent",
            verb="pam-rotation-script-add",
        )
        with private_temp_root(prefix="km-b5-script-") as tmp_root:
            staged_path = write_bytes_atomic(
                tmp_root,
                intent.expected_name,
                verified_bytes,
                mode=0o400,
                label="staged-script",
            )
            staged_argv = [
                "pam",
                "rotation",
                "script",
                "add",
                f"--script={staged_path}",
                *[f"--add-credential={cred}" for cred in intent.add_credentials],
                *(
                    [f"--script-command={intent.script_command}"]
                    if intent.script_command is not None
                    else []
                ),
                "--",
                intent.target_uid,
            ]
            return run_typed_vault_mutation_cmd(
                verb=contract.verb,
                argv=staged_argv,
                run_cmd=run_cmd,
                lease=lease,
                scope=scope,
                target_id=target_uid,
                action=contract.default_action,
                observed_revision=observed_revision,
                params=params,
            )
    built_argv = list(contract.build_command(intent))
    return run_typed_vault_mutation_cmd(
        verb=contract.verb,
        argv=built_argv,
        run_cmd=run_cmd,
        lease=lease,
        scope=scope,
        target_id=target_uid,
        action=contract.default_action,
        observed_revision=observed_revision,
        params=params,
    )


def _dispatch_sharing_cli(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: Any | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (params, canonical_bytes, command_cls, uid_ref)
    if run_cmd is None or not callable(run_cmd):
        raise ValueError(f"{contract.operation_name}: run_cmd callable is required")
    if contract.lease_kind == "create":
        if not isinstance(lease, CreateLease):
            raise TypeError(f"{contract.operation_name} requires a CreateLease")
        assert isinstance(intent, VaultFolderCreateIntent)
        built_argv = list(contract.build_command(intent))
        return run_typed_vault_mutation_cmd(
            verb=contract.verb,
            argv=built_argv,
            run_cmd=run_cmd,
            lease=lease,
            scope=scope,
            target_id=intent.path,
            action=contract.default_action,
            resource_type=contract.resource_type or "shared_folder",
            uid_ref=intent.path,
            params=params,
        )
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    target_uid = str(getattr(intent, "target_uid"))
    built_argv = list(contract.build_command(intent))
    verb = getattr(intent, "transport_verb", None) or contract.verb
    action = getattr(intent, "lease_action", None) or contract.default_action
    return run_typed_sharing_mutation_cmd(
        verb=verb,
        argv=built_argv,
        run_cmd=run_cmd,
        lease=lease,
        scope=scope,
        target_id=target_uid,
        action=action,
        observed_revision=observed_revision,
        target_mc=getattr(intent, "target_mc", None),
    )


_SHARING_RNDIR_KEYS: frozenset[str] = frozenset({"folder", "name", "color", "quiet"})
_SHARING_RMDIR_KEYS: frozenset[str] = frozenset({"pattern", "force", "quiet"})
_SHARING_SHARE_FOLDER_KEYS: frozenset[str] = frozenset(
    {
        "action",
        "can_edit",
        "can_share",
        "expire_at",
        "expire_in",
        "folder",
        "force",
        "force_remove_share",
        "manage_records",
        "manage_users",
        "record",
        "rotate_on_expiration",
        "user",
    }
)


def _opt_bool_to_on_off(value: bool | None) -> str | None:
    if value is None:
        return None
    return "on" if value else "off"


def _verify_native_sharing_kwargs(
    intent: SharingAclMutateIntent, canonical_bytes: bytes | None
) -> dict[str, Any]:
    if not isinstance(canonical_bytes, bytes) or not canonical_bytes:
        raise PermissionError(f"sharing.acl.mutate ({intent.mode}): missing frozen kwargs payload")
    try:
        parsed = json.loads(canonical_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise PermissionError(
            f"sharing.acl.mutate ({intent.mode}): invalid frozen kwargs payload"
        ) from exc
    if not isinstance(parsed, Mapping):
        raise PermissionError(
            f"sharing.acl.mutate ({intent.mode}): frozen kwargs payload must be a JSON object"
        )
    if intent.mode == "rndir":
        if set(parsed.keys()) - _SHARING_RNDIR_KEYS:
            raise PermissionError("sharing.acl.mutate (rndir): unexpected command kwargs")
        expected: dict[str, Any] = {
            "folder": intent.target_uid,
            "name": intent.folder_name,
            "color": intent.folder_color,
            "quiet": True,
        }
        for key, exp_val in expected.items():
            if parsed.get(key) != exp_val:
                raise PermissionError(
                    f"sharing.acl.mutate (rndir): frozen kwarg {key!r} does not match intent"
                )
        return dict(expected)
    if intent.mode == "rmdir":
        if set(parsed.keys()) - _SHARING_RMDIR_KEYS:
            raise PermissionError("sharing.acl.mutate (rmdir): unexpected command kwargs")
        expected = {"pattern": [intent.target_uid], "force": True, "quiet": True}
        for key, exp_val in expected.items():
            if parsed.get(key) != exp_val:
                raise PermissionError(
                    f"sharing.acl.mutate (rmdir): frozen kwarg {key!r} does not match intent"
                )
        return dict(expected)
    if intent.mode == "share-folder":
        if set(parsed.keys()) - _SHARING_SHARE_FOLDER_KEYS:
            raise PermissionError("sharing.acl.mutate (share-folder): unexpected command kwargs")
        if parsed.get("expire_at") is not None or parsed.get("expire_in") is not None:
            raise PermissionError(
                "sharing.acl.mutate (share-folder): expiration kwargs are forbidden on native path"
            )
        if parsed.get("force_remove_share") not in (None, False) or parsed.get(
            "rotate_on_expiration"
        ) not in (None, False):
            raise PermissionError("sharing.acl.mutate (share-folder): forbidden extra flag enabled")
        expected = {
            "action": intent.acl_action,
            "folder": [intent.target_uid],
            "user": list(intent.grantees) if intent.grantees else None,
            "record": list(intent.record_uids) if intent.record_uids else None,
            "manage_records": _opt_bool_to_on_off(intent.manage_records),
            "manage_users": _opt_bool_to_on_off(intent.manage_users),
            "can_edit": _opt_bool_to_on_off(intent.can_edit),
            "can_share": _opt_bool_to_on_off(intent.can_share),
            "force": intent.force,
            "expire_at": None,
            "expire_in": None,
            "force_remove_share": False,
            "rotate_on_expiration": False,
        }
        for key, exp_val in expected.items():
            if parsed.get(key) != exp_val:
                raise PermissionError(
                    f"sharing.acl.mutate (share-folder): frozen kwarg {key!r} does not match intent"
                )
        return dict(parsed)
    raise ValueError(f"unsupported native sharing mode {intent.mode!r}")


def _dispatch_sharing_folder_native_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: Any | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    assert isinstance(intent, SharingAclMutateIntent)
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    _verify_sharing_acl_ownership(intent, scope, params)

    if intent.mode in {"share-record-grant", "share-record-revoke", "ksm-share-add"}:
        if intent.mode == "ksm-share-add":
            try:
                return _dispatch_sharing_cli(
                    contract,
                    intent,
                    scope=scope,
                    params=params,
                    lease=lease,
                    canonical_bytes=canonical_bytes,
                    run_cmd=run_cmd,
                    command_cls=command_cls,
                    observed_revision=observed_revision,
                    uid_ref=uid_ref,
                )
            except CapabilityError as exc:
                text = "\n".join(
                    str(value) for value in (exc.context or {}).values() if isinstance(value, str)
                ).casefold()
                if "already" in text:
                    return "already"
                raise
        return _dispatch_sharing_cli(
            contract,
            intent,
            scope=scope,
            params=params,
            lease=lease,
            canonical_bytes=canonical_bytes,
            run_cmd=run_cmd,
            command_cls=command_cls,
            observed_revision=observed_revision,
            uid_ref=uid_ref,
        )

    if command_cls is None:
        raise ValueError(f"{contract.operation_name} ({intent.mode}): command_cls is required")
    verified_kwargs = _verify_native_sharing_kwargs(intent, canonical_bytes)
    command = command_cls()
    return mutate_sharing_folder_native(
        verb=intent.transport_verb,
        params=params,
        command=command,
        parsed_kwargs=verified_kwargs,
        lease=lease,
        scope=scope,
        target_id=intent.target_uid,
        observed_revision=observed_revision,
        action=intent.lease_action,
        target_mc=intent.target_mc,
    )


def _dispatch_vault_batch_markers_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: type[Any] | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (run_cmd, command_cls, uid_ref)
    assert isinstance(intent, VaultRecordBatchMutateIntent)
    if not isinstance(lease, BatchWriteLease):
        raise TypeError(f"{contract.operation_name} requires a BatchWriteLease")
    if not isinstance(observed_revision, Mapping):
        raise TypeError(f"{contract.operation_name} requires observed_revision mapping")
    if not isinstance(canonical_bytes, bytes) or not canonical_bytes:
        raise ValueError(f"{contract.operation_name} requires immutable canonical_bytes")
    try:
        raw_items = json.loads(canonical_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise PermissionError(
            f"{contract.operation_name}: invalid frozen batch payload bytes"
        ) from exc
    if not isinstance(raw_items, list) or not raw_items:
        raise PermissionError(
            f"{contract.operation_name}: frozen batch payload must be a non-empty list"
        )
    if len(raw_items) != len(intent.target_uids):
        raise PermissionError(
            f"{contract.operation_name}: frozen batch payload cardinality "
            f"({len(raw_items)}) != target_uids ({len(intent.target_uids)})"
        )
    immutable_payload = tuple(
        ImmutableMarkerPayload(
            native_uid=str(entry["native_uid"]),
            serialized_record_update=base64.b64decode(entry["b64"]),
        )
        for entry in raw_items
    )
    recomputed = canonical_marker_payload_digest(
        action=intent.action,
        payload=immutable_payload,
        chunk_size=intent.chunk_size,
    )
    if recomputed != intent.intent_digest:
        raise PermissionError(
            f"{contract.operation_name}: frozen payload digest does not match intent_digest"
        )
    from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
        commander_module,
        keeper_api_module,
        keeper_record_management_module,
    )
    from keeper_manifest.providers._gateway.executor import (  # noqa: PLC0415
        assert_exact_batch_rs_success,
    )

    api = keeper_api_module()
    rm = keeper_record_management_module()
    utils = commander_module("keepercommander.utils")
    record_pb2 = commander_module("keepercommander.proto.record_pb2")

    def _on_chunk_complete(chunk_items: tuple[ImmutableMarkerPayload, ...], rs: Any) -> None:
        expected_uids = tuple(item.native_uid for item in chunk_items)
        assert_exact_batch_rs_success(
            rs,
            expected_uids,
            encode_uid=utils.base64_url_encode,
            rs_success_value=record_pb2.RS_SUCCESS,
            label="batched ownership marker update",
            family=contract.family,
            next_action="inspect the Commander response and retry",
        )

    return batch_update_vault_markers(
        params=params,
        lease=lease,
        scope=scope,
        payload=immutable_payload,
        observed_revisions=observed_revision,
        intent_digest=recomputed,
        chunk_size=intent.chunk_size,
        action=intent.action,
        record_update_cls=record_pb2.RecordUpdate,
        get_update_req=rm.get_records_update_request,
        communicate_rest=api.communicate_rest,
        rs_type=record_pb2.RecordsModifyResponse,
        on_chunk_complete=_on_chunk_complete,
    )


def _dispatch_ksm_app_create_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: type[Any] | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (canonical_bytes, run_cmd, observed_revision)
    assert isinstance(intent, KsmAppCreateIntent)
    if not isinstance(lease, CreateLease):
        raise TypeError(f"{contract.operation_name} requires a CreateLease")
    if command_cls is None:
        raise ValueError(f"{contract.operation_name}: command_cls is required")
    assert_scope_preserved(scope, params=params, target_mc=intent.target_mc)
    consume_create_lease(
        lease,
        resource_type=contract.resource_type or "ksm_app",
        uid_ref=uid_ref or intent.uid_ref or intent.name,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
    )
    return command_cls().execute(params, name=intent.name, target_mc=intent.target_mc)


def _dispatch_ksm_app_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: type[Any] | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (canonical_bytes, run_cmd, uid_ref)
    assert isinstance(intent, KsmAppDeleteIntent)
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    if command_cls is None:
        raise ValueError(f"{contract.operation_name}: command_cls is required")
    _assert_ksm_scope_and_target_mc(
        scope, params, target_mc=intent.target_mc, label=contract.operation_name
    )
    _verify_ksm_app_owned(
        params,
        command_cls,
        intent.target_uid,
        label=contract.operation_name,
        require_command_identity=True,
    )
    consume_write_lease(
        lease,
        target_id=intent.target_uid,
        action="delete",
        observed_revision=str(observed_revision),
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
    )
    return command_cls.remove_v5_app(params, intent.target_uid, intent.purge, intent.force)


def _sync_ksm_after_share_secret(params: Any) -> None:
    from keeper_manifest.providers._commander_facade import keeper_api_module  # noqa: PLC0415

    try:
        api = keeper_api_module()
    except CapabilityError:
        return
    if api is None or not callable(getattr(api, "sync_down", None)):
        return
    if getattr(api, "__file__", None) is not None and not hasattr(params, "session_token"):
        return
    api.sync_down(params)


def _dispatch_ksm_share_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: type[Any] | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (canonical_bytes, run_cmd, uid_ref)
    assert isinstance(intent, KsmShareMutateIntent)
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    if command_cls is None:
        raise ValueError(f"{contract.operation_name}: command_cls is required")
    _assert_ksm_scope_and_target_mc(
        scope, params, target_mc=intent.target_mc, label=contract.operation_name
    )
    record = _verify_ksm_app_owned(
        params,
        command_cls,
        intent.target_uid,
        label=contract.operation_name,
        require_command_identity=True,
    )

    resolved: list[str] = list(intent.secret_uids)
    resolve_fn = getattr(command_cls, "resolve_secret_uids", None)
    if callable(resolve_fn):
        raw_resolved = resolve_fn(params, list(intent.secret_uids))
        if (
            not raw_resolved
            or len(raw_resolved) != len(intent.secret_uids)
            or set(raw_resolved) != set(intent.secret_uids)
        ):
            raise CapabilityError(
                reason=(
                    f"{intent.family}: KSM share targets must resolve to the exact requested "
                    "native UIDs"
                ),
                next_action="pin native record/shared-folder UIDs and re-plan",
            )
        resolved = list(raw_resolved)
    elif intent.action == "add" and not intent.use_add_app_share:
        raise CapabilityError(
            reason="KSM share add requires resolve_secret_uids verification",
            next_action="upgrade keepercommander and re-plan",
        )

    master_key: Any = None
    if intent.action == "add" and not intent.use_add_app_share:
        master_key = record.get("record_key_unencrypted") if isinstance(record, Mapping) else None
        if not master_key:
            raise CapabilityError(
                reason=("KSM share add requires an application record with a decrypted record key"),
                next_action="refresh vault state and verify access to the target KSM application",
            )

    lease_action: Literal["update", "delete"] = "delete" if intent.action == "remove" else "update"
    consume_write_lease(
        lease,
        target_id=intent.target_uid,
        action=lease_action,
        observed_revision=str(observed_revision),
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
    )

    if intent.action == "update":
        return command_cls.update_app_share(
            params, list(intent.secret_uids), intent.target_uid, bool(intent.editable)
        )
    if intent.action == "remove":
        return command_cls.remove_share(params, intent.target_uid, list(intent.secret_uids))
    if intent.use_add_app_share:
        return command_cls.add_app_share(
            params,
            list(intent.secret_uids),
            app_name_or_uid=intent.target_uid,
            is_editable=bool(intent.editable),
        )
    out = command_cls.share_secret(
        params=params,
        app_uid=intent.target_uid,
        master_key=master_key,
        secret_uids=resolved,
        is_editable=bool(intent.editable),
    )
    sync_hook = getattr(command_cls, "sync_down", None)
    if callable(sync_hook):
        sync_hook(params)
    else:
        _sync_ksm_after_share_secret(params)
    _verify_ksm_app_owned(
        params,
        command_cls,
        intent.target_uid,
        label=contract.operation_name,
        require_command_identity=True,
    )
    update_perms = getattr(command_cls, "update_secrets_user_permissions", None)
    if callable(update_perms):
        update_perms(params, intent.target_uid)
    return out


def _dispatch_ksm_client_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: type[Any] | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (canonical_bytes, run_cmd, uid_ref)
    assert isinstance(intent, KsmClientMutateIntent)
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    if command_cls is None:
        raise ValueError(f"{contract.operation_name}: command_cls is required")
    _assert_ksm_scope_and_target_mc(
        scope, params, target_mc=intent.target_mc, label=contract.operation_name
    )
    _verify_ksm_app_owned(
        params,
        command_cls,
        intent.target_uid,
        label=contract.operation_name,
        require_command_identity=True,
    )
    if intent.action == "remove":
        if not callable(getattr(command_cls, "remove_client", None)):
            raise CapabilityError.from_command(
                family=intent.family,
                command="KSMCommand.remove_client",
                reason="Commander KSMCommand has no remove_client API",
                next_action="upgrade keepercommander or remove the KSM client manually",
            )
        consume_write_lease(
            lease,
            target_id=intent.target_uid,
            action="delete",
            observed_revision=str(observed_revision),
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
        )
        if intent.use_keyword_app_arg:
            return command_cls.remove_client(
                params,
                app_name_or_uid=intent.target_uid,
                client_names_and_hashes=list(intent.client_ids),
                force=intent.force,
            )
        return command_cls.remove_client(
            params, intent.target_uid, list(intent.client_ids), force=intent.force
        )

    if not callable(getattr(command_cls, "add_client", None)):
        raise CapabilityError.from_command(
            family=intent.family,
            command="KSMCommand.add_client",
            reason="Commander KSMCommand has no add_client API",
            next_action="upgrade keepercommander and re-plan",
        )
    # Consume lease strictly before dispatch: add_client returns one-time tokens
    # and must never be automatically replayed.
    consume_write_lease(
        lease,
        target_id=intent.target_uid,
        action="update",
        observed_revision=str(observed_revision),
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
    )
    try:
        if intent.use_keyword_app_arg:
            add_kwargs: dict[str, Any] = {
                "app_name_or_uid": intent.target_uid,
                "client_name": intent.client_name,
                "unlock_ip": intent.unlock_ip,
                "first_access_expire_on": intent.first_access_expire_on,
                "access_expire_in_min": intent.access_expire_in_min,
                "count": intent.count,
                "silent": intent.silent,
            }
            if intent.pass_client_type:
                add_kwargs["client_type"] = intent.client_type
            if intent.config_init is not None:
                add_kwargs["config_init"] = intent.config_init
            return command_cls.add_client(params, **add_kwargs)
        return command_cls.add_client(
            params,
            intent.target_uid,
            intent.count,
            intent.unlock_ip,
            intent.first_access_expire_on,
            intent.access_expire_in_min,
            client_name=intent.client_name,
            config_init=intent.config_init,
            silent=intent.silent,
            client_type=intent.client_type,
        )
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError.from_command(
            family=intent.family,
            command="KSMCommand.add_client",
            reason=(
                f"KSMCommand.add_client failed ({type(exc).__name__}); "
                "SDK diagnostics suppressed to protect one-time tokens"
            ),
            next_action=(
                "inspect exact client IDs in the live KSM application before retrying; "
                "do not blindly replay client creation"
            ),
        ) from None


def _dispatch_drive_v3_sdk(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: type[Any] | None,
    observed_revision: str | int | None,
    uid_ref: str | None,
) -> Any:
    _ = (canonical_bytes, run_cmd)
    if not isinstance(lease, WriteLease):
        raise TypeError(f"{contract.operation_name} requires a WriteLease")
    if observed_revision is None:
        raise ValueError(f"{contract.operation_name} requires observed_revision")
    if command_cls is None:
        raise ValueError(f"{contract.operation_name}: command_cls is required")

    if isinstance(intent, DriveShareMutateIntent):
        _assert_drive_scope_and_target_mc(
            scope,
            params,
            target_mc=intent.target_mc,
            label=contract.operation_name,
        )
        cmd_name = _drive_share_command_name(intent.action)
        _verify_drive_record_owned_strict(
            params,
            intent.target_uid,
            label=f"keeper-drive.v1 {cmd_name}",
            uid_ref=uid_ref or intent.uid_ref,
            resource_type=intent.resource_type,
        )
        share_fn = getattr(command_cls, cmd_name, None)
        if not callable(share_fn):
            raise CapabilityError.from_command(
                family=intent.family,
                command=cmd_name,
                reason=(
                    f"keeper-drive.v1 share requires keepercommander.nested_share_folder.{cmd_name}"
                ),
                uid_ref=uid_ref or intent.uid_ref or "",
                resource_type=intent.resource_type,
                next_action="upgrade keepercommander to a version with Keeper Drive share helpers",
            )
        lease_action: Literal["update", "delete"] = (
            "delete" if intent.action == "revoke" else "update"
        )
        consume_write_lease(
            lease,
            target_id=intent.target_uid,
            action=lease_action,
            observed_revision=str(observed_revision),
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
        )
        action_label = "delete" if intent.action == "revoke" else "apply"
        try:
            if intent.action == "revoke":
                return share_fn(
                    params,
                    record_uid=intent.target_uid,
                    recipient_email=intent.grantee,
                )
            return share_fn(
                params,
                record_uid=intent.target_uid,
                recipient_email=intent.grantee,
                access_role_type=intent.expected_role_type,
            )
        except CapabilityError:
            raise
        except Exception as exc:
            safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
            next_action = (
                "verify the share exists in Keeper Drive"
                if intent.action == "revoke"
                else "verify the grantee exists and Keeper Drive sharing is enabled"
            )
            raise CapabilityError.from_command(
                family=intent.family,
                command=cmd_name,
                reason=f"keeper-drive.v1 share {action_label} failed: {type(exc).__name__}: {safe_exc}",
                uid_ref=uid_ref or intent.uid_ref or "",
                resource_type=intent.resource_type,
                next_action=next_action,
            ) from None

    if not isinstance(intent, DriveObjectMutateIntent):
        raise TypeError(
            f"{contract.operation_name}: unsupported intent type {type(intent).__qualname__!r}"
        )

    folder_check: Any = (
        intent.folder_uid
        if intent.action in {"create_folder", "create_file", "remove_file"}
        else _MISSING
    )
    _assert_drive_scope_and_target_mc(
        scope,
        params,
        target_mc=intent.target_mc,
        target_folder_uid=folder_check,
        label=contract.operation_name,
    )
    if intent.action in {"create_folder", "create_file"} and intent.folder_uid == "":
        raise ValueError("folder_uid must be None or a canonical 22-character Keeper Drive UID")

    cmd_name = _drive_object_command_name(intent.action)
    if intent.action == "remove_file":
        assert intent.target_uid is not None
        _verify_drive_record_owned_strict(
            params,
            intent.target_uid,
            label="keeper-drive.v1 remove_record_v3",
            uid_ref=uid_ref or intent.uid_ref,
            resource_type=intent.resource_type,
        )
    elif intent.action == "remove_folder":
        assert intent.target_uid is not None
        _verify_drive_folder_owned_strict(
            params,
            intent.target_uid,
            label="keeper-drive.v1 remove_folder_v3",
            uid_ref=uid_ref or intent.uid_ref,
            resource_type=intent.resource_type,
        )

    drive_fn = getattr(command_cls, cmd_name, None)
    if not callable(drive_fn):
        raise CapabilityError.from_command(
            family=intent.family,
            command=cmd_name,
            reason=(
                f"keeper-drive.v1 {intent.action} requires "
                f"keepercommander.nested_share_folder.{cmd_name}"
            ),
            uid_ref=uid_ref or intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action="upgrade keepercommander to a version with Keeper Drive helpers",
        )

    lease_target = _drive_object_lease_target(intent)
    lease_action = "delete" if intent.action in {"remove_folder", "remove_file"} else "update"
    consume_write_lease(
        lease,
        target_id=lease_target,
        action=lease_action,
        observed_revision=str(observed_revision),
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
    )

    try:
        if intent.action == "remove_file":
            assert intent.target_uid is not None and intent.folder_uid is not None
            return drive_fn(
                params,
                [
                    {
                        "record_uid": intent.target_uid,
                        "folder_uid": intent.folder_uid,
                        "operation_type": "owner-trash",
                    }
                ],
            )
        if intent.action == "remove_folder":
            assert intent.target_uid is not None
            return drive_fn(
                params,
                [{"folder_uid": intent.target_uid, "operation_type": "folder-trash"}],
            )
        if intent.action == "create_folder":
            return drive_fn(
                params,
                folder_name=intent.name,
                parent_uid=intent.folder_uid,
            )
        return drive_fn(
            params,
            title=intent.name,
            record_type="file",
            folder_uid=intent.folder_uid,
        )
    except CapabilityError:
        raise
    except Exception as exc:
        safe_exc = safe_text(redact_command_output(None, str(exc)), mode="plain")
        if intent.action == "remove_file":
            reason = f"keeper-drive.v1 file delete failed: {type(exc).__name__}: {safe_exc}"
            next_action = "verify Commander session has KeeperDrive delete access"
        elif intent.action == "remove_folder":
            reason = f"keeper-drive.v1 folder delete failed: {type(exc).__name__}: {safe_exc}"
            next_action = "verify Commander session has KeeperDrive delete access"
        elif intent.action == "create_folder":
            reason = f"keeper-drive.v1 folder create failed: {type(exc).__name__}: {safe_exc}"
            next_action = "verify Commander session has KeeperDrive write access"
        else:
            reason = f"keeper-drive.v1 file record create failed: {type(exc).__name__}: {safe_exc}"
            next_action = (
                "run Commander sync-down so the destination Keeper Drive folder key "
                "is available; refusing to fall back to vault root"
            )
        raise CapabilityError.from_command(
            family=intent.family,
            command=cmd_name,
            reason=reason,
            uid_ref=uid_ref or intent.uid_ref or "",
            resource_type=intent.resource_type,
            next_action=next_action,
        ) from None


TRANSPORT_DISPATCHERS: Mapping[str, Callable[..., Any]] = MappingProxyType(
    {
        "vault_record_add_sdk": _dispatch_vault_record_add_sdk,
        "vault_record_mutate_sdk": _dispatch_vault_record_mutate_sdk,
        "vault_record_delete_sdk": _dispatch_vault_record_delete_sdk,
        "vault_record_archive_link_sdk": _dispatch_vault_record_archive_link_sdk,
        "vault_batch_markers_sdk": _dispatch_vault_batch_markers_sdk,
        "ksm_app_create_sdk": _dispatch_ksm_app_create_sdk,
        "ksm_app_sdk": _dispatch_ksm_app_sdk,
        "ksm_share_sdk": _dispatch_ksm_share_sdk,
        "ksm_client_sdk": _dispatch_ksm_client_sdk,
        "drive_v3_sdk": _dispatch_drive_v3_sdk,
        "vault_cli": _dispatch_vault_cli,
        "sharing_cli": _dispatch_sharing_cli,
        "sharing_folder_native_sdk": _dispatch_sharing_folder_native_sdk,
    }
)


def dispatch_sealed_transport(
    contract: SealedOperationContract,
    intent: SealedIntent,
    *,
    scope: ImmutableStartupScope,
    params: Any,
    lease: CreateLease | WriteLease | BatchWriteLease,
    canonical_bytes: bytes | None = None,
    run_cmd: Callable[[list[str]], str] | None,
    command_cls: Any | None,
    observed_revision: str | int | Mapping[str, str | int] | None,
    uid_ref: str | None,
) -> Any:
    """Invoke the single typed effect door via the closed ``TRANSPORT_DISPATCHERS`` registry."""
    dispatcher = TRANSPORT_DISPATCHERS.get(contract.transport_kind)
    if dispatcher is None:
        raise ValueError(f"unsupported transport_kind: {contract.transport_kind!r}")
    return dispatcher(
        contract,
        intent,
        scope=scope,
        params=params,
        lease=lease,
        canonical_bytes=canonical_bytes,
        run_cmd=run_cmd,
        command_cls=command_cls,
        observed_revision=observed_revision,
        uid_ref=uid_ref,
    )


__all__ = [
    "TRANSPORT_DISPATCHERS",
    "dispatch_sealed_transport",
]
