"""Holdout tests for the closed gateway-level folder-pin scope witness.

Covers all 20 sealed operation contracts across classic vault, PAM, sharing,
KSM, and Keeper Drive v3, including multi-folder membership, spoofed
``folder_uid``, cache disagreement, stale-membership moves between issuance and
dispatch, cyclic parent chains, HMAC witness binding, and mandatory
``folder_scope_mode`` declaration on every contract.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.providers._gateway import (
    DEFERRED_LEGACY_WRITE_ROUTES,
    SEALED_OPERATION_CONTRACTS,
    AttachmentUploadIntent,
    DriveObjectMutateIntent,
    DriveObjectReadbackSnapshot,
    DriveShareMutateIntent,
    DriveShareReadbackSnapshot,
    FolderScopeMode,
    ImmutableStartupScope,
    IntentAuthorityIssuer,
    KsmAppCreateIntent,
    KsmAppDeleteIntent,
    KsmClientMutateIntent,
    KsmShareMutateIntent,
    PamRotationEditIntent,
    PamRotationScriptAddIntent,
    PamRotationScriptArchiveLinkIntent,
    PamRotationScriptDeleteIntent,
    PamRotationScriptUploadIntent,
    ResultContract,
    SealedOperationContract,
    SharingAclMutateIntent,
    SharingSidecarDeleteIntent,
    VaultFolderCreateIntent,
    VaultFolderDeleteIntent,
    VaultRecordBatchMutateIntent,
    VaultRecordCreateIntent,
    VaultRecordDeleteIntent,
    VaultRecordUpdateIntent,
    acquire_batch_write_lease,
    assert_folder_scope_witness,
    canonical_intent_digest,
    create_shared_folder,
    execute_sealed_operation,
    run_typed_vault_mutation_cmd,
)
from keeper_manifest.providers._gateway._contracts_drive import (
    _drive_canonical_bytes,
    _drive_object_lease_target,
    _precondition_drive_object,
    _precondition_drive_share,
)
from keeper_manifest.providers._gateway._contracts_vault import _precondition_vault_folder_create
from keeper_manifest.providers._write_leases import (
    acquire_create_lease,
    acquire_write_lease,
    mint_provider_evidence,
)

# Synthetic 22-character identifiers (no live tenant UIDs or domains).
PIN = "PinFolderUid0000000001"
CHILD = "ChildFolderUid00000001"
OTHER = "OtherFolderUid00000001"
REC = "RecTargetUid0000000001"
REC_2 = "RecTargetUid0000000002"
ARCHIVE = "ArchiveRecUid000000001"
SCRIPT_REF = "ScriptFileRef000000001"
APP_UID = base64.urlsafe_b64encode(b"ksm-app-uid-0001").rstrip(b"=").decode("ascii")
REC_KSM_1 = base64.urlsafe_b64encode(b"ksm-sec-uid-0001").rstrip(b"=").decode("ascii")
REC_KSM_2 = base64.urlsafe_b64encode(b"ksm-sec-uid-0002").rstrip(b"=").decode("ascii")
SF_KSM_1 = base64.urlsafe_b64encode(b"ksm-sfd-uid-0001").rstrip(b"=").decode("ascii")
SF_KSM_2 = base64.urlsafe_b64encode(b"ksm-sfd-uid-0002").rstrip(b"=").decode("ascii")
UF_KSM_1 = base64.urlsafe_b64encode(b"ksm-ufd-uid-0001").rstrip(b"=").decode("ascii")
DRV_REC_1 = base64.urlsafe_b64encode(b"ksm-drc-uid-0001").rstrip(b"=").decode("ascii")
DRV_REC_2 = base64.urlsafe_b64encode(b"ksm-drc-uid-0002").rstrip(b"=").decode("ascii")
DRV_FLD_1 = base64.urlsafe_b64encode(b"ksm-dfd-uid-0001").rstrip(b"=").decode("ascii")
DRV_FLD_2 = base64.urlsafe_b64encode(b"ksm-dfd-uid-0002").rstrip(b"=").decode("ascii")
CLIENT_ID = "ClientIdToken00000000000001"
ACCOUNT_BYTES = b"\x22" * 16
ACCOUNT_UID = base64.urlsafe_b64encode(ACCOUNT_BYTES).rstrip(b"=").decode("ascii")
ZERO_DIGEST = hashlib.sha256(b"sample-bytes").hexdigest()


def _scope(pin: str | None = PIN) -> ImmutableStartupScope:
    return ImmutableStartupScope(
        tenant_id="t-1",
        mc_context_id="mc-a",
        startup_folder_uid=pin,
    )


def _write_lease(
    uid: str,
    *,
    action: str = "update",
    resource_type: str = "record",
    revision: str = "1",
) -> Any:
    _verified, lease = acquire_write_lease(
        [{"uid": uid, "title": uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=action,  # type: ignore[arg-type]
        tenant_id="t-1",
        mc_context_id="mc-a",
        resource_type=resource_type,
        observed_revision=revision,
        owner_proof=True,
        target_id=uid,
    )
    return lease


def _create_lease(uid_ref: str, *, resource_type: str = "login") -> Any:
    return acquire_create_lease(
        tenant_id="t-1",
        mc_context_id="mc-a",
        resource_type=resource_type,
        uid_ref=uid_ref,
        owner_proof=True,
    )


def _drive_params(
    *,
    memberships: dict[str, set[str]] | None = None,
    folders: dict[str, Any] | None = None,
    subfolder_record_cache: dict[str, set[str]] | None = None,
    extra_records: dict[str, Any] | None = None,
) -> SimpleNamespace:
    default_folders = {
        PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
        CHILD: {"name": "Child", "parent_uid": PIN, "folder_type": 1, "is_owner": True},
        OTHER: {"name": "Other", "parent_uid": None, "folder_type": 1, "is_owner": True},
    }
    rec_map = {REC: {"record_uid": REC, "revision": 1}}
    if extra_records:
        rec_map.update(extra_records)
    ns = SimpleNamespace(
        enterprise_id="t-1",
        mc_context_id="mc-a",
        user="owner@example.invalid",
        account_uid_bytes=ACCOUNT_BYTES,
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in rec_map},
        nested_share_folders=default_folders if folders is None else folders,
        nested_share_records=rec_map,
        nested_share_record_data={},
        nested_share_folder_records={PIN: {REC}} if memberships is None else memberships,
        nested_share_folder_keys={},
    )
    if subfolder_record_cache is not None:
        ns.subfolder_record_cache = subfolder_record_cache
    return ns


def _vault_params(
    *,
    record_uids: tuple[str, ...] = (REC,),
    subfolders: dict[str, set[str]] | None = None,
    folder_cache: dict[str, Any] | None = None,
    shared_folder_cache: dict[str, Any] | None = None,
) -> SimpleNamespace:
    records = {
        uid: {
            "record_uid": uid,
            "revision": 1,
            "version": 3,
            "data_unencrypted": json.dumps({"type": "login", "title": uid, "fields": []}),
        }
        for uid in record_uids
    }
    default_folders = {
        PIN: SimpleNamespace(uid=PIN, name="Pin", type="shared_folder", parent_uid=""),
        CHILD: SimpleNamespace(
            uid=CHILD, name="Child", type="shared_folder_folder", parent_uid=PIN
        ),
        OTHER: SimpleNamespace(uid=OTHER, name="Other", type="shared_folder", parent_uid=""),
    }
    return SimpleNamespace(
        enterprise_id="t-1",
        mc_context_id="mc-a",
        account_uid_bytes=ACCOUNT_BYTES,
        record_cache=records,
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in record_uids},
        record_rotation_cache={},
        folder_cache=default_folders if folder_cache is None else folder_cache,
        subfolder_record_cache={PIN: set(record_uids)} if subfolders is None else subfolders,
        shared_folder_cache={} if shared_folder_cache is None else shared_folder_cache,
        root_folder=SimpleNamespace(type="/", uid=None, subfolders=[PIN, OTHER]),
    )


def _ksm_app_params(
    *,
    secret_memberships: dict[str, set[str]],
    folder_cache: dict[str, Any] | None = None,
    shared_folder_cache: dict[str, Any] | None = None,
    extra_records: dict[str, Any] | None = None,
    nested_share_records: dict[str, Any] | None = None,
    nested_share_folders: dict[str, Any] | None = None,
    nested_share_folder_records: dict[str, set[str]] | None = None,
) -> SimpleNamespace:
    app_rec = {
        "record_uid": APP_UID,
        "version": 5,
        "revision": 1,
        "record_key_unencrypted": b"k" * 32,
        "data_unencrypted": json.dumps({"type": "app", "title": "App"}),
    }
    rec_cache: dict[str, Any] = {APP_UID: app_rec}
    owner_cache: dict[str, Any] = {APP_UID: SimpleNamespace(owner=True)}
    for uid in (REC_KSM_1, REC_KSM_2):
        rec_cache[uid] = {"record_uid": uid, "revision": 1, "version": 3}
        owner_cache[uid] = SimpleNamespace(owner=True)
    if extra_records is not None:
        rec_cache.update(extra_records)
    default_folders = {
        PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
        OTHER: SimpleNamespace(uid=OTHER, name="Other", type="user_folder", parent_uid=""),
    }
    ns = SimpleNamespace(
        enterprise_id="t-1",
        mc_context_id="mc-a",
        account_uid_bytes=ACCOUNT_BYTES,
        record_cache=rec_cache,
        record_owner_cache=owner_cache,
        folder_cache=default_folders if folder_cache is None else folder_cache,
        subfolder_record_cache=secret_memberships,
        shared_folder_cache={} if shared_folder_cache is None else shared_folder_cache,
    )
    if nested_share_records is not None:
        ns.nested_share_records = nested_share_records
    if nested_share_folders is not None:
        ns.nested_share_folders = nested_share_folders
    if nested_share_folder_records is not None:
        ns.nested_share_folder_records = nested_share_folder_records
    return ns


# ---------------------------------------------------------------------------
# 1. Drive share (grant / update / revoke)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["grant", "update", "revoke"])
@pytest.mark.parametrize(
    "case",
    ["other_folder", "unlinked", "root_empty", "multi_folder", "cache_disagreement"],
)
def test_drive_share_rejects_out_of_pin_and_ambiguous_membership(action: str, case: str) -> None:
    sub_cache: dict[str, set[str]] | None = None
    if case == "other_folder":
        memberships: dict[str, set[str]] = {OTHER: {REC}}
    elif case == "unlinked":
        memberships = {}
    elif case == "root_empty":
        memberships = {"": {REC}}
    elif case == "multi_folder":
        memberships = {PIN: {REC}, OTHER: {REC}}
    else:
        memberships = {PIN: {REC}}
        sub_cache = {OTHER: {REC}}

    scope = _scope(PIN)
    params = _drive_params(memberships=memberships, subfolder_record_cache=sub_cache)
    intent = DriveShareMutateIntent(
        action=action,  # type: ignore[arg-type]
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=None if action == "revoke" else 1,
        allow_pending=(action != "revoke"),
    )
    lease = _write_lease(
        REC,
        action="delete" if action == "revoke" else "update",
        resource_type="keeper_drive_share",
    )
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        raise AssertionError("transport must not dispatch on out-of-pin Drive share")

    with pytest.raises(PermissionError):
        _precondition_drive_share(intent, scope, params)
    with pytest.raises(PermissionError):
        authority = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=_drive_canonical_bytes(intent),
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(
                share_record_v3=_boom,
                update_record_access_v3=_boom,
                revoke_record_access_v3=_boom,
            ),
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert dispatches == 0
    assert not lease.consumed


def test_drive_share_allows_record_inside_pinned_subtree() -> None:
    scope = _scope(PIN)
    params = _drive_params(memberships={CHILD: {REC}})
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=1,
    )
    lease = _write_lease(REC, action="update", resource_type="keeper_drive_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    assert authority.folder_scope_witness_digest is not None
    syncs: list[str] = []
    result = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=SimpleNamespace(
            share_record_v3=lambda *_a, **_kw: {
                "success": True,
                "results": [{"record_uid": REC, "success": True, "status": "SUCCESS"}],
            }
        ),
        observed_revision="1",
        refresh_backend_state=lambda _p: syncs.append("sync"),
        readback=lambda _tid, _o, **_kw: DriveShareReadbackSnapshot(
            params=params,
            payload={
                "record_accesses": [
                    {
                        "record_uid": REC,
                        "accessor_name": "recipient@example.invalid",
                        "access_type": "AT_USER",
                        "access_role_type": 1,
                        "owner": False,
                        "inherited": False,
                        "denied_access": False,
                    }
                ]
            },
        ),
    )
    assert syncs == ["sync"]
    assert result.verified is True


# ---------------------------------------------------------------------------
# 2. Drive object (remove_file, remove_folder, create_folder, create_file)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("memberships", [{OTHER: {REC}}, {PIN: {REC}, OTHER: {REC}}, {}])
def test_drive_remove_file_rejects_spoofed_folder_uid(memberships: dict[str, set[str]]) -> None:
    scope = _scope(PIN)
    params = _drive_params(memberships=memberships)
    intent = DriveObjectMutateIntent(action="remove_file", target_uid=REC, folder_uid=PIN)
    lease = _write_lease(
        _drive_object_lease_target(intent), action="delete", resource_type="keeper_drive_object"
    )
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises(PermissionError):
        authority = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=_drive_canonical_bytes(intent),
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(remove_record_v3=_boom),
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )
    assert dispatches == 0
    assert not lease.consumed


def test_drive_remove_folder_issuer_rejects_unrelated_owned_folder() -> None:
    """Issuer-level holdout: unrelated owned Drive folder is refused before dispatch."""
    scope = _scope(PIN)
    params = _drive_params()
    intent = DriveObjectMutateIntent(action="remove_folder", target_uid=OTHER)
    lease = _write_lease(OTHER, action="delete", resource_type="keeper_drive_object")
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises(PermissionError):
        _precondition_drive_object(intent, scope, params)
    with pytest.raises(PermissionError):
        authority = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=_drive_canonical_bytes(intent),
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(remove_folder_v3=_boom),
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )
    assert dispatches == 0
    assert not lease.consumed


def test_drive_remove_folder_allows_in_pin_child_folder() -> None:
    scope = _scope(PIN)
    params = _drive_params()
    intent = DriveObjectMutateIntent(action="remove_folder", target_uid=CHILD)
    lease = _write_lease(CHILD, action="delete", resource_type="keeper_drive_object")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    assert authority.folder_scope_witness_digest is not None

    def _fake_rm(*_a: Any, **_kw: Any) -> dict[str, Any]:
        params.nested_share_folders.pop(CHILD, None)
        return {
            "confirmed": True,
            "preview_results": [{"folder_uid": CHILD, "status": "REMOVE_STATUS_SUCCESS"}],
        }

    syncs: list[str] = []
    result = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=SimpleNamespace(remove_folder_v3=_fake_rm),
        observed_revision="1",
        refresh_backend_state=lambda _p: syncs.append("sync"),
        readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
            params=params, target_uid=str(tid)
        ),
    )
    assert syncs == ["sync"]
    assert result.verified is True


@pytest.mark.parametrize("action", ["create_folder", "create_file"])
@pytest.mark.parametrize("bad_folder", ["", None, OTHER])
def test_drive_create_rejects_out_of_pin_folder(action: str, bad_folder: str | None) -> None:
    scope = _scope(PIN)
    params = _drive_params()
    intent = DriveObjectMutateIntent(action=action, name="Item", folder_uid=bad_folder)  # type: ignore[arg-type]
    lease = _write_lease(
        _drive_object_lease_target(intent), action="update", resource_type="keeper_drive_object"
    )
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=_drive_canonical_bytes(intent),
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="new",
        )
    assert not lease.consumed


# ---------------------------------------------------------------------------
# 3. Classic vault (update, delete, upload, folder delete, batch, folder create)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "intent,lease_action,resource_type",
    [
        (
            VaultRecordUpdateIntent(target_uid=REC, folder_uid=PIN, expected_title="New Title"),
            "update",
            "record",
        ),
        (VaultRecordDeleteIntent(target_uid=REC), "delete", "record"),
        (
            AttachmentUploadIntent(
                target_uid=REC,
                expected_name="a.bin",
                expected_size=12,
                expected_sha256=ZERO_DIGEST,
            ),
            "update",
            "record",
        ),
    ],
)
@pytest.mark.parametrize("subfolders", [{OTHER: {REC}}, {PIN: {REC}, OTHER: {REC}}, {"": {REC}}])
def test_vault_record_mutations_reject_out_of_pin_and_spoofed_folder(
    intent: Any,
    lease_action: str,
    resource_type: str,
    subfolders: dict[str, set[str]],
) -> None:
    scope = _scope(PIN)
    params = _vault_params(subfolders=subfolders)
    lease = _write_lease(REC, action=lease_action, resource_type=resource_type)
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"sample-bytes",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert not lease.consumed


def test_vault_folder_delete_rejects_other_and_allows_child() -> None:
    scope = _scope(PIN)
    params = _vault_params()
    intent_bad = VaultFolderDeleteIntent(target_uid=OTHER)
    lease_bad = _write_lease(OTHER, action="delete", resource_type="folder")
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent_bad,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease_bad,
            observed_revision="1",
        )
    assert not lease_bad.consumed

    from keeper_manifest.providers._gateway import verify_contract_folder_scope

    intent_ok = VaultFolderDeleteIntent(target_uid=CHILD)
    lease_ok = _write_lease(CHILD, action="delete", resource_type="folder")
    params.folder_cache[CHILD].owner = True
    params.account_uid_bytes = ACCOUNT_BYTES
    # Folder ownership uses _pam_shared_folder_owner_uids or record_owner_cache in tests.
    params.record_owner_cache[CHILD] = SimpleNamespace(owner=True)
    witness = verify_contract_folder_scope(
        SEALED_OPERATION_CONTRACTS[VaultFolderDeleteIntent],
        intent_ok,
        scope,
        params,
    )
    assert witness is not None
    assert not lease_ok.consumed


def test_vault_batch_mutate_rejects_one_of_two_outside_pin() -> None:
    scope = _scope(PIN)
    params = _vault_params(
        record_uids=(REC, REC_2),
        subfolders={PIN: {REC}, OTHER: {REC_2}},
    )
    target_uids = tuple(sorted((REC, REC_2)))
    payloads = tuple((uid, json.dumps({"marker": uid})) for uid in target_uids)
    digest = canonical_intent_digest(
        action="batch_update_markers",
        native_uids=target_uids,
        intent={"markers": dict(payloads)},
    )
    ev1 = mint_provider_evidence(
        native_uid=REC,
        tenant_id="t-1",
        mc_context_id="mc-a",
        observed_revision="1",
        owner_proof=True,
        resource_type="record",
    )
    ev2 = mint_provider_evidence(
        native_uid=REC_2,
        tenant_id="t-1",
        mc_context_id="mc-a",
        observed_revision="1",
        owner_proof=True,
        resource_type="record",
    )
    batch_lease = acquire_batch_write_lease(
        native_uids=target_uids,
        evidence_by_uid={REC: ev1, REC_2: ev2},
        action="batch_update_markers",
        resource_type="record",
        observed_revisions={REC: "1", REC_2: "1"},
        intent_digest=digest,
        scope=scope,
    )
    intent = VaultRecordBatchMutateIntent(
        target_uids=target_uids,
        intent_digest=digest,
        expected_marker_payloads=payloads,
    )
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"batch",
            params=params,
            scope=scope,
            lease=batch_lease,
            observed_revision={REC: "1", REC_2: "1"},
        )
    assert not batch_lease.consumed


@pytest.mark.parametrize(
    "bad_path",
    [
        "../Escape",
        "/Other/Sub",
        "Other/Sub",
        "Sub\\Child",
        "/RootOnly",
        "/DupName/Child",
    ],
)
def test_vault_folder_create_rejects_escaping_paths(bad_path: str) -> None:
    scope = _scope(PIN)
    folder_cache = {
        PIN: SimpleNamespace(uid=PIN, name="DupName", type="shared_folder", parent_uid=""),
        OTHER: SimpleNamespace(uid=OTHER, name="DupName", type="shared_folder", parent_uid=""),
    }
    params = _vault_params(folder_cache=folder_cache)
    intent = VaultFolderCreateIntent(path=bad_path, expected_parent_uid=PIN)
    lease = _create_lease(bad_path, resource_type="shared_folder")
    with pytest.raises(PermissionError):
        _precondition_vault_folder_create(intent, scope, params)
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="create",
        )
    with pytest.raises(PermissionError):
        create_shared_folder(
            params=params,
            lease=lease,
            scope=scope,
            command_cls=SimpleNamespace,
            execute_kwargs={"folder": bad_path},
            uid_ref=bad_path,
            target_folder_uid=PIN,
        )
    with pytest.raises(PermissionError):
        run_typed_vault_mutation_cmd(
            verb="mkdir",
            argv=["mkdir", "-sf", bad_path],
            run_cmd=lambda _a: (_ for _ in ()).throw(AssertionError("must not run")),
            lease=lease,
            scope=scope,
            target_id=bad_path,
            resource_type="shared_folder",
            uid_ref=bad_path,
            target_folder_uid=PIN,
            params=params,
        )
    assert not lease.consumed


def test_vault_record_create_rejects_root_and_other_under_pin() -> None:
    scope = _scope(PIN)
    params = _vault_params()
    for bad_folder, allow_root in [("", True), (OTHER, False)]:
        intent = VaultRecordCreateIntent(
            folder_uid=bad_folder,
            record_type="login",
            title="New Rec",
            allow_root=allow_root,
        )
        lease = _create_lease("r.new", resource_type="login")
        with pytest.raises(PermissionError):
            IntentAuthorityIssuer.issue_direct_cli(
                intent,
                canonical_bytes=b"{}",
                params=params,
                scope=scope,
                lease=lease,
                observed_revision="create",
            )
        assert not lease.consumed


# ---------------------------------------------------------------------------
# 4. PAM (all 5 contracts)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "intent",
    [
        PamRotationEditIntent(target_uid=REC, enabled=True),
        PamRotationScriptUploadIntent(
            target_uid=REC,
            expected_name="rot.sh",
            expected_size=12,
            expected_sha256=ZERO_DIGEST,
        ),
        PamRotationScriptDeleteIntent(target_uid=REC, script_file_ref=SCRIPT_REF),
    ],
)
def test_pam_contracts_reject_out_of_pin_target(intent: Any) -> None:
    scope = _scope(PIN)
    params = _vault_params(subfolders={OTHER: {REC}})
    lease = _write_lease(REC, action="update", resource_type="pamUser")
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"sample-bytes",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert not lease.consumed


def test_pam_script_add_folder_scope_witness_rejects_out_of_pin_target() -> None:
    from keeper_manifest.providers._gateway import verify_contract_folder_scope

    scope = _scope(PIN)
    params = _vault_params(subfolders={OTHER: {REC}})
    intent = PamRotationScriptAddIntent(target_uid=REC, script_uid=SCRIPT_REF)
    contract = SEALED_OPERATION_CONTRACTS[PamRotationScriptAddIntent]
    with pytest.raises(PermissionError):
        verify_contract_folder_scope(contract, intent, scope, params)


@pytest.mark.parametrize(
    "subfolders",
    [
        {OTHER: {ARCHIVE}, PIN: {REC}},
        {PIN: {ARCHIVE}, OTHER: {REC}},
    ],
)
def test_pam_archive_link_rejects_archive_or_parent_outside_pin(
    subfolders: dict[str, set[str]],
) -> None:
    scope = _scope(PIN)
    params = _vault_params(record_uids=(REC, ARCHIVE), subfolders=subfolders)
    intent = PamRotationScriptArchiveLinkIntent(
        target_uid=ARCHIVE,
        parent_user_uid=REC,
        script_file_ref=SCRIPT_REF,
        prior_non_fileref_sha256=ZERO_DIGEST,
        expected_script_sha256=ZERO_DIGEST,
    )
    lease = _write_lease(ARCHIVE, action="update", resource_type="archive_record")
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert not lease.consumed


# ---------------------------------------------------------------------------
# 5. Sharing (both contracts, all 6 ACL modes)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "intent",
    [
        SharingAclMutateIntent(
            mode="rndir",
            target_uid=OTHER,
            resource_type="sharing_folder",
            folder_name="Renamed",
        ),
        SharingAclMutateIntent(
            mode="rmdir",
            target_uid=OTHER,
            resource_type="sharing_folder",
        ),
        SharingAclMutateIntent(
            mode="share-folder",
            target_uid=OTHER,
            resource_type="sharing_shared_folder",
            acl_action="grant",
            grantees=("recipient@example.invalid",),
        ),
        SharingAclMutateIntent(
            mode="ksm-share-add",
            target_uid=OTHER,
            resource_type="sharing_shared_folder",
            ksm_app_uid=APP_UID,
            ksm_editable=True,
        ),
        SharingAclMutateIntent(
            mode="share-record-grant",
            target_uid=REC,
            resource_type="sharing_record_share",
            user_email="recipient@example.invalid",
            can_edit=False,
            can_share=False,
        ),
        SharingAclMutateIntent(
            mode="share-record-revoke",
            target_uid=REC,
            resource_type="sharing_record_share",
            user_email="recipient@example.invalid",
        ),
    ],
)
def test_sharing_acl_all_six_modes_reject_out_of_pin_target(intent: SharingAclMutateIntent) -> None:
    scope = _scope(PIN)
    params = _vault_params(subfolders={OTHER: {REC}})
    lease = _write_lease(intent.target_uid, action=intent.lease_action, resource_type="sharing")
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert not lease.consumed


def test_sharing_sidecar_delete_rejects_out_of_pin() -> None:
    scope = _scope(PIN)
    params = _vault_params(subfolders={OTHER: {REC}})
    intent = SharingSidecarDeleteIntent(target_uid=REC)
    lease = _write_lease(REC, action="delete", resource_type="sharing_sidecar")
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert not lease.consumed


# ---------------------------------------------------------------------------
# 6. KSM (share batch rejects 1-of-N outside pin; 3 non-folder-scoped allowed)
# ---------------------------------------------------------------------------


def test_ksm_share_rejects_one_of_two_secrets_outside_pin() -> None:
    scope = _scope(PIN)
    params = _ksm_app_params(secret_memberships={PIN: {REC_KSM_1}, OTHER: {REC_KSM_2}})
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(REC_KSM_1, REC_KSM_2),
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert not lease.consumed


def _make_ksm_share_cmd(
    calls: list[str],
    *,
    shared_uids: tuple[str, ...],
    editable: bool,
    sync_down: Any = None,
) -> SimpleNamespace:
    def _app_info(_p: Any, uid: str) -> list[SimpleNamespace]:
        shares = [SimpleNamespace(secretUid=suid, editable=editable) for suid in shared_uids]
        return [SimpleNamespace(appRecordUid=uid, shares=shares, clients=[])]

    def _share_secret(**_kw: Any) -> None:
        calls.append("share_secret")

    def _add_app_share(*_a: Any, **_kw: Any) -> None:
        calls.append("add_app_share")

    ns = SimpleNamespace(
        get_app_record=lambda p, uid: p.record_cache.get(uid),
        resolve_secret_uids=lambda _p, uids: list(uids),
        get_app_info=_app_info,
        share_secret=_share_secret,
        add_app_share=_add_app_share,
    )
    if sync_down is not None:
        ns.sync_down = sync_down
    return ns


def test_ksm_share_allows_in_pin_shared_folder_full_execute() -> None:
    from keeper_manifest.providers._gateway import (
        KsmShareReadbackSnapshot,
        verify_contract_folder_scope,
    )

    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            SF_KSM_1: SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            ),
            OTHER: SimpleNamespace(uid=OTHER, name="Other", type="user_folder", parent_uid=""),
        },
        shared_folder_cache={SF_KSM_1: {"records": []}},
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(SF_KSM_1,),
        editable=False,
    )
    contract = SEALED_OPERATION_CONTRACTS[KsmShareMutateIntent]
    digest = verify_contract_folder_scope(contract, intent, scope, params)
    expected = hashlib.sha256(
        json.dumps(
            {
                "mode": "batch_targets_in_pin",
                "pin": PIN,
                "target_kind": "typed",
                "targets": [["folder", SF_KSM_1, [PIN]]],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    assert digest == expected

    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    assert authority.folder_scope_witness_digest == expected

    dispatches: list[str] = []
    sync_calls: list[str] = []
    cmd = _make_ksm_share_cmd(
        dispatches,
        shared_uids=(SF_KSM_1,),
        editable=False,
        sync_down=lambda _p: sync_calls.append("sync_down"),
    )
    execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=cmd,
        observed_revision="1",
        readback=lambda _t, _o, **_kw: KsmShareReadbackSnapshot(
            params=params,
            ksm_command=cmd,
            app_info=cmd.get_app_info(params, APP_UID),
        ),
    )
    assert sync_calls == ["sync_down", "sync_down"]
    assert dispatches == ["share_secret"]
    assert lease.consumed


def test_ksm_share_rejects_folder_cache_only_shared_folder() -> None:
    from keepercommander import api as commander_api

    from keeper_manifest.providers._gateway.scope import resolve_ksm_secret_typed_targets

    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            SF_KSM_1: SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            ),
        },
        shared_folder_cache={},
    )
    assert commander_api.is_shared_folder(params, SF_KSM_1) is False
    with pytest.raises(PermissionError, match="shared_folder_cache"):
        resolve_ksm_secret_typed_targets(params, (SF_KSM_1,))

    dispatches: list[str] = []
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(SF_KSM_1,),
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    with pytest.raises(PermissionError, match="shared_folder_cache"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert dispatches == []
    assert not lease.consumed


@pytest.mark.parametrize("with_sync_down_mirrors", [False, True])
def test_ksm_share_allows_in_pin_drive_record_full_execute(with_sync_down_mirrors: bool) -> None:
    from keepercommander.commands.nested_share_folder.helpers import is_nested_share_record

    from keeper_manifest.providers._gateway import (
        KsmShareReadbackSnapshot,
        verify_contract_folder_scope,
    )
    from keeper_manifest.providers._gateway.scope import resolve_ksm_secret_typed_targets

    scope = _scope(PIN)
    extra_records: dict[str, Any] = {}
    sub_cache: dict[str, set[str]] = {}
    if with_sync_down_mirrors:
        extra_records[DRV_REC_1] = {
            "record_uid": DRV_REC_1,
            "revision": 1,
            "version": 3,
            "source": "nested_share_folder",
        }
        sub_cache[PIN] = {DRV_REC_1}
    params = _ksm_app_params(
        secret_memberships=sub_cache,
        extra_records=extra_records,
        nested_share_records={DRV_REC_1: {"record_uid": DRV_REC_1, "revision": 1}},
        nested_share_folders={
            PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
        },
        nested_share_folder_records={PIN: {DRV_REC_1}},
    )
    if not with_sync_down_mirrors:
        params.subfolder_record_cache = None
    assert is_nested_share_record(params, DRV_REC_1) is True
    assert resolve_ksm_secret_typed_targets(params, (DRV_REC_1,)) == (("drive_record", DRV_REC_1),)

    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(DRV_REC_1,),
        editable=False,
    )
    contract = SEALED_OPERATION_CONTRACTS[KsmShareMutateIntent]
    expected = hashlib.sha256(
        json.dumps(
            {
                "mode": "batch_targets_in_pin",
                "pin": PIN,
                "target_kind": "typed",
                "targets": [["drive_record", DRV_REC_1, [PIN]]],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    assert verify_contract_folder_scope(contract, intent, scope, params) == expected

    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    assert authority.folder_scope_witness_digest == expected

    dispatches: list[str] = []
    cmd = _make_ksm_share_cmd(
        dispatches,
        shared_uids=(DRV_REC_1,),
        editable=False,
        sync_down=lambda _p: None,
    )
    execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=cmd,
        observed_revision="1",
        readback=lambda _t, _o, **_kw: KsmShareReadbackSnapshot(
            params=params,
            ksm_command=cmd,
            app_info=cmd.get_app_info(params, APP_UID),
        ),
    )
    assert dispatches == ["share_secret"]
    assert lease.consumed


@pytest.mark.parametrize("with_sync_down_mirror", [False, True])
def test_ksm_share_allows_in_pin_drive_folder_full_execute(with_sync_down_mirror: bool) -> None:
    from keepercommander.commands.nested_share_folder.helpers import is_nested_share_folder

    from keeper_manifest.providers._gateway import (
        KsmShareReadbackSnapshot,
        verify_contract_folder_scope,
    )
    from keeper_manifest.providers._gateway.scope import resolve_ksm_secret_typed_targets

    scope = _scope(PIN)
    folder_cache: dict[str, Any] = {
        PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
    }
    if with_sync_down_mirror:
        folder_cache[DRV_FLD_1] = SimpleNamespace(
            uid=DRV_FLD_1, name="DF1", type="nested_share_folder", parent_uid=PIN
        )
    params = _ksm_app_params(
        secret_memberships={},
        folder_cache=folder_cache,
        nested_share_folders={
            PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
            DRV_FLD_1: {"name": "DF1", "parent_uid": PIN, "folder_type": 1, "is_owner": True},
        },
        nested_share_records={},
        nested_share_folder_records={},
    )
    assert is_nested_share_folder(params, DRV_FLD_1) is True
    assert resolve_ksm_secret_typed_targets(params, (DRV_FLD_1,)) == (("drive_folder", DRV_FLD_1),)

    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(DRV_FLD_1,),
        editable=False,
    )
    contract = SEALED_OPERATION_CONTRACTS[KsmShareMutateIntent]
    expected = hashlib.sha256(
        json.dumps(
            {
                "mode": "batch_targets_in_pin",
                "pin": PIN,
                "target_kind": "typed",
                "targets": [["drive_folder", DRV_FLD_1, [PIN]]],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    assert verify_contract_folder_scope(contract, intent, scope, params) == expected

    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    assert authority.folder_scope_witness_digest == expected

    dispatches: list[str] = []
    cmd = _make_ksm_share_cmd(
        dispatches,
        shared_uids=(DRV_FLD_1,),
        editable=False,
        sync_down=lambda _p: None,
    )
    execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=cmd,
        observed_revision="1",
        readback=lambda _t, _o, **_kw: KsmShareReadbackSnapshot(
            params=params,
            ksm_command=cmd,
            app_info=cmd.get_app_info(params, APP_UID),
        ),
    )
    assert dispatches == ["share_secret"]
    assert lease.consumed


def test_ksm_share_allows_in_pin_mixed_four_kind_batch() -> None:
    from keeper_manifest.providers._gateway import KsmShareReadbackSnapshot

    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={PIN: {REC_KSM_1, DRV_REC_1}},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            SF_KSM_1: SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            ),
            DRV_FLD_1: SimpleNamespace(
                uid=DRV_FLD_1, name="DF1", type="nested_share_folder", parent_uid=PIN
            ),
        },
        shared_folder_cache={SF_KSM_1: {"records": []}},
        extra_records={
            DRV_REC_1: {
                "record_uid": DRV_REC_1,
                "revision": 1,
                "version": 3,
                "source": "nested_share_folder",
            },
        },
        nested_share_records={DRV_REC_1: {"record_uid": DRV_REC_1, "revision": 1}},
        nested_share_folders={
            PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
            DRV_FLD_1: {"name": "DF1", "parent_uid": PIN, "folder_type": 1, "is_owner": True},
        },
        nested_share_folder_records={PIN: {DRV_REC_1}},
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(REC_KSM_1, SF_KSM_1, DRV_REC_1, DRV_FLD_1),
        editable=True,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    expected = hashlib.sha256(
        json.dumps(
            {
                "mode": "batch_targets_in_pin",
                "pin": PIN,
                "target_kind": "typed",
                "targets": [
                    ["drive_folder", DRV_FLD_1, [PIN]],
                    ["drive_record", DRV_REC_1, [PIN]],
                    ["folder", SF_KSM_1, [PIN]],
                    ["record", REC_KSM_1, [PIN]],
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    assert authority.folder_scope_witness_digest == expected

    dispatches: list[str] = []
    cmd = _make_ksm_share_cmd(
        dispatches,
        shared_uids=(REC_KSM_1, SF_KSM_1, DRV_REC_1, DRV_FLD_1),
        editable=True,
        sync_down=lambda _p: None,
    )
    execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=cmd,
        observed_revision="1",
        readback=lambda _t, _o, **_kw: KsmShareReadbackSnapshot(
            params=params,
            ksm_command=cmd,
            app_info=cmd.get_app_info(params, APP_UID),
        ),
    )
    assert dispatches == ["share_secret"]
    assert lease.consumed


@pytest.mark.parametrize(
    "secret_uids",
    [
        (DRV_REC_2,),
        (DRV_FLD_2,),
        (REC_KSM_1, DRV_REC_2),
        (REC_KSM_1, SF_KSM_1, DRV_REC_1, DRV_FLD_2),
    ],
)
def test_ksm_share_rejects_out_of_pin_drive_targets_and_mixed_batch(
    secret_uids: tuple[str, ...],
) -> None:
    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={PIN: {REC_KSM_1, DRV_REC_1}, OTHER: {DRV_REC_2}},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            OTHER: SimpleNamespace(uid=OTHER, name="Other", type="user_folder", parent_uid=""),
            SF_KSM_1: SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            ),
        },
        shared_folder_cache={SF_KSM_1: {"records": []}},
        nested_share_records={
            DRV_REC_1: {"record_uid": DRV_REC_1, "revision": 1},
            DRV_REC_2: {"record_uid": DRV_REC_2, "revision": 1},
        },
        nested_share_folders={
            PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
            OTHER: {"name": "Other", "parent_uid": None, "folder_type": 1, "is_owner": True},
            DRV_FLD_2: {"name": "DF2", "parent_uid": OTHER, "folder_type": 1, "is_owner": True},
        },
        nested_share_folder_records={PIN: {DRV_REC_1}, OTHER: {DRV_REC_2}},
    )
    dispatches: list[str] = []
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=secret_uids,
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert dispatches == []
    assert not lease.consumed


@pytest.mark.parametrize("target_kind", ["drive_record", "drive_folder"])
def test_ksm_share_stale_drive_parent_move_after_issue_aborts(target_kind: str) -> None:
    from keeper_manifest.providers._gateway import KsmShareReadbackSnapshot

    scope = _scope(PIN)
    uid = DRV_REC_1 if target_kind == "drive_record" else DRV_FLD_1
    params = _ksm_app_params(
        secret_memberships={PIN: {DRV_REC_1}} if target_kind == "drive_record" else {},
        nested_share_records=(
            {DRV_REC_1: {"record_uid": DRV_REC_1, "revision": 1}}
            if target_kind == "drive_record"
            else {}
        ),
        nested_share_folders={
            PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
            OTHER: {"name": "Other", "parent_uid": None, "folder_type": 1, "is_owner": True},
            **(
                {DRV_FLD_1: {"name": "DF1", "parent_uid": PIN, "folder_type": 1, "is_owner": True}}
                if target_kind == "drive_folder"
                else {}
            ),
        },
        nested_share_folder_records={PIN: {DRV_REC_1}} if target_kind == "drive_record" else {},
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(uid,),
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    def _sync_move_out(p: Any) -> None:
        if target_kind == "drive_record":
            p.nested_share_folder_records = {OTHER: {DRV_REC_1}}
            p.subfolder_record_cache = {OTHER: {DRV_REC_1}}
        else:
            p.nested_share_folders[DRV_FLD_1]["parent_uid"] = OTHER

    dispatches: list[str] = []
    cmd = _make_ksm_share_cmd(
        dispatches,
        shared_uids=(uid,),
        editable=False,
        sync_down=_sync_move_out,
    )
    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="1",
            readback=lambda _t, _o, **_kw: KsmShareReadbackSnapshot(
                params=params,
                ksm_command=cmd,
                app_info=cmd.get_app_info(params, APP_UID),
            ),
        )
    assert dispatches == []
    assert not lease.consumed


def test_ksm_share_rejects_drive_record_membership_disagreement() -> None:
    from keeper_manifest.providers._gateway.scope import resolve_ksm_secret_typed_targets

    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={OTHER: {DRV_REC_1}},
        nested_share_records={DRV_REC_1: {"record_uid": DRV_REC_1, "revision": 1}},
        nested_share_folders={
            PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
            OTHER: {"name": "Other", "parent_uid": None, "folder_type": 1, "is_owner": True},
        },
        nested_share_folder_records={PIN: {DRV_REC_1}},
    )
    with pytest.raises(PermissionError, match="disagree on live record membership"):
        resolve_ksm_secret_typed_targets(params, (DRV_REC_1,))

    dispatches: list[str] = []
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(DRV_REC_1,),
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    with pytest.raises(PermissionError, match="disagree on live record membership"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert dispatches == []
    assert not lease.consumed


def test_ksm_share_nested_only_resolver_parity_with_commander() -> None:
    from keepercommander.commands.nested_share_folder.helpers import (
        is_nested_share_folder,
        is_nested_share_record,
    )

    from keeper_manifest.providers._gateway.scope import resolve_ksm_secret_typed_targets

    rec_only = SimpleNamespace(nested_share_records={DRV_REC_1: {"record_uid": DRV_REC_1}})
    fld_only = SimpleNamespace(nested_share_folders={DRV_FLD_1: {"parent_uid": PIN}})
    assert is_nested_share_record(rec_only, DRV_REC_1) is True
    assert resolve_ksm_secret_typed_targets(rec_only, (DRV_REC_1,)) == (
        ("drive_record", DRV_REC_1),
    )
    assert is_nested_share_folder(fld_only, DRV_FLD_1) is True
    assert resolve_ksm_secret_typed_targets(fld_only, (DRV_FLD_1,)) == (
        ("drive_folder", DRV_FLD_1),
    )


def test_ksm_share_allows_in_pin_mixed_record_and_shared_folder_batch() -> None:
    from keeper_manifest.providers._gateway import KsmShareReadbackSnapshot

    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={PIN: {REC_KSM_1}},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            SF_KSM_1: SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            ),
            OTHER: SimpleNamespace(uid=OTHER, name="Other", type="user_folder", parent_uid=""),
        },
        shared_folder_cache={SF_KSM_1: {"records": []}},
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(REC_KSM_1, SF_KSM_1),
        editable=True,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    expected = hashlib.sha256(
        json.dumps(
            {
                "mode": "batch_targets_in_pin",
                "pin": PIN,
                "target_kind": "typed",
                "targets": [
                    ["folder", SF_KSM_1, [PIN]],
                    ["record", REC_KSM_1, [PIN]],
                ],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    assert authority.folder_scope_witness_digest == expected

    dispatches: list[str] = []
    cmd = _make_ksm_share_cmd(
        dispatches,
        shared_uids=(REC_KSM_1, SF_KSM_1),
        editable=True,
        sync_down=lambda _p: None,
    )
    execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=cmd,
        observed_revision="1",
        readback=lambda _t, _o, **_kw: KsmShareReadbackSnapshot(
            params=params,
            ksm_command=cmd,
            app_info=cmd.get_app_info(params, APP_UID),
        ),
    )
    assert dispatches == ["share_secret"]
    assert lease.consumed


@pytest.mark.parametrize("secret_uids", [(SF_KSM_2,), (REC_KSM_1, SF_KSM_2)])
def test_ksm_share_rejects_out_of_pin_shared_folder_and_mixed_batch(
    secret_uids: tuple[str, ...],
) -> None:
    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={PIN: {REC_KSM_1}},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            OTHER: SimpleNamespace(uid=OTHER, name="Other", type="user_folder", parent_uid=""),
            SF_KSM_2: SimpleNamespace(
                uid=SF_KSM_2, name="SF2", type="shared_folder", parent_uid=OTHER
            ),
        },
        shared_folder_cache={SF_KSM_2: {"records": []}},
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=secret_uids,
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert not lease.consumed


@pytest.mark.parametrize(
    "collision_mode",
    [
        "record_cache_and_shared_folder_cache",
        "record_cache_and_folder_cache",
        "subfolder_record_cache_and_shared_folder_cache",
        "shared_folder_records_self_collision",
        "record_cache_and_nested_share_records",
        "record_cache_and_nested_share_folders",
        "shared_folder_cache_and_nested_share_folders",
        "shared_folder_cache_and_nested_share_records",
        "folder_cache_and_nested_share_records",
        "folder_cache_and_nested_share_folders",
        "nested_share_records_and_nested_share_folders",
        "shared_folder_records_and_nested_share_records",
        "shared_folder_cache_and_nested_share_folder_records",
        "record_cache_and_nested_share_folder_records",
        "nested_share_folder_records_and_nested_share_folders",
    ],
)
def test_ksm_share_rejects_cross_kind_cache_collision(collision_mode: str) -> None:
    scope = _scope(PIN)
    folder_cache = {
        PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
    }
    subfolders: dict[str, set[str]] = {}
    sf_cache: dict[str, Any] = {}
    extra_records: dict[str, Any] = {}
    nsf_records: dict[str, Any] = {}
    nsf_folders: dict[str, Any] = {
        PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
    }
    nsf_folder_records: dict[str, set[str]] = {}
    if collision_mode == "record_cache_and_shared_folder_cache":
        folder_cache[SF_KSM_1] = SimpleNamespace(
            uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
        )
        extra_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1, "version": 3}
        sf_cache[SF_KSM_1] = {"records": []}
    elif collision_mode == "record_cache_and_folder_cache":
        folder_cache[SF_KSM_1] = SimpleNamespace(
            uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
        )
        extra_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1, "version": 3}
    elif collision_mode == "subfolder_record_cache_and_shared_folder_cache":
        folder_cache[SF_KSM_1] = SimpleNamespace(
            uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
        )
        subfolders[PIN] = {SF_KSM_1}
        sf_cache[SF_KSM_1] = {"records": []}
    elif collision_mode == "shared_folder_records_self_collision":
        folder_cache[SF_KSM_1] = SimpleNamespace(
            uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
        )
        sf_cache[SF_KSM_1] = {"records": [SF_KSM_1]}
    elif collision_mode == "record_cache_and_nested_share_records":
        extra_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1, "version": 3}
        nsf_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1}
        nsf_folder_records[PIN] = {SF_KSM_1}
    elif collision_mode == "record_cache_and_nested_share_folders":
        extra_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1, "version": 3}
        nsf_folders[SF_KSM_1] = {"name": "DF", "parent_uid": PIN, "folder_type": 1}
    elif collision_mode == "shared_folder_cache_and_nested_share_folders":
        sf_cache[SF_KSM_1] = {"records": []}
        nsf_folders[SF_KSM_1] = {"name": "DF", "parent_uid": PIN, "folder_type": 1}
    elif collision_mode == "shared_folder_cache_and_nested_share_records":
        sf_cache[SF_KSM_1] = {"records": []}
        nsf_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1}
        nsf_folder_records[PIN] = {SF_KSM_1}
    elif collision_mode == "folder_cache_and_nested_share_records":
        folder_cache[SF_KSM_1] = SimpleNamespace(
            uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
        )
        nsf_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1}
        nsf_folder_records[PIN] = {SF_KSM_1}
    elif collision_mode == "folder_cache_and_nested_share_folders":
        folder_cache[SF_KSM_1] = SimpleNamespace(
            uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
        )
        nsf_folders[SF_KSM_1] = {"name": "DF", "parent_uid": PIN, "folder_type": 1}
    elif collision_mode == "nested_share_records_and_nested_share_folders":
        nsf_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1}
        nsf_folders[SF_KSM_1] = {"name": "DF", "parent_uid": PIN, "folder_type": 1}
        nsf_folder_records[PIN] = {SF_KSM_1}
    elif collision_mode == "shared_folder_records_and_nested_share_records":
        sf_cache[PIN] = {"records": [SF_KSM_1]}
        nsf_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1}
        nsf_folder_records[PIN] = {SF_KSM_1}
    elif collision_mode == "shared_folder_cache_and_nested_share_folder_records":
        sf_cache[SF_KSM_1] = {"records": []}
        nsf_folder_records[PIN] = {SF_KSM_1}
    elif collision_mode == "record_cache_and_nested_share_folder_records":
        extra_records[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1, "version": 3}
        nsf_folder_records[PIN] = {SF_KSM_1}
    else:
        nsf_folders[SF_KSM_1] = {"name": "DF", "parent_uid": PIN, "folder_type": 1}
        nsf_folder_records[PIN] = {SF_KSM_1}
    params = _ksm_app_params(
        secret_memberships=subfolders,
        folder_cache=folder_cache,
        shared_folder_cache=sf_cache,
        extra_records=extra_records,
        nested_share_records=nsf_records,
        nested_share_folders=nsf_folders,
        nested_share_folder_records=nsf_folder_records,
    )
    dispatches: list[str] = []
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(SF_KSM_1,),
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    with pytest.raises(PermissionError, match="cross-kind cache collision"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert dispatches == []
    assert not lease.consumed


@pytest.mark.parametrize("mirror_kind", ["record_cache_orphan", "folder_cache_orphan"])
def test_ksm_share_rejects_orphan_nested_share_mirrors(mirror_kind: str) -> None:
    from keeper_manifest.providers._gateway.scope import resolve_ksm_secret_typed_targets

    if mirror_kind == "record_cache_orphan":
        params = _ksm_app_params(
            secret_memberships={},
            extra_records={
                DRV_REC_1: {
                    "record_uid": DRV_REC_1,
                    "revision": 1,
                    "version": 3,
                    "source": "nested_share_folder",
                },
            },
            nested_share_records={},
            nested_share_folders={},
            nested_share_folder_records={},
        )
        uid = DRV_REC_1
    else:
        params = _ksm_app_params(
            secret_memberships={},
            folder_cache={
                PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
                DRV_FLD_1: SimpleNamespace(
                    uid=DRV_FLD_1, name="DF1", type="nested_share_folder", parent_uid=PIN
                ),
            },
            nested_share_records={},
            nested_share_folders={},
            nested_share_folder_records={},
        )
        uid = DRV_FLD_1
    with pytest.raises(PermissionError, match="without nested_share_"):
        resolve_ksm_secret_typed_targets(params, (uid,))


def test_ksm_share_stale_shared_folder_parent_move_after_issue_aborts() -> None:
    from keeper_manifest.providers._gateway import KsmShareReadbackSnapshot

    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            OTHER: SimpleNamespace(uid=OTHER, name="Other", type="user_folder", parent_uid=""),
            SF_KSM_1: SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            ),
        },
        shared_folder_cache={SF_KSM_1: {"records": []}},
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(SF_KSM_1,),
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    dispatches: list[str] = []

    def _sync_move_out(p: Any) -> None:
        p.folder_cache[SF_KSM_1].parent_uid = OTHER

    cmd = _make_ksm_share_cmd(
        dispatches,
        shared_uids=(SF_KSM_1,),
        editable=False,
        sync_down=_sync_move_out,
    )
    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="1",
            readback=lambda _t, _o, **_kw: KsmShareReadbackSnapshot(
                params=params,
                ksm_command=cmd,
                app_info=cmd.get_app_info(params, APP_UID),
            ),
        )
    assert dispatches == []
    assert not lease.consumed


@pytest.mark.parametrize(
    "flip",
    [
        "folder_to_record",
        "record_to_folder",
        "drive_record_to_record",
        "drive_record_to_drive_folder",
        "drive_folder_to_folder",
    ],
)
def test_ksm_share_kind_flip_between_issue_and_dispatch_aborts(flip: str) -> None:
    from keeper_manifest.providers._gateway import KsmShareReadbackSnapshot

    scope = _scope(PIN)
    if flip == "folder_to_record":
        params = _ksm_app_params(
            secret_memberships={},
            folder_cache={
                PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
                SF_KSM_1: SimpleNamespace(
                    uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
                ),
            },
            shared_folder_cache={SF_KSM_1: {"records": []}},
        )

        def _sync_flip(p: Any) -> None:
            p.folder_cache.pop(SF_KSM_1, None)
            p.shared_folder_cache.pop(SF_KSM_1, None)
            p.record_cache[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1, "version": 3}
            p.subfolder_record_cache = {PIN: {SF_KSM_1}}
    elif flip == "record_to_folder":
        params = _ksm_app_params(
            secret_memberships={PIN: {SF_KSM_1}},
            folder_cache={
                PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            },
            shared_folder_cache={},
            extra_records={SF_KSM_1: {"record_uid": SF_KSM_1, "revision": 1, "version": 3}},
        )

        def _sync_flip(p: Any) -> None:
            p.record_cache.pop(SF_KSM_1, None)
            p.subfolder_record_cache = {}
            p.folder_cache[SF_KSM_1] = SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            )
            p.shared_folder_cache = {SF_KSM_1: {"records": []}}
    elif flip == "drive_record_to_record":
        params = _ksm_app_params(
            secret_memberships={PIN: {SF_KSM_1}},
            nested_share_records={SF_KSM_1: {"record_uid": SF_KSM_1, "revision": 1}},
            nested_share_folders={
                PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
            },
            nested_share_folder_records={PIN: {SF_KSM_1}},
        )

        def _sync_flip(p: Any) -> None:
            p.nested_share_records.pop(SF_KSM_1, None)
            p.nested_share_folder_records = {}
            p.record_cache[SF_KSM_1] = {"record_uid": SF_KSM_1, "revision": 1, "version": 3}
            p.subfolder_record_cache = {PIN: {SF_KSM_1}}
    elif flip == "drive_record_to_drive_folder":
        params = _ksm_app_params(
            secret_memberships={PIN: {SF_KSM_1}},
            nested_share_records={SF_KSM_1: {"record_uid": SF_KSM_1, "revision": 1}},
            nested_share_folders={
                PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
            },
            nested_share_folder_records={PIN: {SF_KSM_1}},
        )

        def _sync_flip(p: Any) -> None:
            p.nested_share_records.pop(SF_KSM_1, None)
            p.nested_share_folder_records = {}
            p.subfolder_record_cache = {}
            p.nested_share_folders[SF_KSM_1] = {
                "name": "DF",
                "parent_uid": PIN,
                "folder_type": 1,
                "is_owner": True,
            }
    else:
        params = _ksm_app_params(
            secret_memberships={},
            folder_cache={
                PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
                SF_KSM_1: SimpleNamespace(
                    uid=SF_KSM_1, name="DF1", type="nested_share_folder", parent_uid=PIN
                ),
            },
            shared_folder_cache={},
            nested_share_records={},
            nested_share_folders={
                PIN: {"name": "Pin", "parent_uid": None, "folder_type": 1, "is_owner": True},
                SF_KSM_1: {"name": "DF1", "parent_uid": PIN, "folder_type": 1, "is_owner": True},
            },
            nested_share_folder_records={},
        )

        def _sync_flip(p: Any) -> None:
            p.nested_share_folders.pop(SF_KSM_1, None)
            p.folder_cache[SF_KSM_1] = SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            )
            p.shared_folder_cache = {SF_KSM_1: {"records": []}}

    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(SF_KSM_1,),
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    dispatches: list[str] = []
    cmd = _make_ksm_share_cmd(
        dispatches,
        shared_uids=(SF_KSM_1,),
        editable=False,
        sync_down=_sync_flip,
    )
    with pytest.raises(PermissionError, match="witness digest mismatch"):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="1",
            readback=lambda _t, _o, **_kw: KsmShareReadbackSnapshot(
                params=params,
                ksm_command=cmd,
                app_info=cmd.get_app_info(params, APP_UID),
            ),
        )
    assert dispatches == []
    assert not lease.consumed


@pytest.mark.parametrize("folder_type", ["user_folder", "shared_folder_folder"])
def test_ksm_share_rejects_non_shared_regular_folder_target(folder_type: str) -> None:
    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="shared_folder", parent_uid=""),
            UF_KSM_1: SimpleNamespace(uid=UF_KSM_1, name="UF1", type=folder_type, parent_uid=PIN),
        },
        shared_folder_cache={},
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(UF_KSM_1,),
        editable=False,
    )
    lease = _write_lease(APP_UID, action="update", resource_type="ksm_share")
    with pytest.raises(PermissionError, match="non-shared folder"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b"{}",
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="1",
        )
    assert not lease.consumed


def test_ksm_share_rejects_unknown_and_conflicting_folder_node_and_direct_record_path() -> None:
    from keeper_manifest.providers._gateway.scope import resolve_ksm_secret_typed_targets

    scope = _scope(PIN)
    params = _ksm_app_params(
        secret_memberships={},
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", type="user_folder", parent_uid=""),
            SF_KSM_1: SimpleNamespace(
                uid=SF_KSM_1, name="SF1", type="shared_folder", parent_uid=PIN
            ),
            UF_KSM_1: SimpleNamespace(uid=UF_KSM_1, name="UF1", type="user_folder", parent_uid=PIN),
        },
        shared_folder_cache={SF_KSM_1: {"records": []}, UF_KSM_1: {"records": []}},
    )
    # Contradictory shared_folder_cache vs folder_cache.type="user_folder" fails closed.
    with pytest.raises(PermissionError, match="conflicting folder_cache type"):
        resolve_ksm_secret_typed_targets(params, (UF_KSM_1,))
    # Unknown UID absent from all caches fails closed.
    with pytest.raises(PermissionError, match="absent from live"):
        resolve_ksm_secret_typed_targets(params, (SF_KSM_2,))
    # Duplicate UID fails closed.
    with pytest.raises(PermissionError, match="duplicate"):
        resolve_ksm_secret_typed_targets(params, (SF_KSM_1, SF_KSM_1))
    # Direct classic "record" witness path still rejects a shared folder UID.
    with pytest.raises(PermissionError):
        assert_folder_scope_witness(
            scope,
            params,
            mode=FolderScopeMode.BATCH_TARGETS_IN_PIN,
            target_kind="record",
            target_uids=(SF_KSM_1,),
        )
    # Pseudo kind "ksm_secret" cannot be passed directly to assert_folder_scope_witness.
    with pytest.raises(PermissionError, match="unsupported folder scope target_kind"):
        assert_folder_scope_witness(
            scope,
            params,
            mode=FolderScopeMode.BATCH_TARGETS_IN_PIN,
            target_kind="ksm_secret",
            target_uids=(SF_KSM_1,),
        )
    # Non-shared folder UID passed via typed_targets directly with conflicting inputs rejected.
    with pytest.raises(PermissionError, match="not both"):
        assert_folder_scope_witness(
            scope,
            params,
            mode=FolderScopeMode.BATCH_TARGETS_IN_PIN,
            target_kind="typed",
            target_uids=(SF_KSM_1,),
            typed_targets=(("folder", SF_KSM_1),),
        )


def test_ksm_non_folder_scoped_operations_allowed_under_pin() -> None:
    scope = _scope(PIN)
    params = _ksm_app_params(secret_memberships={})

    create_intent = KsmAppCreateIntent(name="MyApp")
    create_lease = _create_lease("MyApp", resource_type="ksm_app")
    create_auth = IntentAuthorityIssuer.issue_direct_cli(
        create_intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=create_lease,
        observed_revision="create",
    )
    assert create_auth.folder_scope_witness_digest is None

    delete_intent = KsmAppDeleteIntent(target_uid=APP_UID)
    delete_lease = _write_lease(APP_UID, action="delete", resource_type="ksm_app")
    delete_auth = IntentAuthorityIssuer.issue_direct_cli(
        delete_intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=delete_lease,
        observed_revision="1",
    )
    assert delete_auth.folder_scope_witness_digest is None

    client_intent = KsmClientMutateIntent(action="add", target_uid=APP_UID, count=1)
    client_lease = _write_lease(APP_UID, action="update", resource_type="ksm_client")
    client_auth = IntentAuthorityIssuer.issue_direct_cli(
        client_intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=client_lease,
        observed_revision="1",
    )
    assert client_auth.folder_scope_witness_digest is None


# ---------------------------------------------------------------------------
# 7. Stale-membership, cycles, depth overflow, HMAC tamper, completeness
# ---------------------------------------------------------------------------


def test_stale_membership_move_after_issue_aborts_before_dispatch() -> None:
    scope = _scope(PIN)
    params = _drive_params(memberships={PIN: {REC}})
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=1,
    )
    lease = _write_lease(REC, action="update", resource_type="keeper_drive_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    # Move record out of pin after issuance and before execute_sealed_operation.
    params.nested_share_folder_records = {OTHER: {REC}}
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(share_record_v3=_boom),
            observed_revision="1",
            readback=lambda _t, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert dispatches == 0
    assert not lease.consumed


def test_stale_subtree_reparent_between_issue_and_dispatch_aborts() -> None:
    scope = _scope(PIN)
    params = _vault_params(subfolders={CHILD: {REC}})
    intent = VaultRecordDeleteIntent(target_uid=REC)
    lease = _write_lease(REC, action="delete", resource_type="record")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    # Reparent CHILD from PIN to OTHER after issuance.
    params.folder_cache[CHILD].parent_uid = OTHER
    dispatches = 0
    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            run_cmd=lambda _a: (_ for _ in ()).throw(AssertionError("must not dispatch")),
            observed_revision="1",
            readback=lambda _t, _o, **_kw: params,
        )
    assert dispatches == 0
    assert not lease.consumed


def test_cyclic_parent_chain_and_depth_overflow_fail_closed() -> None:
    scope = _scope(PIN)
    node_a = "CycleNodeA000000000001"
    node_b = "CycleNodeB000000000001"
    params = _vault_params(
        folder_cache={
            PIN: SimpleNamespace(uid=PIN, name="Pin", parent_uid=""),
            node_a: SimpleNamespace(uid=node_a, name="A", parent_uid=node_b),
            node_b: SimpleNamespace(uid=node_b, name="B", parent_uid=node_a),
        },
        subfolders={node_a: {REC}},
    )
    with pytest.raises(PermissionError):
        assert_folder_scope_witness(
            scope,
            params,
            mode=FolderScopeMode.TARGET_IN_PIN,
            target_kind="record",
            target_uids=(REC,),
        )

    # Depth overflow (>64 ancestors ending at PIN).
    deep_folders: dict[str, Any] = {PIN: SimpleNamespace(uid=PIN, name="Pin", parent_uid="")}
    prev = PIN
    for idx in range(70):
        cur = f"DeepNode{idx:014d}"
        deep_folders[cur] = SimpleNamespace(uid=cur, name=cur, parent_uid=prev)
        prev = cur
    deep_params = _vault_params(folder_cache=deep_folders, subfolders={prev: {REC}})
    with pytest.raises(PermissionError):
        assert_folder_scope_witness(
            scope,
            deep_params,
            mode=FolderScopeMode.TARGET_IN_PIN,
            target_kind="record",
            target_uids=(REC,),
        )


def test_tampered_witness_digest_fails_hmac_verification() -> None:
    scope = _scope(PIN)
    params = _drive_params(memberships={PIN: {REC}})
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=1,
    )
    lease = _write_lease(REC, action="update", resource_type="keeper_drive_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    with pytest.raises(PermissionError, match="integrity MAC mismatch"):
        replace(authority, folder_scope_witness_digest="0" * 64)


def test_contract_omitting_folder_scope_mode_fails_with_type_error() -> None:
    with pytest.raises(TypeError, match="folder_scope_mode"):
        SealedOperationContract(  # type: ignore[call-arg]
            intent_type=VaultRecordDeleteIntent,
            operation_name="test.missing",
            result_contract=ResultContract.SILENT_MUTATION,
            transport_kind="vault_cli",
            lease_kind="write",
            verb="noop",
            build_command=lambda _i: ("noop",),
            verify_precondition=lambda _i, _s, _p: None,
            resolve_target_id=lambda _i, _o: REC,
            verify_raw_readback=lambda _i, _s, _t, _r: None,
        )
    with pytest.raises(ValueError, match="non_folder_scope_reason"):
        SealedOperationContract(
            intent_type=VaultRecordDeleteIntent,
            operation_name="test.empty_reason",
            result_contract=ResultContract.SILENT_MUTATION,
            transport_kind="vault_cli",
            lease_kind="write",
            verb="noop",
            build_command=lambda _i: ("noop",),
            verify_precondition=lambda _i, _s, _p: None,
            resolve_target_id=lambda _i, _o: REC,
            verify_raw_readback=lambda _i, _s, _t, _r: None,
            folder_scope_mode=FolderScopeMode.NON_FOLDER_SCOPED,
            non_folder_scope_reason="   ",
        )


def test_all_twenty_contracts_declare_closed_folder_scope_policy() -> None:
    assert len(SEALED_OPERATION_CONTRACTS) == 20
    assert len(DEFERRED_LEGACY_WRITE_ROUTES) == 4
    non_folder_scoped = {
        intent_cls
        for intent_cls, contract in SEALED_OPERATION_CONTRACTS.items()
        if contract.folder_scope_mode is FolderScopeMode.NON_FOLDER_SCOPED
    }
    assert non_folder_scoped == {KsmAppCreateIntent, KsmAppDeleteIntent, KsmClientMutateIntent}
    for contract in SEALED_OPERATION_CONTRACTS.values():
        assert isinstance(contract.folder_scope_mode, FolderScopeMode)
        if contract.folder_scope_mode is FolderScopeMode.NON_FOLDER_SCOPED:
            assert contract.non_folder_scope_reason and contract.non_folder_scope_reason.strip()
        elif contract.folder_scope_mode is FolderScopeMode.CREATE_IN_PIN:
            assert callable(contract.declared_folder_uid)
        else:
            assert callable(contract.resolve_folder_scope)


# ---------------------------------------------------------------------------
# 8. Witness freshness TOCTOU holdouts (pre-dispatch backend refresh)
# ---------------------------------------------------------------------------


def test_witness_freshness_stale_drive_membership_refreshes_and_rejects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep params.nested_share_folder_records stale at PIN while backend moves to OTHER."""
    from keeper_manifest.providers import _commander_facade

    scope = _scope(PIN)
    params = _drive_params(memberships={PIN: {REC}})
    backend_state = {"memberships": {PIN: {REC}}}
    sync_calls: list[str] = []

    def _sync_down(p: Any) -> None:
        sync_calls.append("sync_down")
        p.nested_share_folder_records = {k: set(v) for k, v in backend_state["memberships"].items()}

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=_sync_down),
    )
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=1,
    )
    lease = _write_lease(REC, action="update", resource_type="keeper_drive_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    # Another actor moves the record on the backend while local params cache stays stale at PIN.
    backend_state["memberships"] = {OTHER: {REC}}
    assert params.nested_share_folder_records == {PIN: {REC}}

    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(share_record_v3=_boom),
            observed_revision="1",
            readback=lambda _t, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert sync_calls == ["sync_down"]
    assert dispatches == 0
    assert not lease.consumed


@pytest.mark.parametrize("owner_mode", ["false", "missing"])
def test_witness_freshness_stale_cached_owner_loss_aborts(
    monkeypatch: pytest.MonkeyPatch,
    owner_mode: str,
) -> None:
    """Keep record_owner_cache stale at owner=True while backend sync drops ownership."""
    from keeper_manifest.core.errors import OwnershipError
    from keeper_manifest.providers import _commander_facade

    scope = _scope(PIN)
    params = _drive_params(memberships={PIN: {REC}})
    sync_calls: list[str] = []

    def _sync_down(p: Any) -> None:
        sync_calls.append("sync_down")
        if owner_mode == "false":
            p.record_owner_cache = {REC: SimpleNamespace(owner=False)}
        else:
            p.record_owner_cache = {}

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=_sync_down),
    )
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=1,
    )
    lease = _write_lease(REC, action="update", resource_type="keeper_drive_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )
    assert params.record_owner_cache[REC].owner is True

    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises((OwnershipError, PermissionError)):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(share_record_v3=_boom),
            observed_revision="1",
            readback=lambda _t, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert sync_calls == ["sync_down"]
    assert dispatches == 0
    assert not lease.consumed


def test_witness_freshness_mc_context_switch_during_refresh_aborts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Switch MC context during pre-dispatch refresh and verify fail-closed rejection."""
    from keeper_manifest.providers import _commander_facade

    scope = _scope(PIN)
    params = _drive_params(memberships={PIN: {REC}})
    sync_calls: list[str] = []

    def _sync_down(p: Any) -> None:
        sync_calls.append("sync_down")
        p.mc_context_id = "mc-other"

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=_sync_down),
    )
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=1,
    )
    lease = _write_lease(REC, action="update", resource_type="keeper_drive_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(share_record_v3=_boom),
            observed_revision="1",
            readback=lambda _t, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert sync_calls == ["sync_down"]
    assert dispatches == 0
    assert not lease.consumed


@pytest.mark.parametrize("hook_mode", ["missing_api", "sessionless_real_api", "sync_raises"])
def test_witness_freshness_missing_or_failing_refresh_hook_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    hook_mode: str,
) -> None:
    """Pinned mutations must never skip backend refresh when hook is absent or fails."""
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers import _commander_facade

    scope = _scope(PIN)
    params = _drive_params(memberships={PIN: {REC}})
    if hook_mode == "missing_api":
        monkeypatch.setattr(
            _commander_facade,
            "keeper_api_module",
            lambda: (_ for _ in ()).throw(CapabilityError(reason="no api")),
        )
    elif hook_mode == "sessionless_real_api":
        monkeypatch.setattr(
            _commander_facade,
            "keeper_api_module",
            lambda: SimpleNamespace(
                __file__="/fake/keepercommander/api.py", sync_down=lambda _p: None
            ),
        )
    else:

        def _failing_sync(_p: Any) -> None:
            raise RuntimeError("backend unreachable")

        monkeypatch.setattr(
            _commander_facade,
            "keeper_api_module",
            lambda: SimpleNamespace(sync_down=_failing_sync),
        )

    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=1,
    )
    lease = _write_lease(REC, action="update", resource_type="keeper_drive_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(share_record_v3=_boom),
            observed_revision="1",
            readback=lambda _t, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert dispatches == 0
    assert not lease.consumed


def test_witness_freshness_drive_sync_disabled_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Drive-pinned mutation fails closed when keeper_drive sync is disabled on params."""
    from keeper_manifest.providers import _commander_facade

    scope = _scope(PIN)
    params = _drive_params(memberships={PIN: {REC}})
    params.is_feature_disallowed = lambda feature: feature == "keeper_drive"
    sync_calls: list[str] = []
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: sync_calls.append("sync_down")),
    )
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=REC,
        grantee="recipient@example.invalid",
        expected_role_type=1,
    )
    lease = _write_lease(REC, action="update", resource_type="keeper_drive_share")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises(PermissionError, match="keeper_drive sync is disabled"):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=SimpleNamespace(share_record_v3=_boom),
            observed_revision="1",
            readback=lambda _t, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert sync_calls == []
    assert dispatches == 0
    assert not lease.consumed


def test_witness_freshness_classic_vault_owner_loss_after_refresh_aborts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Classic vault record mutation (requires_ownership=True) re-checks owner after refresh."""
    from keeper_manifest.core.errors import OwnershipError
    from keeper_manifest.providers import _commander_facade

    scope = _scope(PIN)
    params = _vault_params(subfolders={PIN: {REC}})
    sync_calls: list[str] = []

    def _sync_down(p: Any) -> None:
        sync_calls.append("sync_down")
        p.record_owner_cache = {REC: SimpleNamespace(owner=False)}

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=_sync_down),
    )
    intent = VaultRecordDeleteIntent(target_uid=REC)
    lease = _write_lease(REC, action="delete", resource_type="record")
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b"{}",
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="1",
    )

    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            run_cmd=_boom,
            observed_revision="1",
            readback=lambda _t, _o, **_kw: params,
        )
    assert sync_calls == ["sync_down"]
    assert dispatches == 0
    assert not lease.consumed
