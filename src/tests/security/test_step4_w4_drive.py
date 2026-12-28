"""Step 4 Wave 4 negative holdouts for Keeper Drive v3 sealed gateway operations.

Covers all 5 failure classes across all 5 migrated Keeper Drive routes:
1. Malformed / duplicate targets / missing parent folder_uid on remove_record_v3 /
   flag-prefixed tokens -> ValueError / TypeError, 0 dispatches.
2. Missing ownership (owner is not True, unowned Drive record/folder) ->
   OwnershipError / CapabilityError, 0 dispatches.
3. Wrong MC / tenant scope / folder-pinning mismatch (including folder_uid=""
   preserved rather than normalized to None) -> PermissionError, 0 dispatches.
4. Ambiguous readback (duplicate results list, missing object after share/create,
   ambiguous multiple AT_USER access rows, cross-kind UID collision) ->
   UncertainWriteEffectError / CapabilityError, non-success.
5. Missing effect evidence (transport success / empty status with unchanged or
   mismatched access_role_type, still-present object after remove, missing create UID) ->
   fail closed, never report success.
"""

from __future__ import annotations

import base64
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.providers._gateway import (
    DEFERRED_LEGACY_WRITE_ROUTES,
    DriveObjectMutateIntent,
    DriveObjectReadbackSnapshot,
    DriveShareMutateIntent,
    DriveShareReadbackSnapshot,
    ImmutableStartupScope,
    IntentAuthorityIssuer,
    UncertainWriteEffectError,
    execute_sealed_operation,
)
from keeper_manifest.providers._gateway._contracts_drive import (
    _drive_canonical_bytes,
    _drive_object_lease_target,
)
from keeper_manifest.providers._write_leases import acquire_write_lease

UID_REC = "DriveRecordUid00000001"
UID_FLD = "DriveFolderUid00000001"
UID_PARENT = "DriveParentUid00000001"
UID_OTHER_FLD = "DriveOtherFldUid000001"
UID_NEW_FLD = "DriveNewFolder00000001"
UID_NEW_REC = "DriveNewRecord00000001"
ACCOUNT_BYTES = b"\x11" * 16
ACCOUNT_UID = base64.urlsafe_b64encode(ACCOUNT_BYTES).rstrip(b"=").decode("ascii")
ROOT_SENTINEL = base64.urlsafe_b64encode(b"\x00" * 15 + b"\x01").rstrip(b"=").decode("ascii")


def _scope(
    *,
    tenant_id: str = "t-1",
    mc_context_id: str = "mc-a",
    startup_folder_uid: str | None = None,
    allowed_target_mcs: frozenset[str] = frozenset(),
) -> ImmutableStartupScope:
    return ImmutableStartupScope(
        tenant_id=tenant_id,
        mc_context_id=mc_context_id,
        startup_folder_uid=startup_folder_uid,
        allowed_target_mcs=allowed_target_mcs,
    )


def _params(
    *,
    tenant_id: str = "t-1",
    mc_context_id: str = "mc-a",
    owner_rec: bool | None = True,
    folder_owned: bool = True,
    user: str = "owner@example.invalid",
    account_uid_bytes: bytes = ACCOUNT_BYTES,
    folders: dict[str, Any] | None = None,
    records: dict[str, Any] | None = None,
    record_data: dict[str, Any] | None = None,
    memberships: dict[str, set[str]] | None = None,
    folder_keys: dict[str, list[dict[str, Any]]] | None = None,
) -> SimpleNamespace:
    rec_owner_cache: dict[str, Any] = {}
    if owner_rec is not None:
        rec_owner_cache[UID_REC] = SimpleNamespace(owner=owner_rec)
    default_folders = {
        UID_FLD: {
            "name": "FolderA",
            "parent_uid": None,
            "folder_type": 1,
            "is_owner": folder_owned,
        }
    }
    default_records = {UID_REC: {"record_uid": UID_REC, "revision": 1}}
    default_memberships = {UID_PARENT: {UID_REC}}
    return SimpleNamespace(
        enterprise_id=tenant_id,
        mc_context_id=mc_context_id,
        user=user,
        account_uid_bytes=account_uid_bytes,
        record_owner_cache=rec_owner_cache,
        nested_share_folders=default_folders if folders is None else folders,
        nested_share_records=default_records if records is None else records,
        nested_share_record_data={} if record_data is None else record_data,
        nested_share_folder_records=default_memberships if memberships is None else memberships,
        nested_share_folder_keys={} if folder_keys is None else folder_keys,
    )


def _share_ok(record_uid: str, status: str = "SUCCESS") -> dict[str, Any]:
    return {
        "success": True,
        "results": [{"record_uid": record_uid, "success": True, "status": status}],
    }


def _direct_row(
    record_uid: str,
    grantee: str,
    role_type: int,
    *,
    owner: bool = False,
    inherited: bool = False,
    denied_access: bool = False,
    access_type: str = "AT_USER",
) -> dict[str, Any]:
    return {
        "record_uid": record_uid,
        "accessor_name": grantee,
        "access_type": access_type,
        "access_role_type": role_type,
        "owner": owner,
        "inherited": inherited,
        "denied_access": denied_access,
    }


def _issue_share(
    intent: DriveShareMutateIntent,
    scope: ImmutableStartupScope,
    params: Any,
    *,
    rev: str = "1",
) -> tuple[Any, Any]:
    action = "delete" if intent.action == "revoke" else "update"
    _v, lease = acquire_write_lease(
        [{"uid": intent.target_uid, "title": intent.target_uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=action,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type=intent.resource_type,
        observed_revision=rev,
        owner_proof=True,
        target_id=intent.target_uid,
        entity_label="keeper_drive_share",
    )
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        scope=scope,
        params=params,
        lease=lease,
        observed_revision=rev,
    )
    return authority, lease


def _issue_object(
    intent: DriveObjectMutateIntent,
    scope: ImmutableStartupScope,
    params: Any,
    *,
    rev: str = "1",
) -> tuple[Any, Any]:
    target = _drive_object_lease_target(intent)
    action = "delete" if intent.action in {"remove_folder", "remove_file"} else "update"
    _v, lease = acquire_write_lease(
        [{"uid": target, "title": intent.name or target}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=action,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type=intent.resource_type,
        observed_revision=rev,
        owner_proof=True,
        target_id=target,
        entity_label="keeper_drive_object",
    )
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=_drive_canonical_bytes(intent),
        scope=scope,
        params=params,
        lease=lease,
        observed_revision=rev,
    )
    return authority, lease


# ---------------------------------------------------------------------------
# Route registry / deferral assertions (no brittle global count pins)
# ---------------------------------------------------------------------------


def test_migrated_drive_routes_removed_and_four_legacy_verified_retained() -> None:
    drive_routes = [
        key
        for key in DEFERRED_LEGACY_WRITE_ROUTES
        if key[0] == "src/keeper_manifest/providers/_commander_handlers/keeper_drive.py"
    ]
    assert drive_routes == []

    retained_legacy = {
        (
            "src/keeper_manifest/providers/_commander/pam_fast_batch.py",
            "_flush_records_add",
            1,
        ): "legacy_verified:deferred_post_rpc_batch_verify",
        (
            "src/keeper_manifest/providers/_commander_handlers/enterprise.py",
            "EnterpriseHandler._run_verified_scim_create",
            1,
        ): "legacy_verified:deferred_scim_create_readback_id",
        (
            "src/keeper_manifest/providers/k8s_eso_provider.py",
            "K8sEsoProvider.apply",
            1,
        ): "legacy_verified:deferred_non_keeper_kubectl_store",
        (
            "src/keeper_manifest/providers/k8s_eso_provider.py",
            "K8sEsoProvider.apply",
            2,
        ): "legacy_verified:deferred_non_keeper_kubectl_externalsecret",
    }
    for key, expected_disp in retained_legacy.items():
        assert DEFERRED_LEGACY_WRITE_ROUTES.get(key) == expected_disp


# ---------------------------------------------------------------------------
# Class 1: Malformed / duplicate targets / missing parent folder_uid / flags
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {
            "action": "grant",
            "target_uid": "short",
            "grantee": "u@e.invalid",
            "expected_role_type": 2,
        },
        {
            "action": "grant",
            "target_uid": "-flag00000000000000001",
            "grantee": "u@e.invalid",
            "expected_role_type": 2,
        },
        {"action": "grant", "target_uid": UID_REC, "grantee": "--all", "expected_role_type": 2},
        {
            "action": "grant",
            "target_uid": UID_REC,
            "grantee": "u e@invalid",
            "expected_role_type": 2,
        },
        {
            "action": "grant",
            "target_uid": UID_REC,
            "grantee": "u@e.invalid",
            "expected_role_type": True,
        },
        {
            "action": "revoke",
            "target_uid": UID_REC,
            "grantee": "u@e.invalid",
            "expected_role_type": 2,
        },
        {
            "action": "revoke",
            "target_uid": UID_REC,
            "grantee": "u@e.invalid",
            "allow_pending": True,
        },
        {
            "action": "grant",
            "target_uid": UID_REC,
            "grantee": "u@e.invalid",
            "expected_role_type": 2,
            "target_mc": "-mc",
        },
    ],
)
def test_share_malformed_and_flag_inputs_fail_before_dispatch(kwargs: dict[str, Any]) -> None:
    with pytest.raises((ValueError, TypeError)):
        DriveShareMutateIntent(**kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        # remove_record_v3 REQUIRES exact parent folder_uid (owner-trash refuses record_uid alone)
        {"action": "remove_file", "target_uid": UID_REC, "folder_uid": None},
        {"action": "remove_file", "target_uid": UID_REC, "folder_uid": ""},
        {"action": "remove_file", "target_uid": UID_REC, "folder_uid": "not-a-uid"},
        {"action": "remove_file", "target_uid": "-flag00000000000000001", "folder_uid": UID_PARENT},
        {"action": "remove_folder", "target_uid": UID_FLD, "folder_uid": UID_PARENT},
        {"action": "remove_folder", "target_uid": "keeper-drive:folders:x"},
        {"action": "create_folder", "name": "-evil-folder"},
        {"action": "create_folder", "name": "Ok", "target_uid": UID_FLD},
        {"action": "create_file", "name": "Doc.pdf", "folder_uid": "bad"},
        {"action": "create_file", "name": "Doc.pdf", "target_mc": "-mc"},
    ],
)
def test_object_malformed_and_missing_parent_fail_before_dispatch(kwargs: dict[str, Any]) -> None:
    with pytest.raises((ValueError, TypeError)):
        DriveObjectMutateIntent(**kwargs)


# ---------------------------------------------------------------------------
# Class 2: Missing ownership -> OwnershipError, 0 dispatches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["grant", "update", "revoke"])
def test_share_unowned_record_refused_zero_dispatches(action: str) -> None:
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return _share_ok(UID_REC)

    kd = SimpleNamespace(
        share_record_v3=_boom,
        update_record_share_v3=_boom,
        unshare_record_v3=_boom,
    )
    intent = DriveShareMutateIntent(
        action=action,  # type: ignore[arg-type]
        target_uid=UID_REC,
        grantee="grantee@example.invalid",
        expected_role_type=None if action == "revoke" else 2,
        allow_pending=action != "revoke",
    )
    scope = _scope()
    params = _params(owner_rec=False)
    authority, lease = _issue_share(intent, scope, params)

    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert dispatches == 0


def test_remove_file_unowned_refused_zero_dispatches() -> None:
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    kd = SimpleNamespace(remove_record_v3=_boom)
    intent = DriveObjectMutateIntent(
        action="remove_file",
        target_uid=UID_REC,
        folder_uid=UID_PARENT,
    )
    scope = _scope()
    params = _params(owner_rec=False)
    authority, lease = _issue_object(intent, scope, params)

    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )
    assert dispatches == 0


def test_remove_folder_unowned_refused_zero_dispatches() -> None:
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    kd = SimpleNamespace(remove_folder_v3=_boom)
    intent = DriveObjectMutateIntent(action="remove_folder", target_uid=UID_FLD)
    scope = _scope()
    params = _params(folder_owned=False)
    authority, lease = _issue_object(intent, scope, params)

    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )
    assert dispatches == 0


# ---------------------------------------------------------------------------
# Class 3: Wrong MC / tenant scope / folder pinning (never normalize "" -> None)
# ---------------------------------------------------------------------------


def test_share_wrong_target_mc_rejected_zero_dispatches() -> None:
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return _share_ok(UID_REC)

    kd = SimpleNamespace(share_record_v3=_boom)
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=UID_REC,
        grantee="grantee@example.invalid",
        expected_role_type=2,
        target_mc="mc-forbidden",
    )
    scope = _scope(mc_context_id="mc-a", allowed_target_mcs=frozenset({"mc-b"}))
    params = _params(mc_context_id="mc-a")

    with pytest.raises(PermissionError):
        authority, lease = _issue_share(intent, scope, params)
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )
    assert dispatches == 0


@pytest.mark.parametrize("bad_folder", ["", None, UID_OTHER_FLD])
@pytest.mark.parametrize("action", ["create_folder", "create_file"])
def test_object_create_folder_pinning_never_normalizes_empty_to_none(
    action: str, bad_folder: str | None
) -> None:
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    kd = SimpleNamespace(create_folder_v3=_boom, create_record_v3=_boom)
    intent = DriveObjectMutateIntent(
        action=action,  # type: ignore[arg-type]
        name="Item",
        folder_uid=bad_folder,
    )
    scope = _scope(startup_folder_uid=UID_PARENT)
    params = _params()

    with pytest.raises(PermissionError):
        authority, lease = _issue_object(intent, scope, params, rev="new")
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="new",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )
    assert dispatches == 0


def test_remove_file_tenant_drift_rejected_zero_dispatches() -> None:
    dispatches = 0

    def _boom(*_a: Any, **_kw: Any) -> Any:
        nonlocal dispatches
        dispatches += 1
        return {}

    kd = SimpleNamespace(remove_record_v3=_boom)
    intent = DriveObjectMutateIntent(
        action="remove_file",
        target_uid=UID_REC,
        folder_uid=UID_PARENT,
    )
    scope = _scope(tenant_id="t-1", mc_context_id="mc-a")
    params = _params(tenant_id="t-1", mc_context_id="mc-a")
    authority, lease = _issue_object(intent, scope, params)
    # Drift tenant after issuance
    params.enterprise_id = "t-2"

    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )
    assert dispatches == 0


# ---------------------------------------------------------------------------
# Class 4: Ambiguous readback (duplicate created UIDs, ambiguous access rows, cross-kind)
# ---------------------------------------------------------------------------


def test_share_ambiguous_duplicate_at_user_rows_raises_uncertain() -> None:
    kd = SimpleNamespace(share_record_v3=lambda *_a, **_kw: _share_ok(UID_REC))
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=UID_REC,
        grantee="grantee@example.invalid",
        expected_role_type=2,
    )
    scope = _scope()
    params = _params()
    authority, lease = _issue_share(intent, scope, params)
    dup_rows = [
        _direct_row(UID_REC, "grantee@example.invalid", 2),
        _direct_row(UID_REC, "grantee@example.invalid", 4),
    ]

    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveShareReadbackSnapshot(
                params=params,
                payload={"record_accesses": dup_rows, "forbidden_records": []},
            ),
        )


def test_create_folder_duplicate_results_list_raises_uncertain() -> None:
    kd = SimpleNamespace(
        create_folder_v3=lambda *_a, **_kw: {
            "success": True,
            "status": "SUCCESS",
            "folder_uid": UID_NEW_FLD,
            "results": [{"folder_uid": UID_NEW_FLD}, {"folder_uid": UID_OTHER_FLD}],
        }
    )
    intent = DriveObjectMutateIntent(action="create_folder", name="Top")
    scope = _scope()
    params = _params()
    authority, lease = _issue_object(intent, scope, params, rev="new")

    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="new",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )


def test_create_file_cross_kind_folder_collision_raises_uncertain() -> None:
    kd = SimpleNamespace(
        create_record_v3=lambda *_a, **_kw: {
            "success": True,
            "status": "RS_SUCCESS",
            "record_uid": UID_NEW_REC,
        }
    )
    intent = DriveObjectMutateIntent(action="create_file", name="Doc.pdf", folder_uid=UID_PARENT)
    scope = _scope()
    params = _params(
        folders={UID_NEW_REC: {"name": "Collision", "is_owner": True}},
        records={UID_NEW_REC: {"record_uid": UID_NEW_REC}},
        record_data={UID_NEW_REC: {"data_json": {"type": "file", "title": "Doc.pdf"}}},
        memberships={UID_PARENT: {UID_NEW_REC}},
    )
    params.record_owner_cache[UID_NEW_REC] = SimpleNamespace(owner=True)
    authority, lease = _issue_object(intent, scope, params, rev="new")

    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="new",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )


# ---------------------------------------------------------------------------
# Class 5: Missing effect evidence -> fail closed, never report success
# ---------------------------------------------------------------------------


def test_share_empty_status_and_role_mismatch_fail_closed() -> None:
    kd_empty = SimpleNamespace(share_record_v3=lambda *_a, **_kw: {})
    intent = DriveShareMutateIntent(
        action="grant",
        target_uid=UID_REC,
        grantee="grantee@example.invalid",
        expected_role_type=4,
    )
    scope = _scope()
    params = _params()
    authority, lease = _issue_share(intent, scope, params)

    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd_empty,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveShareReadbackSnapshot(
                params=params, payload={"record_accesses": []}
            ),
        )

    kd_ok = SimpleNamespace(share_record_v3=lambda *_a, **_kw: _share_ok(UID_REC))
    authority2, lease2 = _issue_share(intent, scope, params)
    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority2,
            scope=scope,
            params=params,
            lease=lease2,
            command_cls=kd_ok,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveShareReadbackSnapshot(
                params=params,
                payload={
                    "record_accesses": [_direct_row(UID_REC, "grantee@example.invalid", 2)],
                    "forbidden_records": [],
                },
            ),
        )


def test_share_revoke_still_present_raises_uncertain() -> None:
    kd = SimpleNamespace(unshare_record_v3=lambda *_a, **_kw: _share_ok(UID_REC))
    intent = DriveShareMutateIntent(
        action="revoke",
        target_uid=UID_REC,
        grantee="grantee@example.invalid",
        expected_role_type=None,
        allow_pending=False,
    )
    scope = _scope()
    params = _params()
    authority, lease = _issue_share(intent, scope, params)

    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveShareReadbackSnapshot(
                params=params,
                payload={
                    "record_accesses": [_direct_row(UID_REC, "grantee@example.invalid", 2)],
                    "forbidden_records": [],
                },
            ),
        )


def test_remove_file_still_present_after_confirmed_success_raises_uncertain() -> None:
    seen_removals: list[Any] = []
    kd = SimpleNamespace(
        remove_record_v3=lambda _p, removals: (
            seen_removals.append(removals)
            or {
                "confirmed": True,
                "preview_results": [{"record_uid": UID_REC, "status": "REMOVE_STATUS_SUCCESS"}],
            }
        )
    )
    intent = DriveObjectMutateIntent(
        action="remove_file",
        target_uid=UID_REC,
        folder_uid=UID_PARENT,
    )
    scope = _scope()
    params = _params()
    authority, lease = _issue_object(intent, scope, params)

    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )
    assert seen_removals == [
        [{"record_uid": UID_REC, "folder_uid": UID_PARENT, "operation_type": "owner-trash"}]
    ]


def test_remove_folder_empty_status_and_still_present_fail_closed() -> None:
    kd_empty = SimpleNamespace(remove_folder_v3=lambda *_a, **_kw: {})
    intent = DriveObjectMutateIntent(action="remove_folder", target_uid=UID_FLD)
    scope = _scope()
    params = _params()
    authority, lease = _issue_object(intent, scope, params)

    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd_empty,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )

    kd_ok = SimpleNamespace(
        remove_folder_v3=lambda *_a, **_kw: {
            "confirmed": True,
            "preview_results": [{"folder_uid": UID_FLD, "status": "REMOVE_STATUS_SUCCESS"}],
        }
    )
    authority2, lease2 = _issue_object(intent, scope, params)
    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority2,
            scope=scope,
            params=params,
            lease=lease2,
            command_cls=kd_ok,
            observed_revision="1",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )


def test_create_file_missing_uid_fails_closed() -> None:
    kd = SimpleNamespace(
        create_record_v3=lambda *_a, **_kw: {"success": True, "status": "RS_SUCCESS"}
    )
    intent = DriveObjectMutateIntent(action="create_file", name="Doc.pdf", folder_uid=UID_PARENT)
    scope = _scope()
    params = _params()
    authority, lease = _issue_object(intent, scope, params, rev="new")

    with pytest.raises(CapabilityError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=kd,
            observed_revision="new",
            readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
                params=params, target_uid=str(tid)
            ),
        )


# ---------------------------------------------------------------------------
# Positive sanity check: top-level folder with verified root sentinel
# ---------------------------------------------------------------------------


def test_create_folder_top_level_verified_root_sentinel_succeeds() -> None:
    kd = SimpleNamespace(
        create_folder_v3=lambda *_a, **_kw: {
            "success": True,
            "status": "SUCCESS",
            "folder_uid": UID_NEW_FLD,
        }
    )
    intent = DriveObjectMutateIntent(action="create_folder", name="TopLevel")
    scope = _scope()
    params = _params(
        folders={
            UID_NEW_FLD: {
                "name": "TopLevel",
                "parent_uid": ROOT_SENTINEL,
                "folder_type": 1,
                "is_owner": True,
            }
        },
        folder_keys={
            UID_NEW_FLD: [{"key_type": 0, "parent_uid": ACCOUNT_UID}],
        },
    )
    authority, lease = _issue_object(intent, scope, params, rev="new")

    verified = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=kd,
        observed_revision="new",
        readback=lambda tid, _o, **_kw: DriveObjectReadbackSnapshot(
            params=params, target_uid=str(tid)
        ),
    )
    assert verified.target_id == UID_NEW_FLD
    assert verified.verified is True
