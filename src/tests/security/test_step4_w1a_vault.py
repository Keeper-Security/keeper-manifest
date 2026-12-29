"""Step 4 Wave 1A security proofs and negative holdouts for Vault routes."""

from __future__ import annotations

import json
from base64 import urlsafe_b64encode
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.params import RecordOwner
from keepercommander.subfolder import BaseFolderNode, SharedFolderNode, UserFolderNode

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.providers._commander_handlers import (
    _vault_apply,
    _vault_folders,
    _vault_records,
)
from keeper_manifest.providers._gateway._contract_base import (
    NotFoundReadbackSentinel,
    _verify_effect_projections,
)
from keeper_manifest.providers._gateway._contracts_vault import (
    _VAULT_FOLDER_CREATE_CONTRACT,
    VaultFolderCreateIntent,
    VaultFolderCreateReadbackSnapshot,
    VaultFolderDeleteIntent,
    VaultRecordCreateIntent,
    VaultRecordDeleteIntent,
)
from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
from keeper_manifest.providers._gateway.executor import execute_sealed_operation
from keeper_manifest.providers._gateway.operations import (
    TRANSPORT_DISPATCHERS,
    UncertainWriteEffectError,
)
from keeper_manifest.providers._gateway.scope import ImmutableStartupScope
from keeper_manifest.providers._write_leases import acquire_create_lease, acquire_write_lease

UID_SF = "SSSSSSSSSSSSSSSSSSSSSA"
UID_SF_OLD = "OOOOOOOOOOOOOOOOOOOOOA"
UID_REC = "RRRRRRRRRRRRRRRRRRRRRA"
UID_UF = "UUUUUUUUUUUUUUUUUUUUUA"
ACCT_BYTES = b"wave1a-owner-acct"
ACCT_UID = urlsafe_b64encode(ACCT_BYTES).rstrip(b"=").decode()


def _scope(tenant: str = "t1", mc: str = "mc1") -> ImmutableStartupScope:
    return ImmutableStartupScope(tenant_id=tenant, mc_context_id=mc)


def _sf_node(uid: str, *, parent_uid: str = "") -> SharedFolderNode:
    node = SharedFolderNode()
    node.uid = uid
    node.parent_uid = parent_uid
    node.subfolders = []
    return node


def _uf_node(uid: str, *, parent_uid: str = "") -> UserFolderNode:
    node = UserFolderNode()
    node.uid = uid
    node.parent_uid = parent_uid
    node.subfolders = []
    return node


def _sf_snapshot(
    uid: str,
    *,
    parent_uid: str = "",
    manage_records: bool = True,
    manage_users: bool = False,
    can_edit: bool = False,
    can_share: bool = False,
) -> VaultFolderCreateReadbackSnapshot:
    params = SimpleNamespace(
        folder_cache={uid: _sf_node(uid, parent_uid=parent_uid)},
        shared_folder_cache={
            uid: {
                "shared_folder_uid": uid,
                "default_manage_records": manage_records,
                "default_manage_users": manage_users,
                "default_can_edit": can_edit,
                "default_can_share": can_share,
            }
        },
    )
    return VaultFolderCreateReadbackSnapshot(resolved_uid=uid, params=params)


def test_vault_folder_create_projections_argument_order() -> None:
    """_verify_effect_projections enforces (requested, observed) on preexisting_uids and flags."""
    intent = VaultFolderCreateIntent(
        path="Team Alpha",
        expected_parent_uid="",
        manage_records=True,
        manage_users=False,
        can_edit=False,
        can_share=False,
        preexisting_uids=frozenset({UID_SF_OLD}),
    )
    good_raw = _sf_snapshot(UID_SF, manage_records=True, manage_users=False)
    _verify_effect_projections(_VAULT_FOLDER_CREATE_CONTRACT, intent, UID_SF, {}, good_raw)

    # Preexisting UID must fail closed with UncertainWriteEffectError.
    with pytest.raises(UncertainWriteEffectError, match="preexisting_uids"):
        _verify_effect_projections(
            _VAULT_FOLDER_CREATE_CONTRACT,
            intent,
            UID_SF_OLD,
            {},
            _sf_snapshot(UID_SF_OLD, manage_records=True, manage_users=False),
        )

    # Non-bool observed permission flag must fail closed (checks observed, not requested).
    bad_flag_raw = _sf_snapshot(UID_SF, manage_records=True, manage_users=False)
    bad_flag_raw.params.shared_folder_cache[UID_SF]["default_manage_records"] = 1
    with pytest.raises(UncertainWriteEffectError, match="manage_records"):
        _verify_effect_projections(_VAULT_FOLDER_CREATE_CONTRACT, intent, UID_SF, {}, bad_flag_raw)


def test_wave1a_transport_registry_reuses_vault_cli_and_adds_record_delete() -> None:
    assert "vault_cli" in TRANSPORT_DISPATCHERS
    assert "vault_record_delete_sdk" in TRANSPORT_DISPATCHERS


@pytest.mark.parametrize("bad_uid", ["", "   ", "bad uid", "ns:uid", "none", "null", "unknown"])
def test_wave1a_delete_intents_reject_malformed_targets(bad_uid: str) -> None:
    with pytest.raises(ValueError):
        VaultFolderDeleteIntent(target_uid=bad_uid)
    with pytest.raises(ValueError):
        VaultRecordDeleteIntent(target_uid=bad_uid)


def test_wave1a_folder_delete_holdouts(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.providers import _commander_cli_helpers

    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _p: {UID_SF: ACCT_UID},
    )
    scope = _scope()
    dispatched: list[list[str]] = []

    def _spy_cmd(argv: list[str]) -> str:
        dispatched.append(list(argv))
        return ""

    # Holdout 2: unowned shared folder -> OwnershipError, 0 dispatches.
    unowned_params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        account_uid_bytes=ACCT_BYTES,
        folder_cache={UID_SF: _sf_node(UID_SF)},
        shared_folder_cache={UID_SF: {"shared_folder_uid": UID_SF, "owner_account_uid": "OTHER"}},
    )
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _p: {UID_SF: "OTHER"},
    )
    _, unowned_lease = acquire_write_lease(
        [{"uid": UID_SF, "title": UID_SF}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="delete",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="folder",
        observed_revision="verified-empty-folder",
        owner_proof=True,
        target_id=UID_SF,
    )
    with pytest.raises(OwnershipError):
        IntentAuthorityIssuer.issue_direct_cli(
            VaultFolderDeleteIntent(target_uid=UID_SF),
            canonical_bytes=b'{"op":"del"}',
            params=unowned_params,
            scope=scope,
            lease=unowned_lease,
            observed_revision="verified-empty-folder",
        )
    assert dispatched == []

    # Holdout 3: wrong tenant scope -> PermissionError, 0 dispatches.
    wrong_scope_params = SimpleNamespace(
        enterprise_id="t-other",
        mc_context_id="mc1",
        account_uid_bytes=ACCT_BYTES,
        folder_cache={UID_UF: _uf_node(UID_UF)},
        shared_folder_cache={},
    )
    _, uf_lease = acquire_write_lease(
        [{"uid": UID_UF, "title": UID_UF}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="delete",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="folder",
        observed_revision="verified-empty-folder",
        owner_proof=True,
        target_id=UID_UF,
    )
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            VaultFolderDeleteIntent(target_uid=UID_UF),
            canonical_bytes=b'{"op":"del"}',
            params=wrong_scope_params,
            scope=scope,
            lease=uf_lease,
            observed_revision="verified-empty-folder",
        )
    assert dispatched == []

    # Holdout 5: transport succeeds but folder lingers in shared_folder_cache -> uncertain.
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _p: {UID_SF: ACCT_UID},
    )
    owned_params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        account_uid_bytes=ACCT_BYTES,
        root_folder=SimpleNamespace(type="/", uid=None, subfolders=[UID_SF]),
        folder_cache={UID_SF: _sf_node(UID_SF)},
        shared_folder_cache={UID_SF: {"shared_folder_uid": UID_SF, "owner_account_uid": ACCT_UID}},
    )
    _, sf_lease = acquire_write_lease(
        [{"uid": UID_SF, "title": UID_SF}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="delete",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="folder",
        observed_revision="verified-empty-folder",
        owner_proof=True,
        target_id=UID_SF,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        VaultFolderDeleteIntent(target_uid=UID_SF),
        canonical_bytes=b'{"op":"del"}',
        params=owned_params,
        scope=scope,
        lease=sf_lease,
        observed_revision="verified-empty-folder",
    )

    def _partial_delete(argv: list[str]) -> str:
        dispatched.append(list(argv))
        owned_params.folder_cache.pop(UID_SF, None)
        return ""

    with pytest.raises(UncertainWriteEffectError, match="post-write readback verification failed"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=owned_params,
            lease=sf_lease,
            run_cmd=_partial_delete,
            observed_revision="verified-empty-folder",
            readback=lambda *_a, **_k: owned_params,
        )
    assert dispatched == [["rmdir", "-f", UID_SF]]

    # Positive control: NotFoundReadbackSentinel bound to scope passes.
    owned_params2 = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        account_uid_bytes=ACCT_BYTES,
        folder_cache={UID_UF: _uf_node(UID_UF)},
        shared_folder_cache={},
    )
    _, uf_lease2 = acquire_write_lease(
        [{"uid": UID_UF, "title": UID_UF}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="delete",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="folder",
        observed_revision="verified-empty-folder",
        owner_proof=True,
        target_id=UID_UF,
    )
    auth2 = IntentAuthorityIssuer.issue_direct_cli(
        VaultFolderDeleteIntent(target_uid=UID_UF),
        canonical_bytes=b'{"op":"del"}',
        params=owned_params2,
        scope=scope,
        lease=uf_lease2,
        observed_revision="verified-empty-folder",
    )
    verified = execute_sealed_operation(
        auth2,
        scope=scope,
        params=owned_params2,
        lease=uf_lease2,
        run_cmd=lambda _a: "",
        observed_revision="verified-empty-folder",
        readback=lambda *_a, **_k: NotFoundReadbackSentinel(
            target_uid=UID_UF, tenant_id="t1", mc_context_id="mc1"
        ),
    )
    assert verified.target_id == UID_UF


def test_wave1a_record_delete_holdouts() -> None:
    scope = _scope()
    calls: list[str] = []

    class _SpyRm:
        def execute(self, _p: Any, **kw: Any) -> str:
            calls.append(str(kw.get("record")))
            return ""

    # Holdout 2: owner is not True -> OwnershipError, 0 dispatches.
    unowned_params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        record_cache={UID_REC: {"record_uid": UID_REC, "revision": 3}},
        record_owner_cache={UID_REC: RecordOwner(False, b"other")},
    )
    _, lease_unowned = acquire_write_lease(
        [{"uid": UID_REC, "title": UID_REC}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="delete",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="record",
        observed_revision="3",
        owner_proof=True,
        target_id=UID_REC,
    )
    with pytest.raises(OwnershipError):
        IntentAuthorityIssuer.issue_direct_cli(
            VaultRecordDeleteIntent(target_uid=UID_REC),
            canonical_bytes=b'{"op":"rm"}',
            params=unowned_params,
            scope=scope,
            lease=lease_unowned,
            observed_revision="3",
        )
    assert calls == []

    # Holdout 3: wrong tenant scope -> PermissionError, 0 dispatches.
    wrong_scope_params = SimpleNamespace(
        enterprise_id="t-foreign",
        mc_context_id="mc1",
        record_cache={UID_REC: {"record_uid": UID_REC, "revision": 3}},
        record_owner_cache={UID_REC: RecordOwner(True, b"self")},
    )
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            VaultRecordDeleteIntent(target_uid=UID_REC),
            canonical_bytes=b'{"op":"rm"}',
            params=wrong_scope_params,
            scope=scope,
            lease=lease_unowned,
            observed_revision="3",
        )
    assert calls == []

    # Holdout 5: transport succeeds but record remains in record_cache -> uncertain.
    owned_params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        record_cache={UID_REC: {"record_uid": UID_REC, "revision": 3}},
        record_owner_cache={UID_REC: RecordOwner(True, b"self")},
    )
    _, lease_ok = acquire_write_lease(
        [{"uid": UID_REC, "title": UID_REC}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="delete",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="record",
        observed_revision="3",
        owner_proof=True,
        target_id=UID_REC,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        VaultRecordDeleteIntent(target_uid=UID_REC),
        canonical_bytes=b'{"op":"rm"}',
        params=owned_params,
        scope=scope,
        lease=lease_ok,
        observed_revision="3",
    )
    with pytest.raises(UncertainWriteEffectError, match="record_cache.absence"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=owned_params,
            lease=lease_ok,
            command_cls=_SpyRm,
            observed_revision="3",
            readback=lambda *_a, **_k: owned_params,
        )
    assert calls == [UID_REC]


def test_wave1a_vault_add_shared_folder_rejects_preexisting_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_cli_helpers

    params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        account_uid_bytes=ACCT_BYTES,
        current_folder="",
        folder_cache={UID_SF_OLD: _sf_node(UID_SF_OLD)},
        shared_folder_cache={
            UID_SF_OLD: {
                "shared_folder_uid": UID_SF_OLD,
                "owner_account_uid": ACCT_UID,
                "default_manage_records": True,
                "default_manage_users": False,
                "default_can_edit": False,
                "default_can_share": False,
            }
        },
    )

    class _FakeFolderMake:
        def execute(self, _p: Any, **_kw: Any) -> str:
            return UID_SF_OLD

    api = SimpleNamespace(sync_down=lambda _p: None)
    monkeypatch.setattr(_vault_apply, "keeper_api_module", lambda: api)
    monkeypatch.setattr(
        _vault_apply,
        "commander_module",
        lambda name: (
            SimpleNamespace(FolderMakeCommand=_FakeFolderMake)
            if name == "keepercommander.commands.folder"
            else api
        ),
    )
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _p: {UID_SF_OLD: ACCT_UID},
    )

    class _Mixin(_vault_apply._VaultApplyMixin):
        pass

    inst = _Mixin()
    inst._get_keeper_params = lambda: params
    inst._get_folder_uid = lambda: None
    inst._vault_shared_folder_create_parent = lambda _p: ""
    inst._with_keeper_session_refresh = lambda fn: fn()
    inst._shared_folder_permissions = lambda _p: (True, False)

    with pytest.raises(CapabilityError, match="post-write readback verification failed"):
        inst.vault_add_shared_folder({"title": "Existing"})


def test_wave1a_vault_folder_create_via_command_cls_requires_create_lease() -> None:
    scope = _scope()
    params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        account_uid_bytes=ACCT_BYTES,
        folder_cache={},
        shared_folder_cache={},
    )
    intent = VaultFolderCreateIntent(path="New SF", manage_records=True)
    create_lease = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="shared_folder",
        uid_ref="New SF",
        owner_proof=True,
    )
    _, write_lease = acquire_write_lease(
        [{"uid": UID_SF, "title": "New SF"}],
        id_key=lambda x: x["uid"],
        name_key=lambda x: x["title"],
        action="update",
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="shared_folder",
        observed_revision="1",
        owner_proof=True,
        target_id=UID_SF,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=json.dumps({"action": "mkdir-sf"}).encode(),
        params=params,
        scope=scope,
        lease=create_lease,
        observed_revision="create",
    )
    dispatched: list[str] = []

    class _SpyMake:
        def execute(self, _p: Any, **_kw: Any) -> str:
            dispatched.append("made")
            return UID_SF

    with pytest.raises(TypeError, match="requires a CreateLease"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=write_lease,
            command_cls=_SpyMake,
            observed_revision="create",
            readback=lambda *_a, **_k: _sf_snapshot(UID_SF),
            resolve_id_from_readback=lambda rb, _wo: rb.resolved_uid,
        )
    assert dispatched == []


def test_wave1a_folder_delete_uses_base_node_types_in_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Confirm delete_folder enforces BaseFolderNode user_folder ownership on handler call."""
    node = UserFolderNode()
    node.uid = UID_UF
    node.subfolders = []
    params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        user="op@example.com",
        folder_cache={UID_UF: node},
        shared_folder_cache={},
        subfolder_record_cache={UID_UF: []},
        nested_share_folder_records={},
    )
    monkeypatch.setattr(
        _vault_folders,
        "keeper_subfolder_module",
        lambda: SimpleNamespace(
            get_folder_uids=lambda _p, _path: {UID_UF}, BaseFolderNode=BaseFolderNode
        ),
    )
    monkeypatch.setattr(
        _vault_folders,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )

    class _Handler(_vault_folders._VaultFoldersMixin):
        pass

    h = _Handler()
    h._get_keeper_params = lambda: params
    h._get_folder_uid = lambda: None
    h._with_keeper_session_refresh = lambda fn: fn()
    calls: list[list[str]] = []
    h._run_cmd = lambda args: (calls.append(args), params.folder_cache.pop(UID_UF, None)) and ""
    h.delete_folder(path_or_uid=UID_UF)
    assert calls == [["rmdir", "-f", UID_UF]]


def test_wave1a_record_create_intent_rejects_root_unless_allow_root() -> None:
    with pytest.raises(ValueError, match="folder_uid"):
        VaultRecordCreateIntent(folder_uid="", record_type="general", title="t")
    with pytest.raises(ValueError, match="folder_uid"):
        VaultRecordCreateIntent(folder_uid="bad uid", record_type="general", title="t")
    ok = VaultRecordCreateIntent(
        folder_uid="", allow_root=True, record_type="general", title="sidecar"
    )
    assert ok.folder_uid == "" and ok.allow_root is True


def test_wave1a_sidecar_create_holdouts(monkeypatch: pytest.MonkeyPatch) -> None:
    from keepercommander import api, record_management, vault

    from keeper_manifest.providers._commander import enterprise as ent
    from keeper_manifest.providers._commander_handlers import _ksm_helpers

    scope = _scope()
    calls: list[str] = []

    def _add_existing(p: Any, rec: Any) -> None:
        calls.append("add")
        rec.record_uid = UID_REC
        p.record_cache[UID_REC] = {
            "record_uid": UID_REC,
            "data_unencrypted": json.dumps(
                {"type": "general", "title": rec.title, "notes": rec.notes}
            ),
        }
        p.record_owner_cache[UID_REC] = RecordOwner(True, b"self")

    monkeypatch.setattr(api, "sync_down", lambda _p: None)
    monkeypatch.setattr(record_management, "add_record_to_folder", _add_existing)
    monkeypatch.setattr(
        vault,
        "TypedRecord",
        lambda: SimpleNamespace(type_name="", title="", notes="", record_uid=""),
    )

    # Holdout 3: wrong tenant scope -> PermissionError, 0 dispatches.
    wrong_params = SimpleNamespace(
        enterprise_id="t-wrong",
        mc_context_id="mc1",
        record_cache={},
        record_owner_cache={},
    )
    lease = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="general",
        uid_ref="sidecar",
        owner_proof=True,
    )
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            VaultRecordCreateIntent(
                folder_uid="",
                allow_root=True,
                record_type="general",
                title="sidecar",
                notes='{"ok":true}',
                use_add_record_to_folder=True,
            ),
            canonical_bytes=b'{"op":"sidecar"}',
            params=wrong_params,
            scope=scope,
            lease=lease,
            observed_revision="create",
        )
    assert calls == []

    # Holdout 4: preexisting UID returned on create no-op -> UncertainWriteEffectError.
    params = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        record_cache={
            UID_REC: {"record_uid": UID_REC, "data_unencrypted": json.dumps({"type": "general"})}
        },
        record_owner_cache={UID_REC: RecordOwner(True, b"self")},
    )
    intent = VaultRecordCreateIntent(
        folder_uid="",
        allow_root=True,
        record_type="general",
        title="sidecar",
        notes='{"ok":true}',
        use_add_record_to_folder=True,
        preexisting_uids=frozenset({UID_REC}),
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"op":"sidecar"}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="create",
    )
    with pytest.raises(UncertainWriteEffectError, match="preexisting_uids"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            observed_revision="create",
            readback=lambda *_a, **_k: params,
        )
    assert calls == ["add"]

    # Holdout 5: mismatched record type on sidecar readback -> UncertainWriteEffectError.
    def _add_wrong_type(p: Any, rec: Any) -> None:
        rec.record_uid = "NEW_SIDE_UID_111111111"
        p.record_cache[rec.record_uid] = {
            "record_uid": rec.record_uid,
            "data_unencrypted": json.dumps(
                {"type": "login", "title": rec.title, "notes": rec.notes}
            ),
        }
        p.record_owner_cache[rec.record_uid] = RecordOwner(True, b"self")

    monkeypatch.setattr(record_management, "add_record_to_folder", _add_wrong_type)
    params_ent = SimpleNamespace(
        enterprise={"enterprise_id": 123},
        record_cache={},
        record_owner_cache={},
    )
    assert ent._save_enterprise_ownership_index(params_ent, "lab", {"nodes": {}}) is False
    params_ksm = SimpleNamespace(record_cache={}, record_owner_cache={})
    assert _ksm_helpers._ksm_save_sidecar_markers(params_ksm, "lab", {}, commander_api=api) is False

    # Holdout 2: unowned sidecar create readback fails closed for both enterprise and KSM.
    def _add_unowned(p: Any, rec: Any) -> None:
        rec.record_uid = "UNOWNED_SIDE_UID_11111"
        p.record_cache[rec.record_uid] = {
            "record_uid": rec.record_uid,
            "data_unencrypted": json.dumps({"title": rec.title, "notes": rec.notes}),
        }
        p.record_owner_cache[rec.record_uid] = RecordOwner(False, b"foreign")

    monkeypatch.setattr(record_management, "add_record_to_folder", _add_unowned)
    params_ent2 = SimpleNamespace(
        enterprise={"enterprise_id": 123},
        record_cache={},
        record_owner_cache={},
    )
    assert ent._save_enterprise_ownership_index(params_ent2, "lab", {"nodes": {}}) is False
    params_ksm2 = SimpleNamespace(record_cache={}, record_owner_cache={})
    assert (
        _ksm_helpers._ksm_save_sidecar_markers(params_ksm2, "lab", {}, commander_api=api) is False
    )


def test_wave1a_bootstrap_and_spec_create_reject_wrong_folder_and_preexisting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers.keeper_manifest_spec_provider import CommanderSpecBackend
    from keeper_manifest.secrets import bootstrap

    # bootstrap: root record placed into non-root folder fails closed.
    params_boot = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        current_folder=None,
        record_cache={},
        record_owner_cache={},
        folder_cache={UID_UF: _uf_node(UID_UF)},
        shared_folder_cache={},
        subfolder_record_cache={},
    )

    class _FakeAddWrongFolder:
        def execute(self, p: Any, **kw: Any) -> str:
            data = json.loads(kw["data"])
            p.record_cache[UID_REC] = {
                "record_uid": UID_REC,
                "data_unencrypted": json.dumps(data),
            }
            p.record_owner_cache[UID_REC] = RecordOwner(True, b"self")
            p.subfolder_record_cache[UID_UF] = {UID_REC}
            return UID_REC

    monkeypatch.setattr(bootstrap, "_record_add_command_cls", lambda: _FakeAddWrongFolder)
    monkeypatch.setattr(bootstrap, "_sync_down", lambda **_kw: None)
    with pytest.raises(CapabilityError, match="non-root folder"):
        bootstrap._create_record(
            params=params_boot,
            record_data={"type": "encryptedNotes", "title": "boot", "fields": [], "custom": []},
            partial={},
            folder_uid=None,
        )

    # spec provider: preexisting UID returned on create fails closed.
    from keeper_manifest.providers import keeper_manifest_spec_provider as spec_mod

    params_spec = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        current_folder="",
        folder_cache={UID_UF: _uf_node(UID_UF)},
        shared_folder_cache={},
        subfolder_record_cache={UID_UF: [UID_REC]},
        record_cache={
            UID_REC: {
                "record_uid": UID_REC,
                "data_unencrypted": json.dumps(
                    {
                        "type": "encryptedNotes",
                        "title": "spec",
                        "fields": [],
                        "custom": [
                            {"type": "text", "label": "manifest_yaml", "value": ["a: 1\n"]},
                            {"type": "text", "label": "sha256", "value": ["0" * 64]},
                        ],
                    }
                ),
            }
        },
        record_owner_cache={UID_REC: RecordOwner(True, b"self")},
        _km_vault_synced=True,
    )

    class _FakeAddPreexisting:
        def execute(self, _p: Any, **_kw: Any) -> str:
            return UID_REC

    monkeypatch.setattr(spec_mod, "record_add_command_class", lambda: _FakeAddPreexisting)
    monkeypatch.setattr(
        spec_mod, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda _p: None)
    )
    backend = CommanderSpecBackend(keeper_params=params_spec, folder_uid=UID_UF)
    monkeypatch.setattr(backend, "_ensure_commander", lambda: None)
    monkeypatch.setattr(backend, "_require_owned_folder", lambda _p, _f: None)
    with pytest.raises(CapabilityError):
        backend.create_record(
            {
                "uid_ref": "spec.1",
                "title": "spec",
                "manifest_yaml": "a: 1\n",
                "sha256": "0" * 64,
                "__manifest_name__": "m",
            }
        )


@pytest.mark.parametrize("bad_parent", ["", UID_SF_OLD])
def test_vault_folder_create_folder_pinning_refuses_escape(bad_parent: str) -> None:
    """Folder-pinned sessions must refuse VaultFolderCreateIntent outside startup_folder_uid."""
    from keeper_manifest.providers._gateway._contracts_vault import (
        _precondition_vault_folder_create,
    )

    pinned_scope = ImmutableStartupScope(
        tenant_id="t1",
        mc_context_id="root",
        startup_folder_uid=UID_SF,
    )
    params = SimpleNamespace(enterprise_id="t1", mc_context_id="root")
    lease = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="root",
        resource_type="shared_folder",
        uid_ref="Team Escape",
        owner_proof=True,
    )
    intent = VaultFolderCreateIntent(path="Team Escape", expected_parent_uid=bad_parent)
    with pytest.raises(PermissionError):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b'{"action":"mkdir-sf"}',
            params=params,
            scope=pinned_scope,
            lease=lease,
            observed_revision="create",
        )
    with pytest.raises(PermissionError):
        _precondition_vault_folder_create(intent, pinned_scope, params)

    # Matching expected_parent_uid is permitted.
    ok_intent = VaultFolderCreateIntent(path="Team Inside", expected_parent_uid=UID_SF)
    _precondition_vault_folder_create(ok_intent, pinned_scope, params)


def test_vault_folder_create_raw_readback_checks_tenant_scope() -> None:
    """Raw readback with drifted tenant_id must fail closed with PermissionError."""
    from keeper_manifest.providers._gateway._contracts_vault import _verify_vault_folder_create_raw

    scope = ImmutableStartupScope(tenant_id="t1", mc_context_id="root")
    intent = VaultFolderCreateIntent(path="Team Alpha", expected_parent_uid="")
    snap = _sf_snapshot(UID_SF)
    snap.params.enterprise_id = "t-other"
    snap.params.mc_context_id = "root"
    with pytest.raises(PermissionError, match="tenant_id"):
        _verify_vault_folder_create_raw(intent, scope, UID_SF, snap)
