"""Step 4 Wave 1B security proofs and negative holdouts for vault.record.update routes."""

from __future__ import annotations

import hashlib
import json
import sys
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.params import RecordOwner

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker, serialize_marker
from keeper_manifest.providers._commander import enterprise as ent
from keeper_manifest.providers._commander_handlers import (
    _ksm_helpers,
    _vault_folders,
    _vault_records,
)
from keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap import (
    MspTargetAdminBootstrapHandler,
)
from keeper_manifest.providers._gateway import (
    DEFERRED_LEGACY_WRITE_ROUTES,
    SEALED_OPERATION_CONTRACTS,
    ImmutableStartupScope,
    IntentAuthorityIssuer,
    UncertainWriteEffectError,
    VaultRecordUpdateIntent,
    VaultRecordUpdateReadbackSnapshot,
    execute_sealed_operation,
)
from keeper_manifest.providers._gateway.operations import TRANSPORT_DISPATCHERS
from keeper_manifest.providers._write_leases import acquire_write_lease

UID_REC = "RRRRRRRRRRRRRRRRRRRRRA"
UID_OTHER = "OOOOOOOOOOOOOOOOOOOOOA"
UID_FOLDER = "FFFFFFFFFFFFFFFFFFFFFA"


def _scope(
    tenant: str = "t1",
    mc: str = "mc1",
    *,
    folder_uid: str | None = None,
    allowed_target_mcs: frozenset[str] = frozenset(),
    active_mc_id: str | None = None,
) -> ImmutableStartupScope:
    return ImmutableStartupScope(
        tenant_id=tenant,
        mc_context_id=mc,
        startup_folder_uid=folder_uid,
        allowed_target_mcs=allowed_target_mcs,
        enterprise_id=tenant,
        active_mc_id=active_mc_id or mc,
    )


def _params(
    uid: str = UID_REC,
    *,
    tenant: str = "t1",
    mc: str = "mc1",
    data: dict[str, Any] | None = None,
    owner: Any = True,
    version: int = 3,
    revision: str = "rev-1",
    shared: bool = False,
) -> Any:
    rec: dict[str, Any] = {
        "record_uid": uid,
        "version": version,
        "revision": revision,
        "data_unencrypted": json.dumps(data or {"type": "login", "title": "Old"}),
    }
    if shared:
        rec["shared"] = True
    owner_cache = {} if owner == "missing" else {uid: RecordOwner(owner, b"acct")}
    return SimpleNamespace(
        enterprise_id=tenant,
        mc_context_id=mc,
        record_cache={uid: rec},
        record_owner_cache=owner_cache,
    )


def _lease(
    uid: str = UID_REC,
    *,
    tenant: str = "t1",
    mc: str = "mc1",
    revision: str = "rev-1",
    owner_proof: bool = True,
) -> Any:
    _verified, lease = acquire_write_lease(
        [{"uid": uid, "title": uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action="update",
        tenant_id=tenant,
        mc_context_id=mc,
        resource_type="record",
        observed_revision=revision,
        owner_proof=owner_proof,
        target_id=uid,
        entity_label="vault record",
    )
    return lease


def _canonical_json(data: dict[str, Any]) -> tuple[bytes, str]:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return raw, hashlib.sha256(raw).hexdigest()


class _FakeField:
    def __init__(self, field_type: str, value: Any, label: str | None = None) -> None:
        self.type = field_type
        self.value = value if isinstance(value, list) else [value]
        self.label = label

    @classmethod
    def new_field(cls, field_type: str, value: Any, label: str | None = None) -> _FakeField:
        return cls(field_type, value, label)


class _FakeTypedRecord:
    def __init__(
        self,
        uid: str,
        *,
        title: str = "Old",
        notes: str = "",
        fields: list[_FakeField] | None = None,
        custom: list[_FakeField] | None = None,
        type_name: str = "general",
    ) -> None:
        self.record_uid = uid
        self.title = title
        self.notes = notes
        self.fields = list(fields or [])
        self.custom = list(custom or [])
        self.type_name = type_name


def test_wave1b_registry_uses_single_contract_and_dispatcher() -> None:
    contract = SEALED_OPERATION_CONTRACTS[VaultRecordUpdateIntent]
    assert contract.operation_name == "vault.record.update"
    assert contract.transport_kind == "vault_record_mutate_sdk"
    assert "vault_record_mutate_sdk" in TRANSPORT_DISPATCHERS
    migrated_qns = {
        "_save_enterprise_ownership_index",
        "_ksm_save_sidecar_markers",
        "_VaultFoldersMixin.write_marker.write_once",
        "_VaultRecordsMixin.vault_apply_login_body_update.run_edit",
        "MspTargetAdminBootstrapHandler._write_totp_to_stash_record",
        "CommanderSpecBackend.update_record",
    }
    remaining_qns = {qn for _path, qn, _idx in DEFERRED_LEGACY_WRITE_ROUTES}
    assert remaining_qns.isdisjoint(migrated_qns)
    legacy = {v for v in DEFERRED_LEGACY_WRITE_ROUTES.values() if v.startswith("legacy_verified:")}
    assert legacy == {
        "legacy_verified:deferred_post_rpc_batch_verify",
        "legacy_verified:deferred_scim_create_readback_id",
        "legacy_verified:deferred_non_keeper_kubectl_store",
        "legacy_verified:deferred_non_keeper_kubectl_externalsecret",
    }


# ---------------------------------------------------------------------------
# Holdout 1: Malformed / duplicate targets -> ValueError/TypeError, 0 dispatches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"target_uid": "", "expected_title": "x"},
        {"target_uid": "bad uid", "expected_title": "x"},
        {"target_uid": "synthetic:123", "expected_title": "x"},
        {"target_uid": "none", "expected_title": "x"},
        {"target_uid": UID_REC, "folder_uid": "bad folder", "expected_title": "x"},
        {"target_uid": UID_REC, "target_mc": "   ", "expected_title": "x"},
        {"target_uid": UID_REC, "update_mode": "shell", "expected_title": "x"},
        {"target_uid": UID_REC, "update_mode": "edit_command", "expected_title": "x"},
        {"target_uid": UID_REC},  # empty no-op update
        {
            "target_uid": UID_REC,
            "update_mode": "edit_command",
            "expected_marker_payload": "m",
            "expected_data_sha256": "0" * 64,
        },
        {
            "target_uid": UID_REC,
            "update_mode": "record_object",
            "expected_fields_json": json.dumps(
                [
                    {"type": "oneTimeCode", "value": ["a"]},
                    {"type": "onetimecode", "value": ["b"]},
                ]
            ),
            "replace_field_types": ("oneTimeCode",),
        },
        {
            "target_uid": UID_REC,
            "update_mode": "record_object",
            "expected_fields_json": json.dumps([{"type": "oneTimeCode", "value": ["a"]}]),
            "replace_field_types": ("oneTimeCode", "onetimecode"),
        },
        {
            "target_uid": UID_REC,
            "update_mode": "record_object",
            "expected_fields_json": json.dumps([{"type": "login", "value": ["u"]}]),
            "replace_field_types": ("oneTimeCode",),
        },
        {
            "target_uid": UID_REC,
            "update_mode": "record_object",
            "expected_notes": "not-json",
            "notes_compare_json": True,
        },
        {
            "target_uid": UID_REC,
            "update_mode": "record_object",
            "expected_notes": '["list-not-object"]',
            "notes_compare_json": True,
        },
    ],
)
def test_wave1b_holdout1_malformed_and_duplicate_intents_rejected(kwargs: dict[str, Any]) -> None:
    with pytest.raises((ValueError, TypeError)):
        VaultRecordUpdateIntent(**kwargs)


# ---------------------------------------------------------------------------
# Holdout 2: Missing ownership -> OwnershipError/CapabilityError, 0 dispatches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("owner", [False, None, "true", 1, "missing"])
def test_wave1b_holdout2_unowned_record_zero_dispatches(
    monkeypatch: pytest.MonkeyPatch, owner: Any
) -> None:
    from keeper_manifest.providers import _commander_facade

    dispatched: list[str] = []
    params = _params(owner=owner)
    scope = _scope()
    lease = _lease(owner_proof=True)
    data = {"type": "login", "title": "New"}
    payload, sha = _canonical_json(data)
    intent = VaultRecordUpdateIntent(
        target_uid=UID_REC,
        update_mode="edit_command",
        expected_record_type="login",
        expected_title="New",
        expected_data_sha256=sha,
        require_v3=True,
    )

    class _SpyEdit:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            dispatched.append("edit")

    monkeypatch.setattr(
        _commander_facade,
        "keeper_vault_module",
        lambda: SimpleNamespace(
            TypedRecord=_FakeTypedRecord,
            TypedField=_FakeField,
            KeeperRecord=SimpleNamespace(load=lambda *_: dispatched.append("load")),
        ),
    )

    with pytest.raises((OwnershipError, CapabilityError)):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=payload,
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="rev-1",
        )
    assert dispatched == []


def test_wave1b_holdout2_shared_sidecar_and_unowned_stash_zero_dispatches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade

    calls: list[str] = []
    fake_vault = SimpleNamespace(
        TypedRecord=_FakeTypedRecord,
        TypedField=_FakeField,
        KeeperRecord=SimpleNamespace(
            load=lambda _p, uid: _FakeTypedRecord(uid, fields=[_FakeField("login", "u")])
        ),
    )
    fake_rm = SimpleNamespace(update_record=lambda *_a, **_kw: calls.append("update"))
    fake_api = SimpleNamespace(sync_down=lambda _p: None)
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: fake_api)

    # Shared sidecar record rejected pre-dispatch even with owner=True.
    shared_params = _params(
        data={"type": "general", "title": "km_sidecar_index", "notes": "{}"},
        owner=True,
        shared=True,
    )
    scope = _scope()
    lease = _lease(owner_proof=True)
    intent = VaultRecordUpdateIntent(
        target_uid=UID_REC,
        update_mode="record_object",
        expected_record_type="general",
        expected_title="km_sidecar_index",
        expected_notes='{"kind":"km_sidecar_index"}',
        notes_compare_json=True,
        require_unshared=True,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"action":"sidecar-update"}',
        params=shared_params,
        scope=scope,
        lease=lease,
        observed_revision="rev-1",
    )
    with pytest.raises((OwnershipError, CapabilityError), match="shared"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=shared_params,
            lease=lease,
            readback=lambda *_a, **_kw: shared_params,
            observed_revision="rev-1",
        )
    assert calls == []

    # Unowned stash record in msp_target_admin_bootstrap rejected with 0 dispatches.
    mc_params = _params(owner=False, tenant="mc-tenant", mc="4200")
    handler = MspTargetAdminBootstrapHandler(
        get_keeper_params=lambda: mc_params,
        with_mc_context=lambda _mc, fn: fn(mc_params),
        discover_enterprise_for_target_mc=lambda _mc: {},
        import_commander_api=lambda: fake_api,
        import_commander_vault=lambda: fake_vault,
        import_commander_record_management=lambda: fake_rm,
        import_create_enterprise_user_command=lambda: object,
        import_enterprise_user_command=lambda: object,
        import_authenticate_as_bootstrapped_user=lambda: object,
        import_pyotp=lambda: object,
    )
    with pytest.raises((OwnershipError, PermissionError)):
        handler._write_totp_to_stash_record(
            mc_params=mc_params,
            stashed_record_uid=UID_REC,
            otpauth_uri="otpauth://totp/Issuer:u?secret=JBSWY3DPEHPK3PXP&issuer=Issuer",
        )
    assert calls == []


# ---------------------------------------------------------------------------
# Holdout 3: Wrong MC / tenant scope -> PermissionError, 0 dispatches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    ["wrong_tenant", "wrong_mc", "target_mc_outside_allowed", "conflicting_mc_scope"],
)
def test_wave1b_holdout3_scope_and_mc_violations_zero_dispatches(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    from keeper_manifest.providers import _commander_facade

    calls: list[str] = []
    fake_vault = SimpleNamespace(
        TypedRecord=_FakeTypedRecord,
        TypedField=_FakeField,
        KeeperRecord=SimpleNamespace(load=lambda _p, uid: _FakeTypedRecord(uid)),
    )
    fake_rm = SimpleNamespace(update_record=lambda *_a, **_kw: calls.append("update"))
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)

    if case == "wrong_tenant":
        scope = _scope(tenant="t1", mc="mc1")
        params = _params(tenant="t2", mc="mc1")
        lease = _lease(tenant="t1", mc="mc1")
        intent = VaultRecordUpdateIntent(
            target_uid=UID_REC,
            update_mode="record_object",
            expected_notes='{"a":1}',
            notes_compare_json=True,
        )
        with pytest.raises(PermissionError):
            IntentAuthorityIssuer.issue_direct_cli(
                intent,
                canonical_bytes=b'{"case":"wrong_tenant"}',
                params=params,
                scope=scope,
                lease=lease,
                observed_revision="rev-1",
            )
    elif case == "wrong_mc":
        scope = _scope(tenant="t1", mc="mc1")
        params = _params(tenant="t1", mc="mc2")
        lease = _lease(tenant="t1", mc="mc1")
        intent = VaultRecordUpdateIntent(
            target_uid=UID_REC,
            update_mode="record_object",
            expected_notes='{"a":1}',
            notes_compare_json=True,
        )
        with pytest.raises(PermissionError):
            IntentAuthorityIssuer.issue_direct_cli(
                intent,
                canonical_bytes=b'{"case":"wrong_mc"}',
                params=params,
                scope=scope,
                lease=lease,
                observed_revision="rev-1",
            )
    elif case == "target_mc_outside_allowed":
        scope = _scope(tenant="t1", mc="mc1", allowed_target_mcs=frozenset({"mc-allowed"}))
        params = _params(tenant="t1", mc="mc1")
        lease = _lease(tenant="t1", mc="mc1")
        intent = VaultRecordUpdateIntent(
            target_uid=UID_REC,
            target_mc="mc-forbidden",
            update_mode="record_object",
            expected_fields_json=json.dumps(
                [{"type": "oneTimeCode", "value": ["otpauth://totp/x"]}]
            ),
            replace_field_types=("oneTimeCode",),
        )
        with pytest.raises(PermissionError, match="target_mc"):
            IntentAuthorityIssuer.issue_direct_cli(
                intent,
                canonical_bytes=b'{"case":"target_mc_outside_allowed"}',
                params=params,
                scope=scope,
                lease=lease,
                observed_revision="rev-1",
            )
    else:
        scope = _scope(tenant="t1", mc="mc1", allowed_target_mcs=frozenset({"mc-999"}))
        params = _params(tenant="t1", mc="mc1")
        lease = _lease(tenant="t1", mc="mc1")
        intent = VaultRecordUpdateIntent(
            target_uid=UID_REC,
            target_mc="mc-999",
            update_mode="record_object",
            expected_fields_json=json.dumps(
                [{"type": "oneTimeCode", "value": ["otpauth://totp/x"]}]
            ),
            replace_field_types=("oneTimeCode",),
        )
        auth = IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b'{"case":"conflicting_mc_scope"}',
            params=params,
            scope=scope,
            lease=lease,
            observed_revision="rev-1",
        )
        with pytest.raises(PermissionError, match="does not match sealed intent target_mc"):
            execute_sealed_operation(
                auth,
                scope=scope,
                params=params,
                lease=lease,
                mc_scope="mc-111",
                readback=lambda *_a, **_kw: params,
                observed_revision="rev-1",
            )
    assert calls == []


def test_wave1b_holdout3_msp_bootstrap_preserves_mc_scope_and_rejects_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade

    calls: list[str] = []
    mc_params = _params(tenant="t-mc", mc="mc-777", owner=True)
    mc_params.mc_enterprise_id = "mc-777"

    def _sync_drift(p: Any) -> None:
        # Simulate MC context drifting to another MC right after write.
        p.mc_enterprise_id = "mc-999"

    fake_vault = SimpleNamespace(
        TypedRecord=_FakeTypedRecord,
        TypedField=_FakeField,
        KeeperRecord=SimpleNamespace(load=lambda _p, uid: _FakeTypedRecord(uid)),
    )
    fake_rm = SimpleNamespace(update_record=lambda *_a, **_kw: calls.append("update"))
    fake_api = SimpleNamespace(sync_down=_sync_drift)
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: fake_api)

    handler = MspTargetAdminBootstrapHandler(
        get_keeper_params=lambda: mc_params,
        with_mc_context=lambda _mc, fn: fn(mc_params),
        discover_enterprise_for_target_mc=lambda _mc: {},
        import_commander_api=lambda: fake_api,
        import_commander_vault=lambda: fake_vault,
        import_commander_record_management=lambda: fake_rm,
        import_create_enterprise_user_command=lambda: object,
        import_enterprise_user_command=lambda: object,
        import_authenticate_as_bootstrapped_user=lambda: object,
        import_pyotp=lambda: object,
    )
    with pytest.raises((UncertainWriteEffectError, CapabilityError, PermissionError)):
        handler._write_totp_to_stash_record(
            mc_params=mc_params,
            stashed_record_uid=UID_REC,
            otpauth_uri="otpauth://totp/Issuer:u?secret=JBSWY3DPEHPK3PXP&issuer=Issuer",
        )
    assert calls == ["update"]


# ---------------------------------------------------------------------------
# Holdout 4: Ambiguous readback -> UncertainWriteEffectError / CapabilityError
# ---------------------------------------------------------------------------


def test_wave1b_holdout4_duplicate_marker_and_mismatched_readback_types(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade

    marker = serialize_marker(encode_marker(uid_ref="r.1", manifest="m", resource_type="login"))
    dup_rec = _FakeTypedRecord(
        UID_REC,
        custom=[
            _FakeField("text", [marker], MARKER_FIELD_LABEL),
            _FakeField("text", [marker], MARKER_FIELD_LABEL),
        ],
    )
    updates: list[str] = []
    fake_vault = SimpleNamespace(
        TypedRecord=_FakeTypedRecord,
        TypedField=_FakeField,
        KeeperRecord=SimpleNamespace(load=lambda _p, _uid: dup_rec),
    )
    fake_rm = SimpleNamespace(update_record=lambda *_a, **_kw: updates.append("update"))
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)

    params = _params()
    scope = _scope()
    lease = _lease()
    intent = VaultRecordUpdateIntent(
        target_uid=UID_REC,
        update_mode="record_object",
        expected_marker_payload=marker,
        require_typed_record=True,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"action":"marker"}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="rev-1",
    )
    # Pre-dispatch duplicate markers refuse with 0 dispatches.
    with pytest.raises(CapabilityError, match="duplicate ownership markers"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda *_a, **_kw: VaultRecordUpdateReadbackSnapshot(
                params=params, record=dup_rec
            ),
            observed_revision="rev-1",
        )
    assert updates == []

    # Post-write duplicate marker on readback fails closed as UncertainWriteEffectError.
    clean_rec = _FakeTypedRecord(UID_REC, custom=[])
    fake_vault.KeeperRecord = SimpleNamespace(load=lambda _p, _uid: clean_rec)
    lease2 = _lease()
    auth2 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"action":"marker"}',
        params=params,
        scope=scope,
        lease=lease2,
        observed_revision="rev-1",
    )
    with pytest.raises(UncertainWriteEffectError, match="expected_marker_payload"):
        execute_sealed_operation(
            auth2,
            scope=scope,
            params=params,
            lease=lease2,
            readback=lambda *_a, **_kw: VaultRecordUpdateReadbackSnapshot(
                params=params, record=dup_rec
            ),
            observed_revision="rev-1",
        )
    assert updates == ["update"]

    # Post-write mismatched record_uid on loaded object fails closed.
    lease3 = _lease()
    auth3 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"action":"marker"}',
        params=params,
        scope=scope,
        lease=lease3,
        observed_revision="rev-1",
    )
    with pytest.raises(UncertainWriteEffectError, match="record_uid"):
        execute_sealed_operation(
            auth3,
            scope=scope,
            params=params,
            lease=lease3,
            readback=lambda *_a, **_kw: VaultRecordUpdateReadbackSnapshot(
                params=params, record=_FakeTypedRecord(UID_OTHER)
            ),
            observed_revision="rev-1",
        )

    # Post-write non-TypedRecord fails closed when require_typed_record=True.
    lease4 = _lease()
    auth4 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"action":"marker"}',
        params=params,
        scope=scope,
        lease=lease4,
        observed_revision="rev-1",
    )
    with pytest.raises(UncertainWriteEffectError, match="TypedRecord"):
        execute_sealed_operation(
            auth4,
            scope=scope,
            params=params,
            lease=lease4,
            readback=lambda *_a, **_kw: VaultRecordUpdateReadbackSnapshot(
                params=params, record=SimpleNamespace(record_uid=UID_REC)
            ),
            observed_revision="rev-1",
        )

    # Missing record in record_cache after edit fails closed.
    lease5 = _lease()
    auth5 = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"action":"marker"}',
        params=params,
        scope=scope,
        lease=lease5,
        observed_revision="rev-1",
    )
    empty_params = SimpleNamespace(
        enterprise_id="t1", mc_context_id="mc1", record_cache={}, record_owner_cache={}
    )
    with pytest.raises(CapabilityError, match="missing from raw backend readback"):
        execute_sealed_operation(
            auth5,
            scope=scope,
            params=params,
            lease=lease5,
            readback=lambda *_a, **_kw: VaultRecordUpdateReadbackSnapshot(
                params=empty_params, record=clean_rec
            ),
            observed_revision="rev-1",
        )


def test_wave1b_holdout4_duplicate_totp_on_readback_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade

    uri = "otpauth://totp/Issuer:u?secret=JBSWY3DPEHPK3PXP&issuer=Issuer"
    fake_rec = _FakeTypedRecord(UID_REC, fields=[])
    dup_totp_rec = _FakeTypedRecord(
        UID_REC,
        fields=[_FakeField("oneTimeCode", [uri]), _FakeField("oneTimeCode", [uri])],
    )
    fake_vault = SimpleNamespace(
        TypedRecord=_FakeTypedRecord,
        TypedField=_FakeField,
        KeeperRecord=SimpleNamespace(load=lambda _p, _uid: fake_rec),
    )
    fake_rm = SimpleNamespace(update_record=lambda *_a, **_kw: None)
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)

    params = _params()
    scope = _scope()
    lease = _lease()
    intent = VaultRecordUpdateIntent(
        target_uid=UID_REC,
        update_mode="record_object",
        expected_fields_json=json.dumps([{"type": "oneTimeCode", "value": [uri]}]),
        replace_field_types=("oneTimeCode",),
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"action":"totp"}',
        params=params,
        scope=scope,
        lease=lease,
        observed_revision="rev-1",
    )
    with pytest.raises(UncertainWriteEffectError, match="expected_fields_json"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            readback=lambda *_a, **_kw: VaultRecordUpdateReadbackSnapshot(
                params=params, record=dup_totp_rec
            ),
            observed_revision="rev-1",
        )


# ---------------------------------------------------------------------------
# Holdout 5: Missing effect evidence -> fail closed, never report success
# ---------------------------------------------------------------------------


def test_wave1b_holdout5_silent_edit_and_noop_readback_fail_closed() -> None:
    params = _params(data={"type": "login", "title": "Old", "notes": "old-notes"})
    scope = _scope()
    data = {"type": "login", "title": "New", "notes": "new-notes"}
    payload, sha = _canonical_json(data)
    intent = VaultRecordUpdateIntent(
        target_uid=UID_REC,
        update_mode="edit_command",
        expected_record_type="login",
        expected_title="New",
        expected_notes="new-notes",
        expected_data_sha256=sha,
        require_v3=True,
    )

    # Case A: RecordEditCommand logs stderr error and returns silently without update_record_v3.
    class _SilentEdit:
        def execute(self, _p: Any, **_kw: Any) -> None:
            print("validation error: bad field", file=sys.stderr)

    lease_a = _lease()
    auth_a = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=payload,
        params=params,
        scope=scope,
        lease=lease_a,
        observed_revision="rev-1",
    )
    readback_calls: list[str] = []
    with pytest.raises(CapabilityError, match="without applying a v3 update.*stderr"):
        execute_sealed_operation(
            auth_a,
            scope=scope,
            params=params,
            lease=lease_a,
            command_cls=_SilentEdit,
            readback=lambda *_a, **_kw: readback_calls.append("rb") or params,
            observed_revision="rev-1",
        )
    assert readback_calls == []

    # Case B: RecordEditCommand claims update_record_v3=True, but readback stays unchanged.
    class _NoopEdit:
        def execute(self, _p: Any, **kw: Any) -> None:
            kw["return_result"]["update_record_v3"] = True

    lease_b = _lease()
    auth_b = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=payload,
        params=params,
        scope=scope,
        lease=lease_b,
        observed_revision="rev-1",
    )
    with pytest.raises(UncertainWriteEffectError, match="expected_title"):
        execute_sealed_operation(
            auth_b,
            scope=scope,
            params=params,
            lease=lease_b,
            command_cls=_NoopEdit,
            readback=lambda *_a, **_kw: params,
            observed_revision="rev-1",
        )

    # Case C: Tampered canonical_bytes vs expected_data_sha256 -> PermissionError, 0 dispatches.
    dispatched: list[str] = []

    class _SpyEdit:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            dispatched.append("edit")

    tampered_bytes, _ = _canonical_json({"type": "login", "title": "Evil", "notes": "evil"})
    lease_c = _lease()
    auth_c = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=tampered_bytes,
        params=params,
        scope=scope,
        lease=lease_c,
        observed_revision="rev-1",
    )
    with pytest.raises(PermissionError, match="SHA-256 mismatch"):
        execute_sealed_operation(
            auth_c,
            scope=scope,
            params=params,
            lease=lease_c,
            command_cls=_SpyEdit,
            readback=lambda *_a, **_kw: params,
            observed_revision="rev-1",
        )
    assert dispatched == []


def test_wave1b_holdout5_sidecar_updates_fail_closed_on_noop_and_type_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade

    calls: list[str] = []
    fake_api = SimpleNamespace(sync_down=lambda _p: None)
    fake_vault = SimpleNamespace(
        TypedRecord=_FakeTypedRecord,
        TypedField=_FakeField,
        KeeperRecord=SimpleNamespace(load=lambda _p, uid: _FakeTypedRecord(uid, notes="old")),
    )
    fake_rm = SimpleNamespace(update_record=lambda *_a, **_kw: calls.append("update"))
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: fake_api)
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)

    # Enterprise sidecar: no-op update leaves stale notes -> returns False.
    ent_params = SimpleNamespace(
        enterprise={"enterprise_id": 123},
        record_cache={
            UID_REC: {
                "record_uid": UID_REC,
                "data_unencrypted": json.dumps(
                    {
                        "type": "general",
                        "title": ent._enterprise_sidecar_title(
                            SimpleNamespace(enterprise={"enterprise_id": 123}), "lab"
                        ),
                        "notes": json.dumps({"kind": "km_sidecar_index", "managed": {"nodes": {}}}),
                    }
                ),
            }
        },
        record_owner_cache={UID_REC: RecordOwner(True, b"self")},
    )
    assert ent._save_enterprise_ownership_index(ent_params, "lab", {"nodes": {}}) is False
    assert calls == ["update"]

    # KSM sidecar: wrong record type on readback -> returns False.
    calls.clear()

    def _update_wrong_type(p: Any, rec: Any) -> None:
        calls.append("update")
        p.record_cache[rec.record_uid] = {
            "record_uid": rec.record_uid,
            "data_unencrypted": json.dumps(
                {
                    "type": "login",
                    "title": _ksm_helpers._ksm_sidecar_title("lab"),
                    "notes": rec.notes,
                }
            ),
        }

    fake_rm.update_record = _update_wrong_type
    ksm_params = SimpleNamespace(
        record_cache={
            UID_REC: {
                "record_uid": UID_REC,
                "data_unencrypted": json.dumps(
                    {
                        "type": "general",
                        "title": _ksm_helpers._ksm_sidecar_title("lab"),
                        "notes": json.dumps({"kind": "km_sidecar_index", "apps": {}}),
                    }
                ),
            }
        },
        record_owner_cache={UID_REC: RecordOwner(True, b"self")},
    )
    assert (
        _ksm_helpers._ksm_save_sidecar_markers(ksm_params, "lab", {}, commander_api=fake_api)
        is False
    )
    assert calls == ["update"]


def test_wave1b_vault_records_and_folders_symbols_routed() -> None:
    # Sanity check that migrated helper modules no longer import execute_verified_write.
    assert not hasattr(_vault_records, "execute_verified_write")
    assert not hasattr(_vault_folders, "execute_verified_write")


def test_wave1b_record_object_update_missing_type_fails_closed() -> None:
    """Missing data['type'] and record.type_name on record_object update must fail closed."""
    from keeper_manifest.providers._gateway._contract_base import _verify_effect_projections
    from keeper_manifest.providers._gateway._contracts_vault import _VAULT_RECORD_UPDATE_CONTRACT

    intent = VaultRecordUpdateIntent(
        target_uid=UID_REC,
        update_mode="record_object",
        expected_record_type="login",
    )
    ctx_missing: dict[str, Any] = {
        "data": {"title": "No Type Here"},
        "record": SimpleNamespace(title="No Type Here"),
    }
    with pytest.raises(UncertainWriteEffectError, match="expected_record_type"):
        _verify_effect_projections(
            _VAULT_RECORD_UPDATE_CONTRACT,
            intent,
            UID_REC,
            ctx_missing,
            {},
        )
    ctx_present: dict[str, Any] = {
        "data": {"type": "login", "title": "Typed"},
        "record": SimpleNamespace(title="Typed", type_name="login"),
    }
    _verify_effect_projections(
        _VAULT_RECORD_UPDATE_CONTRACT,
        intent,
        UID_REC,
        ctx_present,
        {},
    )
