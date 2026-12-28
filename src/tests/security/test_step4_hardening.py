"""Step 4 hardening regression holdouts (authority target_mc, folder pinning, vault projections)."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.providers._gateway._contract_base import (
    UncertainWriteEffectError,
    _fields_match_expected,
)
from keeper_manifest.providers._gateway._contracts_ksm import (
    KsmAppCreateIntent,
    KsmAppDeleteIntent,
    KsmShareMutateIntent,
    _precondition_ksm_app_create,
)
from keeper_manifest.providers._gateway._contracts_vault import (
    VaultRecordCreateIntent,
    VaultRecordUpdateIntent,
    _precondition_vault_create,
    _verify_vault_create_raw,
)
from keeper_manifest.providers._gateway._transport import _dispatch_vault_record_add_sdk
from keeper_manifest.providers._gateway.authority import (
    IntentAuthorityIssuer,
    verify_issued_authority,
)
from keeper_manifest.providers._gateway.operations import SEALED_OPERATION_CONTRACTS
from keeper_manifest.providers._gateway.scope import ImmutableStartupScope
from keeper_manifest.providers._write_leases import (
    acquire_create_lease,
    acquire_write_lease,
)

UID_FOLDER = base64.urlsafe_b64encode(b"\x01" * 16).decode("ascii").rstrip("=")
UID_REC = base64.urlsafe_b64encode(b"\x02" * 16).decode("ascii").rstrip("=")
UID_APP = base64.urlsafe_b64encode(b"\x03" * 16).decode("ascii").rstrip("=")
UID_SEC = base64.urlsafe_b64encode(b"\x04" * 16).decode("ascii").rstrip("=")


class _Owner:
    def __init__(self, owner: bool) -> None:
        self.owner = owner


def _scope(
    *,
    tenant: str = "t1",
    mc: str = "mc1",
    startup_folder_uid: str | None = None,
    allowed_target_mcs: frozenset[str] = frozenset(),
) -> ImmutableStartupScope:
    return ImmutableStartupScope(
        tenant_id=tenant,
        mc_context_id=mc,
        startup_folder_uid=startup_folder_uid,
        allowed_target_mcs=allowed_target_mcs,
        enterprise_id=tenant,
        active_mc_id=mc,
    )


def _params(*, tenant: str = "t1", mc: str = "mc1") -> SimpleNamespace:
    return SimpleNamespace(
        enterprise_id=tenant,
        mc_context_id=mc,
        record_cache={
            UID_REC: {
                "record_uid": UID_REC,
                "version": 3,
                "revision": "rev-1",
                "data_unencrypted": json.dumps({"type": "login", "title": "t", "fields": []}),
            },
            UID_APP: {
                "record_uid": UID_APP,
                "version": 5,
                "revision": "rev-1",
                "data_unencrypted": json.dumps({"type": "app", "title": "app"}),
            },
        },
        record_owner_cache={
            UID_REC: _Owner(True),
            UID_APP: _Owner(True),
        },
        subfolder_record_cache={},
        shared_folder_cache={},
        folder_cache={},
    )


def _write_lease(
    *,
    target_id: str,
    resource_type: str,
    action: str,
    observed_revision: str = "rev-1",
) -> Any:
    _verified, lease = acquire_write_lease(
        [{"uid": target_id, "title": target_id}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=action,
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type=resource_type,
        observed_revision=observed_revision,
        owner_proof=True,
        target_id=target_id,
        entity_label=resource_type,
    )
    return lease


def _make_target_mc_case(kind: str, target_mc: str | None) -> tuple[Any, Any, str]:
    if kind == "vault_update":
        intent: Any = VaultRecordUpdateIntent(
            target_uid=UID_REC,
            target_mc=target_mc,
            update_mode="record_object",
            expected_title="Updated",
        )
        lease: Any = _write_lease(target_id=UID_REC, resource_type="record", action="update")
        return intent, lease, "rev-1"
    if kind == "ksm_app_create":
        intent = KsmAppCreateIntent(name="App", uid_ref="app.1", target_mc=target_mc)
        lease = acquire_create_lease(
            tenant_id="t1",
            mc_context_id="mc1",
            resource_type="ksm_app",
            uid_ref="app.1",
            owner_proof=True,
        )
        return intent, lease, "create"
    if kind == "ksm_app_delete":
        intent = KsmAppDeleteIntent(target_uid=UID_APP, target_mc=target_mc)
        lease = _write_lease(target_id=UID_APP, resource_type="ksm_app", action="delete")
        return intent, lease, "rev-1"
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=UID_APP,
        secret_uids=(UID_SEC,),
        editable=False,
        target_mc=target_mc,
    )
    lease = _write_lease(target_id=UID_APP, resource_type="ksm_share", action="update")
    return intent, lease, "rev-1"


@pytest.mark.parametrize(
    "kind", ["vault_update", "ksm_app_create", "ksm_app_delete", "ksm_share_mutate"]
)
def test_authority_issue_and_verify_reject_unauthorized_target_mc(kind: str) -> None:
    params = _params()
    empty_mc_scope = _scope(allowed_target_mcs=frozenset())
    intent, lease, rev = _make_target_mc_case(kind, "mc-unauthorized")

    with pytest.raises(PermissionError, match="target_mc"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b'{"op":"mc-check"}',
            params=params,
            scope=empty_mc_scope,
            lease=lease,
            observed_revision=rev,
        )
    assert lease.consumed is False

    # Also prove standalone verify_issued_authority rejects target_mc outside a narrower scope.
    wide_scope = _scope(allowed_target_mcs=frozenset({"mc-allowed"}))
    ok_intent, ok_lease, ok_rev = _make_target_mc_case(kind, "mc-allowed")
    auth = IntentAuthorityIssuer.issue_direct_cli(
        ok_intent,
        canonical_bytes=b'{"op":"mc-check-verify"}',
        params=params,
        scope=wide_scope,
        lease=ok_lease,
        observed_revision=ok_rev,
    )
    with pytest.raises(PermissionError, match="target_mc"):
        verify_issued_authority(
            auth,
            scope=empty_mc_scope,
            params=params,
            observed_revision=ok_rev,
        )


def test_ksm_app_create_precondition_rejects_target_mc_with_empty_allowlist() -> None:
    scope = _scope(allowed_target_mcs=frozenset())
    params = _params()
    intent = KsmAppCreateIntent(name="App", uid_ref="app.1", target_mc="mc-other")
    with pytest.raises(PermissionError, match="target_mc"):
        _precondition_ksm_app_create(intent, scope, params)


@pytest.mark.parametrize("use_add_record_to_folder", [False, True])
def test_root_create_rejected_on_folder_pinned_session_zero_dispatches(
    monkeypatch: pytest.MonkeyPatch,
    use_add_record_to_folder: bool,
) -> None:
    from keeper_manifest.providers import _commander_facade

    dispatches: list[str] = []

    class _BoomCmd:
        def execute(self, *_a: Any, **_kw: Any) -> str:
            dispatches.append("execute")
            return UID_REC

    fake_vault = SimpleNamespace(TypedRecord=lambda: SimpleNamespace())
    fake_rm = SimpleNamespace(add_record_to_folder=lambda *_a, **_kw: dispatches.append("add"))
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)

    params = _params()
    pinned_scope = _scope(startup_folder_uid=UID_FOLDER)
    unpinned_scope = _scope(startup_folder_uid=None)
    intent = VaultRecordCreateIntent(
        folder_uid="",
        allow_root=True,
        record_type="general",
        title="root-escape",
        use_add_record_to_folder=use_add_record_to_folder,
    )
    lease = acquire_create_lease(
        tenant_id="t1",
        mc_context_id="mc1",
        resource_type="general",
        uid_ref="root-escape",
        owner_proof=True,
    )

    with pytest.raises(PermissionError, match="startup_folder_uid"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent,
            canonical_bytes=b'{"root":"escape"}',
            params=params,
            scope=pinned_scope,
            lease=lease,
            observed_revision="create",
        )
    with pytest.raises(PermissionError, match="startup_folder_uid"):
        _precondition_vault_create(intent, pinned_scope, params)
    with pytest.raises(PermissionError, match="startup_folder_uid"):
        _dispatch_vault_record_add_sdk(
            SEALED_OPERATION_CONTRACTS[VaultRecordCreateIntent],
            intent,
            scope=pinned_scope,
            params=params,
            lease=lease,
            canonical_bytes=b'{"root":"escape"}',
            run_cmd=None,
            command_cls=_BoomCmd,
            observed_revision="create",
            uid_ref="root-escape",
        )
    # Issued under unpinned scope, rejected when verified under folder-pinned scope.
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=b'{"root":"ok-unpinned"}',
        params=params,
        scope=unpinned_scope,
        lease=lease,
        observed_revision="create",
    )
    with pytest.raises(PermissionError, match="startup_folder_uid"):
        verify_issued_authority(auth, scope=pinned_scope, params=params, observed_revision="create")
    assert dispatches == []
    assert lease.consumed is False


def test_fields_match_expected_strict_empty_and_none_values() -> None:
    assert _fields_match_expected([], [], generated_password_allowed=False) is True
    assert (
        _fields_match_expected(
            [{"type": "login", "value": ["unexpected"]}],
            [],
            generated_password_allowed=False,
        )
        is False
    )
    assert (
        _fields_match_expected(
            [{"type": "password", "value": ["generated"]}],
            [],
            generated_password_allowed=True,
        )
        is True
    )
    assert (
        _fields_match_expected(
            [{"type": "login", "value": ["unexpected"]}],
            [],
            generated_password_allowed=True,
        )
        is False
    )
    # Omitted or explicit None value must NOT match arbitrary observed values unless generated pw.
    assert (
        _fields_match_expected(
            [{"type": "login", "value": ["tampered"]}],
            [{"type": "login"}],
            generated_password_allowed=False,
        )
        is False
    )
    assert (
        _fields_match_expected(
            [{"type": "login", "value": ["tampered"]}],
            [{"type": "login", "value": None}],
            generated_password_allowed=False,
        )
        is False
    )
    assert (
        _fields_match_expected(
            [{"type": "password", "value": ["GenPass!1"]}],
            [{"type": "password"}],
            generated_password_allowed=True,
        )
        is True
    )


def test_vault_create_empty_lists_and_add_record_to_folder_type_required() -> None:
    scope = _scope(startup_folder_uid=None)
    intent_empty = VaultRecordCreateIntent(
        folder_uid=UID_FOLDER,
        record_type="general",
        title="EmptyLists",
        fields_json="[]",
        custom_json="[]",
    )

    def _raw(data: dict[str, Any]) -> SimpleNamespace:
        return SimpleNamespace(
            enterprise_id="t1",
            mc_context_id="mc1",
            record_cache={UID_REC: {"record_uid": UID_REC, "data_unencrypted": json.dumps(data)}},
            subfolder_record_cache={UID_FOLDER: {UID_REC}},
            shared_folder_cache={},
        )

    _verify_vault_create_raw(
        intent_empty, scope, UID_REC, _raw({"type": "general", "title": "EmptyLists"})
    )
    _verify_vault_create_raw(
        intent_empty,
        scope,
        UID_REC,
        _raw({"type": "general", "title": "EmptyLists", "fields": [], "custom": []}),
    )
    with pytest.raises(UncertainWriteEffectError, match="fields_json"):
        _verify_vault_create_raw(
            intent_empty,
            scope,
            UID_REC,
            _raw(
                {
                    "type": "general",
                    "title": "EmptyLists",
                    "fields": [{"type": "login", "value": ["injected"]}],
                    "custom": [],
                }
            ),
        )
    with pytest.raises(UncertainWriteEffectError, match="custom_json"):
        _verify_vault_create_raw(
            intent_empty,
            scope,
            UID_REC,
            _raw(
                {
                    "type": "general",
                    "title": "EmptyLists",
                    "fields": [],
                    "custom": [{"type": "text", "label": "x", "value": ["injected"]}],
                }
            ),
        )

    # use_add_record_to_folder=True MUST fail closed when readback omits "type" or mismatches.
    intent_sidecar = VaultRecordCreateIntent(
        folder_uid="",
        allow_root=True,
        record_type="general",
        title="Sidecar",
        notes='{"ok":true}',
        use_add_record_to_folder=True,
    )
    raw_missing_type = SimpleNamespace(
        enterprise_id="t1",
        mc_context_id="mc1",
        record_cache={
            UID_REC: {
                "record_uid": UID_REC,
                "data_unencrypted": json.dumps({"title": "Sidecar", "notes": '{"ok":true}'}),
            }
        },
        subfolder_record_cache={},
        shared_folder_cache={},
    )
    with pytest.raises(UncertainWriteEffectError, match="record_type"):
        _verify_vault_create_raw(intent_sidecar, scope, UID_REC, raw_missing_type)


def test_fields_match_expected_tolerates_empty_commander_fileref() -> None:
    expected = [{"type": "login", "value": ["u"]}]
    assert (
        _fields_match_expected(
            [{"type": "login", "value": ["u"]}, {"type": "fileRef", "value": []}],
            expected,
            generated_password_allowed=False,
        )
        is True
    )
    assert (
        _fields_match_expected(
            [{"type": "fileRef", "value": []}],
            [],
            generated_password_allowed=False,
        )
        is True
    )
    assert (
        _fields_match_expected(
            [{"type": "fileRef", "value": None}],
            [],
            generated_password_allowed=False,
        )
        is True
    )
    assert (
        _fields_match_expected(
            [{"type": "fileRef"}],
            [],
            generated_password_allowed=False,
        )
        is True
    )
    assert (
        _fields_match_expected(
            [{"type": "fileRef", "value": [], "label": "", "name": "", "key": ""}],
            [],
            generated_password_allowed=False,
        )
        is True
    )
    assert (
        _fields_match_expected(
            [{"type": "fileRef", "value": [], "label": None, "name": None, "key": None}],
            [],
            generated_password_allowed=False,
        )
        is True
    )

    # Negative fail-closed cases:
    # 1. Non-empty fileRef (or non-list/non-None value)
    for bad_value in (["ATTACH_UID"], [1], ""):
        assert (
            _fields_match_expected(
                [{"type": "login", "value": ["u"]}, {"type": "fileRef", "value": bad_value}],
                expected,
                generated_password_allowed=False,
            )
            is False
        )
    # 2. Labeled / named / keyed fileRef
    for bad_meta in ({"label": "docs"}, {"name": "docs"}, {"key": "docs"}):
        assert (
            _fields_match_expected(
                [{"type": "login", "value": ["u"]}, {"type": "fileRef", "value": [], **bad_meta}],
                expected,
                generated_password_allowed=False,
            )
            is False
        )
    # 3. Extra surprise keys on fileRef
    for bad_extra in ({"required": True}, {"extra": "x"}):
        assert (
            _fields_match_expected(
                [{"type": "login", "value": ["u"]}, {"type": "fileRef", "value": [], **bad_extra}],
                expected,
                generated_password_allowed=False,
            )
            is False
        )
    # 4. Unexpected empty non-fileRef field
    for bad_type in ("text", "login", "password"):
        assert (
            _fields_match_expected(
                [{"type": "login", "value": ["u"]}, {"type": bad_type, "value": []}],
                expected,
                generated_password_allowed=False,
            )
            is False
        )


def test_vault_create_contract_tolerates_commander_empty_fileref_and_fails_closed() -> None:
    scope = _scope(startup_folder_uid=None)
    intent = VaultRecordCreateIntent(
        folder_uid=UID_FOLDER,
        record_type="login",
        title="CommanderCreate",
        fields_json='[{"type":"login","value":["u"]}]',
        custom_json="[]",
    )

    def _raw(data: dict[str, Any]) -> SimpleNamespace:
        return SimpleNamespace(
            enterprise_id="t1",
            mc_context_id="mc1",
            record_cache={UID_REC: {"record_uid": UID_REC, "data_unencrypted": json.dumps(data)}},
            subfolder_record_cache={UID_FOLDER: {UID_REC}},
            shared_folder_cache={},
        )

    # Commander 18.2.1 RecordAddCommand appends {"type": "fileRef", "value": []} to fields[]
    # (when the record type defines fileRef) or custom[] (fallback).
    _verify_vault_create_raw(
        intent,
        scope,
        UID_REC,
        _raw(
            {
                "type": "login",
                "title": "CommanderCreate",
                "fields": [{"type": "login", "value": ["u"]}, {"type": "fileRef", "value": []}],
                "custom": [],
            }
        ),
    )
    _verify_vault_create_raw(
        intent,
        scope,
        UID_REC,
        _raw(
            {
                "type": "login",
                "title": "CommanderCreate",
                "fields": [{"type": "login", "value": ["u"]}],
                "custom": [{"type": "fileRef", "value": []}],
            }
        ),
    )

    for bad_extra_field in (
        {"type": "fileRef", "value": ["ATTACH_UID"]},
        {"type": "fileRef", "value": [], "label": "docs"},
        {"type": "fileRef", "value": [], "extra": "x"},
        {"type": "text", "value": []},
    ):
        with pytest.raises(UncertainWriteEffectError, match="fields_json"):
            _verify_vault_create_raw(
                intent,
                scope,
                UID_REC,
                _raw(
                    {
                        "type": "login",
                        "title": "CommanderCreate",
                        "fields": [{"type": "login", "value": ["u"]}, bad_extra_field],
                        "custom": [],
                    }
                ),
            )

    with pytest.raises(UncertainWriteEffectError, match="custom_json"):
        _verify_vault_create_raw(
            intent,
            scope,
            UID_REC,
            _raw(
                {
                    "type": "login",
                    "title": "CommanderCreate",
                    "fields": [{"type": "login", "value": ["u"]}],
                    "custom": [{"type": "fileRef", "value": ["ATTACH_UID"]}],
                }
            ),
        )
