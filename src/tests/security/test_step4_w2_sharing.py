"""Step 4 Wave 2 negative holdouts and end-to-end proofs for ``sharing.acl.mutate``."""

from __future__ import annotations

import base64
import datetime
import json
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.commands.folder import FolderRemoveCommand, FolderRenameCommand
from keepercommander.commands.ksm import KSMCommand
from keepercommander.commands.register import ShareFolderCommand
from keepercommander.subfolder import RootFolderNode, SharedFolderNode, UserFolderNode

from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.providers._gateway._contracts_sharing import (
    SharingAclMutateIntent,
    SharingAclReadbackSnapshot,
    _canonical_sharing_kwargs_bytes,
)
from keeper_manifest.providers._gateway._deferred_routes import DEFERRED_LEGACY_WRITE_ROUTES
from keeper_manifest.providers._gateway._transport import (
    TRANSPORT_DISPATCHERS,
    _dispatch_sharing_folder_native_sdk,
)
from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
from keeper_manifest.providers._gateway.executor import execute_sealed_operation
from keeper_manifest.providers._gateway.operations import (
    SEALED_OPERATION_CONTRACTS,
    UncertainWriteEffectError,
)
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    startup_scope_from_params,
)
from keeper_manifest.providers._write_leases import acquire_write_lease


def _b64_uid(raw: bytes) -> str:
    assert len(raw) == 16
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _raw_uid(uid: str) -> bytes:
    return base64.urlsafe_b64decode(uid + "=" * (-len(uid) % 4))


ACCT_RAW = b"w2-owner-acct-01"
ACCT_UID = _b64_uid(ACCT_RAW)
FOREIGN_ACCT_RAW = b"w2-other-acct-02"
UF_UID = _b64_uid(b"w2-user-fldr-001")
SF_RAW = b"w2-shrd-fldr-001"
SF_UID = _b64_uid(SF_RAW)
REC_UID = _b64_uid(b"w2-record-uid-01")
APP_RAW = b"w2-ksm-app-uid-1"
APP_UID = _b64_uid(APP_RAW)
OTHER_UID = _b64_uid(b"w2-other-uid-001")


def _make_owned_params(
    *,
    account_raw: bytes = ACCT_RAW,
    enterprise_id: str | None = None,
    mc_context_id: str | None = None,
    user_folder_uid: str = UF_UID,
    shared_folder_uid: str = SF_UID,
    shared_folder_owner: bytes = ACCT_RAW,
    record_uid: str = REC_UID,
    record_owner: bool | None = True,
    app_uid: str = APP_UID,
    app_owner: bool | None = True,
) -> Any:
    root = RootFolderNode()
    root.uid = ""
    root.type = "/"
    root.subfolders = [user_folder_uid, shared_folder_uid]

    uf = UserFolderNode()
    uf.uid = user_folder_uid
    uf.name = "OldUserFolder"
    uf.color = "none"
    uf.parent_uid = ""
    uf.subfolders = []

    sf = SharedFolderNode()
    sf.uid = shared_folder_uid
    sf.name = "OwnedShared"
    sf.parent_uid = ""
    sf.subfolders = []

    record_cache: dict[str, Any] = {
        record_uid: {"record_uid": record_uid},
        app_uid: {"record_uid": app_uid},
    }
    record_owner_cache: dict[str, Any] = {}
    if record_owner is not None:
        record_owner_cache[record_uid] = SimpleNamespace(owner=record_owner)
    if app_owner is not None:
        record_owner_cache[app_uid] = SimpleNamespace(owner=app_owner)

    params = SimpleNamespace(
        account_uid_bytes=account_raw,
        enterprise_id=enterprise_id,
        mc_context_id=mc_context_id,
        root_folder=root,
        folder_cache={user_folder_uid: uf, shared_folder_uid: sf},
        shared_folder_cache={
            shared_folder_uid: {
                "shared_folder_uid": shared_folder_uid,
                "owner_account_uid": _b64_uid(shared_folder_owner),
                "users": [],
                "teams": [],
                "records": [],
                "default_manage_records": False,
                "default_manage_users": False,
                "default_can_edit": False,
                "default_can_share": False,
            }
        },
        subfolder_record_cache={user_folder_uid: set(), shared_folder_uid: set()},
        record_cache=record_cache,
        record_owner_cache=record_owner_cache,
        _shared_folder_owner_bytes=shared_folder_owner,
    )
    return params


def _install_sync_and_owner_mocks(monkeypatch: pytest.MonkeyPatch, params: Any) -> None:
    from keepercommander import api
    from keepercommander.proto import SyncDown_pb2

    def _fake_comm(*_a: Any, **_kw: Any) -> Any:
        snapshot = SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR)
        snapshot.sharedFolders.add(
            sharedFolderUid=SF_RAW,
            ownerAccountUid=params._shared_folder_owner_bytes,
        )
        return snapshot

    monkeypatch.setattr(api, "sync_down", lambda _p: None)
    monkeypatch.setattr(api, "communicate_rest", _fake_comm)


def _issue_and_lease(
    intent: SharingAclMutateIntent,
    params: Any,
    *,
    scope: ImmutableStartupScope | None = None,
    canonical_bytes: bytes | None = None,
    observed_revision: str = "rev-1",
) -> tuple[Any, Any, ImmutableStartupScope]:
    active_scope = scope or startup_scope_from_params(params)
    _verified, lease = acquire_write_lease(
        [{"uid": intent.target_uid, "title": intent.target_uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=intent.lease_action,  # type: ignore[arg-type]
        tenant_id=active_scope.tenant_id,
        mc_context_id=active_scope.mc_context_id,
        resource_type=intent.resource_type,
        observed_revision=observed_revision,
        owner_proof=True,
        target_id=intent.target_uid,
        entity_label="sharing target",
    )
    payload = canonical_bytes or _canonical_sharing_kwargs_bytes(_default_kwargs_for_intent(intent))
    authority = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=payload,
        params=params,
        scope=active_scope,
        lease=lease,
        observed_revision=observed_revision,
    )
    return authority, lease, active_scope


def _default_kwargs_for_intent(intent: SharingAclMutateIntent) -> dict[str, Any]:
    if intent.mode == "rndir":
        return {
            "folder": intent.target_uid,
            "name": intent.folder_name,
            "color": intent.folder_color,
            "quiet": True,
        }
    if intent.mode == "rmdir":
        return {"pattern": [intent.target_uid], "force": True, "quiet": True}
    if intent.mode == "share-folder":
        return {
            "action": intent.acl_action,
            "folder": [intent.target_uid],
            "user": list(intent.grantees) if intent.grantees else None,
            "record": list(intent.record_uids) if intent.record_uids else None,
            "manage_records": (
                None
                if intent.manage_records is None
                else ("on" if intent.manage_records else "off")
            ),
            "manage_users": (
                None if intent.manage_users is None else ("on" if intent.manage_users else "off")
            ),
            "can_edit": None if intent.can_edit is None else ("on" if intent.can_edit else "off"),
            "can_share": None
            if intent.can_share is None
            else ("on" if intent.can_share else "off"),
            "force": intent.force,
            "expire_at": None,
            "expire_in": None,
            "force_remove_share": False,
            "rotate_on_expiration": False,
        }
    return {"argv": list(SEALED_OPERATION_CONTRACTS[SharingAclMutateIntent].build_command(intent))}


# ---------------------------------------------------------------------------
# Registry & deferral guard invariants
# ---------------------------------------------------------------------------


def test_sharing_acl_contract_and_dispatcher_registered() -> None:
    contract = SEALED_OPERATION_CONTRACTS[SharingAclMutateIntent]
    assert contract.operation_name == "sharing.acl.mutate"
    assert contract.transport_kind == "sharing_folder_native_sdk"
    assert "sharing_folder_native_sdk" in TRANSPORT_DISPATCHERS
    assert "sharing_cli" in TRANSPORT_DISPATCHERS

    legacy = {v for v in DEFERRED_LEGACY_WRITE_ROUTES.values() if v.startswith("legacy_verified:")}
    assert legacy == {
        "legacy_verified:deferred_post_rpc_batch_verify",
        "legacy_verified:deferred_scim_create_readback_id",
        "legacy_verified:deferred_non_keeper_kubectl_store",
        "legacy_verified:deferred_non_keeper_kubectl_externalsecret",
    }
    for file_path, _qn, _idx in DEFERRED_LEGACY_WRITE_ROUTES:
        assert "_sharing_apply.py" not in file_path


# ---------------------------------------------------------------------------
# Failure Class 1: malformed / duplicate / flag-prefixed tokens (0 dispatches)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "exc_type"),
    [
        # Bad target_uid across modes
        (
            {
                "mode": "rndir",
                "target_uid": "--evil",
                "resource_type": "sharing_folder",
                "folder_name": "New",
            },
            ValueError,
        ),
        (
            {
                "mode": "rmdir",
                "target_uid": "none",
                "resource_type": "sharing_folder",
            },
            ValueError,
        ),
        (
            {
                "mode": "share-folder",
                "target_uid": "bad:uid",
                "resource_type": "sharing_shared_folder",
                "acl_action": "grant",
                "grantees": ("alice@example.invalid",),
                "manage_records": True,
            },
            ValueError,
        ),
        (
            {
                "mode": "share-record-grant",
                "target_uid": "",
                "resource_type": "sharing_record_share",
                "user_email": "alice@example.invalid",
                "can_edit": True,
                "can_share": False,
            },
            ValueError,
        ),
        (
            {
                "mode": "share-record-revoke",
                "target_uid": "-flag",
                "resource_type": "sharing_record_share",
                "user_email": "alice@example.invalid",
            },
            ValueError,
        ),
        (
            {
                "mode": "ksm-share-add",
                "target_uid": SF_UID,
                "resource_type": "sharing_shared_folder",
                "ksm_app_uid": "--app-override",
                "ksm_editable": True,
            },
            ValueError,
        ),
        # Duplicate / flag-prefixed grantees & record_uids
        (
            {
                "mode": "share-folder",
                "target_uid": SF_UID,
                "resource_type": "sharing_shared_folder",
                "acl_action": "grant",
                "grantees": ("Alice@example.invalid", "alice@example.invalid"),
                "manage_records": True,
            },
            ValueError,
        ),
        (
            {
                "mode": "share-folder",
                "target_uid": SF_UID,
                "resource_type": "sharing_shared_folder",
                "acl_action": "grant",
                "grantees": ("-e",),
                "manage_records": True,
            },
            ValueError,
        ),
        (
            {
                "mode": "share-folder",
                "target_uid": SF_UID,
                "resource_type": "sharing_shared_folder",
                "acl_action": "grant",
                "record_uids": (REC_UID, REC_UID),
                "can_edit": True,
            },
            ValueError,
        ),
        # Flag-prefixed / malformed email and rename args
        (
            {
                "mode": "rndir",
                "target_uid": UF_UID,
                "resource_type": "sharing_folder",
                "folder_name": "--injected",
            },
            ValueError,
        ),
        (
            {
                "mode": "share-record-grant",
                "target_uid": REC_UID,
                "resource_type": "sharing_record_share",
                "user_email": "--evil@example.invalid",
                "can_edit": True,
                "can_share": False,
            },
            ValueError,
        ),
        (
            {
                "mode": "share-record-revoke",
                "target_uid": REC_UID,
                "resource_type": "sharing_record_share",
                "user_email": "not-an-email",
            },
            ValueError,
        ),
        # Non-bool permission flags / invalid expiration / forbidden expiration on share-folder
        (
            {
                "mode": "share-record-grant",
                "target_uid": REC_UID,
                "resource_type": "sharing_record_share",
                "user_email": "alice@example.invalid",
                "can_edit": 1,
                "can_share": False,
            },
            TypeError,
        ),
        (
            {
                "mode": "share-record-grant",
                "target_uid": REC_UID,
                "resource_type": "sharing_record_share",
                "user_email": "alice@example.invalid",
                "can_edit": True,
                "can_share": False,
                "expiration_iso": "not-a-timestamp",
            },
            ValueError,
        ),
        (
            {
                "mode": "share-folder",
                "target_uid": SF_UID,
                "resource_type": "sharing_shared_folder",
                "acl_action": "grant",
                "grantees": ("alice@example.invalid",),
                "manage_records": True,
                "expiration_iso": "2027-01-01T00:00:00Z",
            },
            ValueError,
        ),
        (
            {
                "mode": "ksm-share-add",
                "target_uid": SF_UID,
                "resource_type": "sharing_shared_folder",
                "ksm_app_uid": APP_UID,
                "ksm_editable": "yes",
            },
            TypeError,
        ),
    ],
)
def test_fc1_malformed_duplicate_or_flag_prefixed_tokens_rejected(
    kwargs: dict[str, Any], exc_type: type[Exception]
) -> None:
    with pytest.raises(exc_type):
        SharingAclMutateIntent(**kwargs)


# ---------------------------------------------------------------------------
# Failure Class 2: missing ownership across all 4 routes (0 dispatches)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("intent", "params_kwargs"),
    [
        (
            SharingAclMutateIntent(
                mode="share-folder",
                target_uid=SF_UID,
                resource_type="sharing_shared_folder",
                acl_action="grant",
                grantees=("alice@example.invalid",),
                manage_records=True,
                manage_users=False,
            ),
            {"shared_folder_owner": FOREIGN_ACCT_RAW},
        ),
        (
            SharingAclMutateIntent(
                mode="rndir",
                target_uid=UF_UID,
                resource_type="sharing_folder",
                folder_name="Renamed",
            ),
            {"user_folder_uid": OTHER_UID},
        ),
        (
            SharingAclMutateIntent(
                mode="share-record-grant",
                target_uid=REC_UID,
                resource_type="sharing_record_share",
                user_email="alice@example.invalid",
                can_edit=True,
                can_share=False,
            ),
            {"record_owner": False},
        ),
        (
            SharingAclMutateIntent(
                mode="share-record-revoke",
                target_uid=REC_UID,
                resource_type="sharing_record_share",
                user_email="alice@example.invalid",
            ),
            {"record_owner": None},
        ),
        (
            SharingAclMutateIntent(
                mode="ksm-share-add",
                target_uid=SF_UID,
                resource_type="sharing_shared_folder",
                ksm_app_uid=APP_UID,
                ksm_editable=True,
            ),
            {"shared_folder_owner": FOREIGN_ACCT_RAW, "app_owner": True},
        ),
        (
            SharingAclMutateIntent(
                mode="ksm-share-add",
                target_uid=SF_UID,
                resource_type="sharing_shared_folder",
                ksm_app_uid=APP_UID,
                ksm_editable=True,
            ),
            {"shared_folder_owner": ACCT_RAW, "app_owner": False},
        ),
    ],
)
def test_fc2_missing_ownership_refused_with_zero_dispatches(
    monkeypatch: pytest.MonkeyPatch,
    intent: SharingAclMutateIntent,
    params_kwargs: dict[str, Any],
) -> None:
    params = _make_owned_params(**params_kwargs)
    _install_sync_and_owner_mocks(monkeypatch, params)
    authority, lease, scope = _issue_and_lease(intent, params)
    dispatches: list[Any] = []

    class _BoomCmd:
        def execute(self, *_a: Any, **_kw: Any) -> Any:
            dispatches.append(("native", _kw))
            return None

    with pytest.raises((OwnershipError, CapabilityError)):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=_BoomCmd,
            run_cmd=lambda argv: dispatches.append(("cli", argv)) or "",
            observed_revision="rev-1",
            readback=lambda *_a, **_kw: params,
        )
    assert dispatches == []


def test_fc2_direct_dispatcher_also_refuses_unowned_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _make_owned_params(record_owner=False)
    _install_sync_and_owner_mocks(monkeypatch, params)
    intent = SharingAclMutateIntent(
        mode="share-record-grant",
        target_uid=REC_UID,
        resource_type="sharing_record_share",
        user_email="alice@example.invalid",
        can_edit=True,
        can_share=False,
    )
    _authority, lease, scope = _issue_and_lease(intent, params)
    dispatches: list[list[str]] = []
    contract = SEALED_OPERATION_CONTRACTS[SharingAclMutateIntent]
    with pytest.raises(OwnershipError):
        _dispatch_sharing_folder_native_sdk(
            contract,
            intent,
            scope=scope,
            params=params,
            lease=lease,
            canonical_bytes=None,
            run_cmd=lambda argv: dispatches.append(list(argv)) or "",
            command_cls=None,
            observed_revision="rev-1",
            uid_ref=None,
        )
    assert dispatches == []


# ---------------------------------------------------------------------------
# Failure Class 3: wrong MC / tenant scope (PermissionError, 0 dispatches)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "intent_factory",
    [
        lambda: SharingAclMutateIntent(
            mode="share-folder",
            target_uid=SF_UID,
            resource_type="sharing_shared_folder",
            target_mc="mc-forbidden",
            acl_action="grant",
            grantees=("alice@example.invalid",),
            manage_records=True,
            manage_users=False,
        ),
        lambda: SharingAclMutateIntent(
            mode="share-record-grant",
            target_uid=REC_UID,
            resource_type="sharing_record_share",
            target_mc="mc-forbidden",
            user_email="alice@example.invalid",
            can_edit=True,
            can_share=False,
        ),
        lambda: SharingAclMutateIntent(
            mode="share-record-revoke",
            target_uid=REC_UID,
            resource_type="sharing_record_share",
            target_mc="mc-forbidden",
            user_email="alice@example.invalid",
        ),
        lambda: SharingAclMutateIntent(
            mode="ksm-share-add",
            target_uid=SF_UID,
            resource_type="sharing_shared_folder",
            target_mc="mc-forbidden",
            ksm_app_uid=APP_UID,
            ksm_editable=True,
        ),
    ],
)
def test_fc3_wrong_mc_scope_refused_with_zero_dispatches(
    monkeypatch: pytest.MonkeyPatch,
    intent_factory: Any,
) -> None:
    params = _make_owned_params(enterprise_id="ent-1", mc_context_id="mc-allowed")
    _install_sync_and_owner_mocks(monkeypatch, params)
    scope = startup_scope_from_params(params, allowed_target_mcs=frozenset({"mc-allowed"}))
    intent = intent_factory()
    dispatches: list[Any] = []
    with pytest.raises(PermissionError):
        _issue_and_lease(intent, params, scope=scope)
    assert dispatches == []


def test_fc3_tampered_native_kwargs_rejected_with_zero_dispatches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _make_owned_params()
    _install_sync_and_owner_mocks(monkeypatch, params)
    intent = SharingAclMutateIntent(
        mode="share-folder",
        target_uid=SF_UID,
        resource_type="sharing_shared_folder",
        acl_action="grant",
        grantees=("alice@example.invalid",),
        manage_records=True,
        manage_users=False,
        force=True,
    )
    tampered = _default_kwargs_for_intent(intent)
    tampered["force_remove_share"] = True
    authority, lease, scope = _issue_and_lease(
        intent, params, canonical_bytes=_canonical_sharing_kwargs_bytes(tampered)
    )
    dispatches: list[Any] = []

    class _BoomCmd:
        def execute(self, *_a: Any, **_kw: Any) -> Any:
            dispatches.append(_kw)

    with pytest.raises(PermissionError, match="forbidden extra flag"):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=_BoomCmd,
            observed_revision="rev-1",
            readback=lambda *_a, **_kw: params,
        )
    assert dispatches == []


def test_fc3_tenant_drift_refused_with_zero_dispatches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _make_owned_params(enterprise_id="ent-1", mc_context_id="mc-1")
    _install_sync_and_owner_mocks(monkeypatch, params)
    intent = SharingAclMutateIntent(
        mode="share-record-grant",
        target_uid=REC_UID,
        resource_type="sharing_record_share",
        user_email="alice@example.invalid",
        can_edit=True,
        can_share=False,
    )
    authority, lease, scope = _issue_and_lease(intent, params)
    params.enterprise_id = "ent-OTHER"
    dispatches: list[list[str]] = []
    with pytest.raises(PermissionError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            run_cmd=lambda argv: dispatches.append(list(argv)) or "",
            observed_revision="rev-1",
            readback=lambda *_a, **_kw: params,
        )
    assert dispatches == []


# ---------------------------------------------------------------------------
# Failure Class 4 & 5: ambiguous readback & missing effect evidence
# ---------------------------------------------------------------------------


def test_fc4_fc5_share_folder_ambiguous_and_missing_effect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    intent = SharingAclMutateIntent(
        mode="share-folder",
        target_uid=SF_UID,
        resource_type="sharing_shared_folder",
        acl_action="grant",
        grantees=("alice@example.invalid",),
        manage_records=True,
        manage_users=False,
        force=True,
    )
    cases = [
        # Duplicate user entries (ambiguous readback)
        [
            {"username": "alice@example.invalid", "manage_records": True, "manage_users": False},
            {"username": "ALICE@example.invalid", "manage_records": True, "manage_users": False},
        ],
        # Wrong manage_users flag (missing effect evidence)
        [
            {"username": "alice@example.invalid", "manage_records": True, "manage_users": True},
        ],
        # Missing entry after write
        [],
    ]
    for users_after in cases:
        params = _make_owned_params()
        _install_sync_and_owner_mocks(monkeypatch, params)
        authority, lease, scope = _issue_and_lease(intent, params)

        class _NoopCmd:
            def execute(self, *_a: Any, **_kw: Any) -> None:
                params.shared_folder_cache[SF_UID]["users"] = list(users_after)

        with pytest.raises(UncertainWriteEffectError):
            execute_sealed_operation(
                authority,
                scope=scope,
                params=params,
                lease=lease,
                command_cls=_NoopCmd,
                observed_revision="rev-1",
                readback=lambda *_a, **_kw: params,
            )


def test_fc4_fc5_share_record_grant_and_revoke_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exp_dt = datetime.datetime(2027, 6, 1, 12, 0, 0, tzinfo=datetime.UTC)
    exp_ms = int(exp_dt.timestamp() * 1000)
    grant_intent = SharingAclMutateIntent(
        mode="share-record-grant",
        target_uid=REC_UID,
        resource_type="sharing_record_share",
        user_email="alice@example.invalid",
        can_edit=True,
        can_share=False,
        expiration_iso="2027-06-01T12:00:00Z",
    )
    bad_grant_perms = [
        # Duplicate match (ambiguous)
        [
            {
                "username": "alice@example.invalid",
                "editable": True,
                "shareable": False,
                "expiration": exp_ms,
            },
            {
                "username": "ALICE@example.invalid",
                "editable": True,
                "shareable": False,
                "expiration": exp_ms,
            },
        ],
        # Wrong permission
        [
            {
                "username": "alice@example.invalid",
                "editable": False,
                "shareable": False,
                "expiration": exp_ms,
            }
        ],
        # Expiration drift > 2000ms
        [
            {
                "username": "alice@example.invalid",
                "editable": True,
                "shareable": False,
                "expiration": exp_ms + 2500,
            }
        ],
        # Boolean expiration disguised as int
        [
            {
                "username": "alice@example.invalid",
                "editable": True,
                "shareable": False,
                "expiration": True,
            }
        ],
    ]
    for perms in bad_grant_perms:
        params = _make_owned_params()
        _install_sync_and_owner_mocks(monkeypatch, params)
        authority, lease, scope = _issue_and_lease(grant_intent, params)

        def _rb(
            _t: Any, _w: Any, *, bypass_cache: bool = True, _p: Any = params, _u: Any = perms
        ) -> Any:
            _ = bypass_cache
            _p.record_cache[REC_UID]["shares"] = {"user_permissions": _u}
            return _p

        with pytest.raises(UncertainWriteEffectError):
            execute_sealed_operation(
                authority,
                scope=scope,
                params=params,
                lease=lease,
                run_cmd=lambda _argv: "ok",
                observed_revision="rev-1",
                readback=_rb,
            )

    # Revoke still present -> fail closed
    revoke_intent = SharingAclMutateIntent(
        mode="share-record-revoke",
        target_uid=REC_UID,
        resource_type="sharing_record_share",
        user_email="alice@example.invalid",
    )
    params = _make_owned_params()
    _install_sync_and_owner_mocks(monkeypatch, params)
    authority, lease, scope = _issue_and_lease(revoke_intent, params)

    def _rb_still_present(_t: Any, _w: Any, *, bypass_cache: bool = True) -> Any:
        _ = bypass_cache
        params.record_cache[REC_UID]["shares"] = {
            "user_permissions": [{"username": "ALICE@example.invalid"}]
        }
        return params

    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            run_cmd=lambda _argv: "",
            observed_revision="rev-1",
            readback=_rb_still_present,
        )


def test_fc4_fc5_ksm_share_add_ambiguous_wrong_editable_and_already_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    intent = SharingAclMutateIntent(
        mode="ksm-share-add",
        target_uid=SF_UID,
        resource_type="sharing_shared_folder",
        ksm_app_uid=APP_UID,
        ksm_editable=True,
    )
    bad_app_infos: list[tuple[str, Any]] = [
        # "already" returned but share absent
        ("already", [SimpleNamespace(appRecordUid=APP_RAW, shares=[])]),
        # Duplicate matching app entries (ambiguous)
        (
            "ok",
            [
                SimpleNamespace(
                    appRecordUid=APP_RAW,
                    shares=[SimpleNamespace(secretUid=SF_RAW, editable=True)],
                ),
                SimpleNamespace(
                    appRecordUid=APP_RAW,
                    shares=[SimpleNamespace(secretUid=SF_RAW, editable=True)],
                ),
            ],
        ),
        # Duplicate matching secret share entries (ambiguous)
        (
            "ok",
            [
                SimpleNamespace(
                    appRecordUid=APP_RAW,
                    shares=[
                        SimpleNamespace(secretUid=SF_RAW, editable=True),
                        SimpleNamespace(secretUid=SF_RAW, editable=True),
                    ],
                )
            ],
        ),
        # Wrong editable=False
        (
            "ok",
            [
                SimpleNamespace(
                    appRecordUid=APP_RAW,
                    shares=[SimpleNamespace(secretUid=SF_RAW, editable=False)],
                )
            ],
        ),
        # Missing editable attribute
        (
            "ok",
            [SimpleNamespace(appRecordUid=APP_RAW, shares=[SimpleNamespace(secretUid=SF_RAW)])],
        ),
    ]
    for mode, app_info in bad_app_infos:
        params = _make_owned_params()
        _install_sync_and_owner_mocks(monkeypatch, params)
        authority, lease, scope = _issue_and_lease(intent, params)

        def _run(_argv: list[str], _mode: str = mode) -> str:
            if _mode == "already":
                raise CapabilityError(reason="share failed", context={"stderr": "Already shared"})
            return ""

        with pytest.raises(UncertainWriteEffectError):
            execute_sealed_operation(
                authority,
                scope=scope,
                params=params,
                lease=lease,
                run_cmd=_run,
                observed_revision="rev-1",
                readback=lambda *_a, _ai=app_info, _p=params, **_kw: SharingAclReadbackSnapshot(
                    params=_p, app_info=_ai
                ),
            )


# ---------------------------------------------------------------------------
# Positive end-to-end proofs for all 4 routes
# ---------------------------------------------------------------------------


def test_positive_end_to_end_all_four_sharing_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1a. Native rndir
    params = _make_owned_params()
    _install_sync_and_owner_mocks(monkeypatch, params)
    rndir_intent = SharingAclMutateIntent(
        mode="rndir",
        target_uid=UF_UID,
        resource_type="sharing_folder",
        folder_name="NewName",
        folder_color="blue",
    )
    authority, lease, scope = _issue_and_lease(rndir_intent, params)

    def _exec_rndir(_self: Any, active: Any, **kw: Any) -> None:
        assert kw == {"folder": UF_UID, "name": "NewName", "color": "blue", "quiet": True}
        active.folder_cache[UF_UID].name = "NewName"
        active.folder_cache[UF_UID].color = "blue"

    monkeypatch.setattr(FolderRenameCommand, "execute", _exec_rndir)
    res = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=FolderRenameCommand,
        observed_revision="rev-1",
        readback=lambda *_a, **_kw: params,
    )
    assert res.verified is True

    # 1b. Native share-folder
    sf_intent = SharingAclMutateIntent(
        mode="share-folder",
        target_uid=SF_UID,
        resource_type="sharing_shared_folder",
        acl_action="grant",
        grantees=("alice@example.invalid",),
        manage_records=True,
        manage_users=False,
        force=True,
    )
    authority, lease, scope = _issue_and_lease(sf_intent, params)

    def _exec_sf(_self: Any, active: Any, **_kw: Any) -> None:
        active.shared_folder_cache[SF_UID]["users"] = [
            {"username": "alice@example.invalid", "manage_records": True, "manage_users": False}
        ]

    monkeypatch.setattr(ShareFolderCommand, "execute", _exec_sf)
    res = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=ShareFolderCommand,
        observed_revision="rev-1",
        readback=lambda *_a, **_kw: params,
    )
    assert res.verified is True

    # 1c. Native rmdir
    rm_intent = SharingAclMutateIntent(
        mode="rmdir",
        target_uid=UF_UID,
        resource_type="sharing_folder",
    )
    authority, lease, scope = _issue_and_lease(rm_intent, params)

    def _exec_rm(_self: Any, active: Any, **_kw: Any) -> None:
        active.folder_cache.pop(UF_UID, None)

    monkeypatch.setattr(FolderRemoveCommand, "execute", _exec_rm)
    res = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        command_cls=FolderRemoveCommand,
        observed_revision="rev-1",
        readback=lambda *_a, **_kw: params,
    )
    assert res.verified is True

    # 2. share-record grant (with expiration within 2000ms tolerance)
    exp_dt = datetime.datetime(2027, 6, 1, 12, 0, 0, tzinfo=datetime.UTC)
    exp_ms = int(exp_dt.timestamp() * 1000) + 1500
    grant_intent = SharingAclMutateIntent(
        mode="share-record-grant",
        target_uid=REC_UID,
        resource_type="sharing_record_share",
        user_email="alice@example.invalid",
        can_edit=True,
        can_share=False,
        expiration_iso="2027-06-01T12:00:00Z",
    )
    authority, lease, scope = _issue_and_lease(grant_intent, params)
    seen_cli: list[list[str]] = []

    def _rb_grant(_t: Any, _w: Any, *, bypass_cache: bool = True) -> Any:
        _ = bypass_cache
        params.record_cache[REC_UID]["shares"] = {
            "user_permissions": [
                {
                    "username": "alice@example.invalid",
                    "editable": True,
                    "shareable": False,
                    "expiration": exp_ms,
                }
            ]
        }
        return params

    res = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        run_cmd=lambda argv: seen_cli.append(list(argv)) or "",
        observed_revision="rev-1",
        readback=_rb_grant,
    )
    assert res.verified is True
    assert seen_cli[0][:3] == ["share-record", "-a", "grant"]

    # 3. share-record revoke
    revoke_intent = SharingAclMutateIntent(
        mode="share-record-revoke",
        target_uid=REC_UID,
        resource_type="sharing_record_share",
        user_email="alice@example.invalid",
    )
    authority, lease, scope = _issue_and_lease(revoke_intent, params)

    def _rb_revoke(_t: Any, _w: Any, *, bypass_cache: bool = True) -> Any:
        _ = bypass_cache
        params.record_cache[REC_UID]["shares"] = {"user_permissions": []}
        return params

    res = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        run_cmd=lambda argv: seen_cli.append(list(argv)) or "",
        observed_revision="rev-1",
        readback=_rb_revoke,
    )
    assert res.verified is True
    assert seen_cli[1] == ["share-record", "-a", "revoke", "-e", "alice@example.invalid", REC_UID]

    # 4. ksm-share-add (idempotent "already" verified by exact app_info + editable=True)
    ksm_intent = SharingAclMutateIntent(
        mode="ksm-share-add",
        target_uid=SF_UID,
        resource_type="sharing_shared_folder",
        ksm_app_uid=APP_UID,
        ksm_editable=True,
    )
    authority, lease, scope = _issue_and_lease(ksm_intent, params)
    monkeypatch.setattr(
        KSMCommand,
        "get_app_info",
        staticmethod(
            lambda _p, _a: [
                SimpleNamespace(
                    appRecordUid=APP_RAW,
                    shares=[SimpleNamespace(secretUid=SF_RAW, editable=True)],
                )
            ]
        ),
    )

    def _run_already(argv: list[str]) -> str:
        seen_cli.append(list(argv))
        raise CapabilityError(reason="share failed", context={"stderr": "Already shared"})

    res = execute_sealed_operation(
        authority,
        scope=scope,
        params=params,
        lease=lease,
        run_cmd=_run_already,
        observed_revision="rev-1",
        readback=lambda *_a, **_kw: SharingAclReadbackSnapshot(
            params=params, app_info=KSMCommand.get_app_info(params, APP_UID)
        ),
    )
    assert res.verified is True
    assert seen_cli[2] == [
        "secrets-manager",
        "share",
        "add",
        "--app",
        APP_UID,
        "--secret",
        SF_UID,
        "--editable",
    ]
    assert json.loads(_canonical_sharing_kwargs_bytes({"ok": True})) == {"ok": True}


@pytest.mark.parametrize(
    "bad_app_rec",
    [
        {"record_uid": APP_UID, "version": 3},
        {"record_uid": APP_UID, "version": 5, "data_unencrypted": b'{"type":"login","title":"x"}'},
    ],
)
def test_ksm_share_add_rejects_non_v5_or_non_app_record(
    monkeypatch: pytest.MonkeyPatch,
    bad_app_rec: dict[str, Any],
) -> None:
    """ksm-share-add must reject non-v5 records and non-app get_app_record mismatches."""
    params = _make_owned_params()
    _install_sync_and_owner_mocks(monkeypatch, params)
    params.record_cache[APP_UID] = bad_app_rec
    intent = SharingAclMutateIntent(
        mode="ksm-share-add",
        target_uid=SF_UID,
        resource_type="sharing_shared_folder",
        ksm_app_uid=APP_UID,
        ksm_editable=True,
    )
    authority, lease, scope = _issue_and_lease(intent, params)
    seen: list[list[str]] = []
    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            authority,
            scope=scope,
            params=params,
            lease=lease,
            run_cmd=lambda argv: seen.append(list(argv)) or "ok",
            observed_revision="rev-1",
            readback=lambda *_a, **_kw: SharingAclReadbackSnapshot(params=params, app_info=[]),
        )
    assert seen == []
