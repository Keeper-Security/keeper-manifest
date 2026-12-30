"""Step 4 Wave 3A holdouts: sealed KSM app delete and KSM share mutate routes."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import _commander_facade
from keeper_manifest.providers._commander_handlers import ksm
from keeper_manifest.providers._commander_mixins import _workflow_epm_bridges_cloud as bridges
from keeper_manifest.providers._gateway import (
    DEFERRED_LEGACY_WRITE_ROUTES,
    SEALED_OPERATION_CONTRACTS,
    ImmutableStartupScope,
    IntentAuthorityIssuer,
    KsmAppCreateIntent,
    KsmAppDeleteIntent,
    KsmAppDeleteReadbackSnapshot,
    KsmShareMutateIntent,
    KsmShareReadbackSnapshot,
    UncertainWriteEffectError,
    execute_sealed_operation,
)
from keeper_manifest.providers._gateway.operations import TRANSPORT_DISPATCHERS
from keeper_manifest.providers._write_leases import acquire_write_lease

APP_UID = "AAAAAAAAAAAAAAAAAAAAAA"
SEC_A = "CCCCCCCCCCCCCCCCCCCCCA"  # pragma: allowlist secret
SEC_B = "DDDDDDDDDDDDDDDDDDDDDA"  # pragma: allowlist secret
OTHER_APP = "BBBBBBBBBBBBBBBBBBBBBA"
NON_CANONICAL_UID = "AAAAAAAAAAAAAAAAAAAAAB"  # non-zero trailing padding bits


def _app_record(
    uid: str = APP_UID,
    *,
    version: int = 5,
    title: str = "Svc App",
    record_key: bytes | None = b"k" * 32,
    revision: int = 7,
) -> dict[str, Any]:
    return {
        "record_uid": uid,
        "version": version,
        "data_unencrypted": json.dumps({"type": "app", "title": title}).encode(),
        "record_key_unencrypted": record_key,
        "revision": revision,
    }


def _scope(
    tenant: str = "t1",
    mc: str = "root",
    allowed_mcs: frozenset[str] = frozenset(),
) -> ImmutableStartupScope:
    return ImmutableStartupScope(
        tenant_id=tenant,
        mc_context_id=mc,
        allowed_target_mcs=allowed_mcs,
    )


def _params(
    *,
    tenant: str = "t1",
    mc: str = "root",
    owner: Any = True,
    version: int = 5,
    record_uid: str = APP_UID,
    record_key: bytes | None = b"k" * 32,
    revision: int = 7,
) -> SimpleNamespace:
    rec = _app_record(uid=APP_UID, version=version, record_key=record_key, revision=revision)
    rec["record_uid"] = record_uid
    return SimpleNamespace(
        enterprise_id=tenant,
        mc_context_id=mc,
        record_cache={APP_UID: rec},
        record_owner_cache={APP_UID: SimpleNamespace(owner=owner)},
    )


def _make_app_info(
    shares: list[Any],
    *,
    app_uid: str = APP_UID,
) -> list[SimpleNamespace]:
    return [SimpleNamespace(appRecordUid=app_uid, shares=shares, clients=[])]


def _share_entry(uid: str, editable: Any) -> SimpleNamespace:
    return SimpleNamespace(secretUid=uid, editable=editable)


def _make_cmd(
    calls: list[tuple[str, Any]],
    *,
    get_app_record_fn: Any = None,
    resolve_fn: Any = None,
    app_info_fn: Any = None,
    on_remove_app: Any = None,
    on_share_secret: Any = None,
    on_update_perms: Any = None,
    on_add_app_share: Any = None,
    on_update_share: Any = None,
    on_remove_share: Any = None,
) -> SimpleNamespace:
    def _default_get_app_record(p: Any, uid: str) -> Any:
        return p.record_cache.get(uid)

    return SimpleNamespace(
        get_app_record=get_app_record_fn or _default_get_app_record,
        resolve_secret_uids=resolve_fn or (lambda _p, uids: list(uids)),
        get_app_info=app_info_fn or (lambda _p, uid: _make_app_info([], app_uid=uid)),
        remove_v5_app=lambda p, uid, purge, force: (
            calls.append(("remove_v5_app", (uid, purge, force))),
            on_remove_app(p, uid, purge, force) if on_remove_app else None,
        )[1],
        share_secret=lambda **kw: (
            calls.append(("share_secret", kw)),
            on_share_secret(**kw) if on_share_secret else None,
        )[1],
        update_secrets_user_permissions=lambda p, uid: (
            calls.append(("update_secrets_user_permissions", uid)),
            on_update_perms(p, uid) if on_update_perms else None,
        )[1],
        add_app_share=lambda p, uids, app_name_or_uid, is_editable: (
            calls.append(("add_app_share", (app_name_or_uid, list(uids), is_editable))),
            on_add_app_share(p, uids, app_name_or_uid, is_editable) if on_add_app_share else None,
        )[1],
        update_app_share=lambda p, uids, app_uid, is_editable: (
            calls.append(("update_app_share", (app_uid, list(uids), is_editable))),
            on_update_share(p, uids, app_uid, is_editable) if on_update_share else None,
        )[1],
        remove_share=lambda p, app_uid, uids: (
            calls.append(("remove_share", (app_uid, list(uids)))),
            on_remove_share(p, app_uid, uids) if on_remove_share else None,
        )[1],
    )


def _issue_for(
    intent: KsmAppDeleteIntent | KsmShareMutateIntent,
    params: Any,
    scope: ImmutableStartupScope,
    *,
    action: str,
    resource_type: str,
    observed_rev: str = "7",
) -> tuple[Any, Any]:
    _verified, lease = acquire_write_lease(
        [{"uid": intent.target_uid, "title": intent.target_uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=action,  # type: ignore[arg-type]
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type=resource_type,
        observed_revision=observed_rev,
        owner_proof=True,
        target_id=intent.target_uid,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=json.dumps({"target_uid": intent.target_uid}).encode("utf-8"),
        params=params,
        scope=scope,
        lease=lease,
        observed_revision=observed_rev,
    )
    return auth, lease


def _make_handler(
    monkeypatch: pytest.MonkeyPatch,
    params: Any,
    cmd: Any,
    *,
    api: Any = None,
) -> ksm.KsmHandler:
    sync_api = api or SimpleNamespace(sync_down=lambda _p: None)
    monkeypatch.setattr(ksm, "_ksm_command", lambda: cmd)
    monkeypatch.setattr(ksm, "keeper_api_module", lambda: sync_api)
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: sync_api)
    handler = ksm.KsmHandler.__new__(ksm.KsmHandler)
    handler._get_keeper_params = lambda: params
    handler._with_keeper_session_refresh = lambda fn: fn()
    handler._get_manifest_source = lambda: {}
    handler._set_app_rows_cache = lambda _rows: None
    handler._in_mc_scope = False
    handler._active_mc_id = None
    return handler


def _install_bridge_modules(
    monkeypatch: pytest.MonkeyPatch,
    cmd: Any,
    api: Any,
) -> None:
    fake_ksm_mod = SimpleNamespace(KSMCommand=cmd)

    def _import_mod(name: str) -> Any:
        if name == "keepercommander.api":
            return api
        if name == "keepercommander.commands.ksm":
            return fake_ksm_mod
        raise ImportError(name)

    monkeypatch.setattr(bridges, "import_commander_module", _import_mod)
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: api)


# ---------------------------------------------------------------------------
# Registry and deferral allowlist invariants
# ---------------------------------------------------------------------------


def test_wave3a_registry_and_deferral_allowlist_counts() -> None:
    assert SEALED_OPERATION_CONTRACTS[KsmAppCreateIntent].operation_name == "ksm.app.lifecycle"
    assert SEALED_OPERATION_CONTRACTS[KsmAppDeleteIntent].operation_name == "ksm.app.lifecycle"
    assert SEALED_OPERATION_CONTRACTS[KsmAppDeleteIntent].transport_kind == "ksm_app_sdk"
    assert SEALED_OPERATION_CONTRACTS[KsmShareMutateIntent].operation_name == "ksm.share.mutate"
    assert SEALED_OPERATION_CONTRACTS[KsmShareMutateIntent].transport_kind == "ksm_share_sdk"
    assert "ksm_app_sdk" in TRANSPORT_DISPATCHERS
    assert "ksm_share_sdk" in TRANSPORT_DISPATCHERS

    legacy = {v for v in DEFERRED_LEGACY_WRITE_ROUTES.values() if v.startswith("legacy_verified:")}
    assert legacy == {
        "legacy_verified:deferred_post_rpc_batch_verify",
        "legacy_verified:deferred_scim_create_readback_id",
        "legacy_verified:deferred_non_keeper_kubectl_store",
        "legacy_verified:deferred_non_keeper_kubectl_externalsecret",
    }
    removed_qns = {
        "KsmHandler.ksm_app_remove.remove",
        "KsmHandler.ksm_app_share_update.update",
        "KsmHandler.ksm_app_share_remove.remove",
        "KsmHandler.ksm_app_share_add.add",
        "_share_verified_ksm_secrets_for_bridge",
        "apply_mcp_binding_plan._remove_mcp_shares",
    }
    remaining_qns = {qn for _path, qn, _idx in DEFERRED_LEGACY_WRITE_ROUTES}
    assert remaining_qns.isdisjoint(removed_qns)


# ---------------------------------------------------------------------------
# Holdout 1: malformed / duplicate / non-canonical / flag-prefixed tokens
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_uid", "exc_type"),
    [
        ("--purge", ValueError),
        ("not-a-valid-uid", ValueError),
        (NON_CANONICAL_UID, ValueError),
        (f" {APP_UID} ", ValueError),
        ("", ValueError),
        (123, TypeError),
    ],
)
def test_holdout1_ksm_app_delete_rejects_bad_target_uid_zero_dispatch(
    bad_uid: Any, exc_type: type[Exception]
) -> None:
    with pytest.raises(exc_type):
        KsmAppDeleteIntent(target_uid=bad_uid)


@pytest.mark.parametrize(
    ("action", "editable", "secret_uids", "exc_type"),
    [
        ("add", False, (SEC_A, SEC_A), ValueError),
        ("update", True, (SEC_A, SEC_A), ValueError),
        ("remove", None, (SEC_A, SEC_A), ValueError),
        ("add", False, ("--secret",), ValueError),
        ("add", False, (NON_CANONICAL_UID,), ValueError),
        ("add", False, (), ValueError),
        ("add", False, [SEC_A], TypeError),
        ("add", "true", (SEC_A,), TypeError),
        ("update", 1, (SEC_A,), TypeError),
        ("remove", False, (SEC_A,), ValueError),
        ("bogus", False, (SEC_A,), ValueError),
    ],
)
def test_holdout1_ksm_share_intent_rejects_malformed_and_duplicate_inputs(
    action: Any, editable: Any, secret_uids: Any, exc_type: type[Exception]
) -> None:
    with pytest.raises(exc_type):
        KsmShareMutateIntent(
            action=action,
            target_uid=APP_UID,
            secret_uids=secret_uids,
            editable=editable,
        )


def test_holdout1_ksm_app_delete_rejects_non_bool_flags() -> None:
    with pytest.raises(TypeError):
        KsmAppDeleteIntent(target_uid=APP_UID, purge=1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        KsmAppDeleteIntent(target_uid=APP_UID, force="yes")  # type: ignore[arg-type]


def test_holdout1_handler_and_bridge_reject_duplicate_secret_uids_zero_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()
    cmd = _make_cmd(calls)
    handler = _make_handler(monkeypatch, params, cmd)

    with pytest.raises(ValueError, match="duplicate UID"):
        handler.ksm_app_share_add(APP_UID, [SEC_A, SEC_A], False)
    with pytest.raises(ValueError, match="duplicate UID"):
        handler.ksm_app_share_update(APP_UID, [SEC_A, SEC_A], True)
    with pytest.raises(ValueError, match="duplicate UID"):
        handler.ksm_app_share_remove(APP_UID, [SEC_A, SEC_A])

    api = SimpleNamespace(sync_down=lambda _p: None)
    with pytest.raises(ValueError, match="duplicate UID"):
        bridges._share_verified_ksm_secrets_for_bridge(
            cmd,
            params,
            api,
            app_uid=APP_UID,
            secret_uids=[SEC_A, SEC_A],
            is_editable=False,
            family="mcp-secrets-binding.v1",
        )
    assert calls == []


# ---------------------------------------------------------------------------
# Holdout 2: missing ownership (owner != True, non-v5, mismatched get_app_record)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case", "params_kw", "bad_get_app_rec"),
    [
        ("owner_false", {"owner": False}, False),
        ("owner_none", {"owner": None}, False),
        ("owner_truthy_str", {"owner": "true"}, False),
        ("owner_int_one", {"owner": 1}, False),
        ("non_v5_app", {"version": 3}, False),
        ("mismatched_record_uid", {"record_uid": OTHER_APP}, False),
        ("mismatched_get_app_record_identity", {}, True),
    ],
)
@pytest.mark.parametrize(
    "route",
    ["delete", "share_add", "share_add_fallback", "share_update", "share_remove"],
)
def test_holdout2_missing_ownership_refused_zero_dispatches(
    case: str,
    params_kw: dict[str, Any],
    bad_get_app_rec: bool,
    route: str,
) -> None:
    _ = case
    calls: list[tuple[str, Any]] = []
    params = _params(**params_kw)
    scope = _scope()
    get_app_rec = (lambda _p, _uid: dict(params.record_cache[APP_UID])) if bad_get_app_rec else None
    cmd = _make_cmd(calls, get_app_record_fn=get_app_rec)

    if route == "delete":
        intent: KsmAppDeleteIntent | KsmShareMutateIntent = KsmAppDeleteIntent(target_uid=APP_UID)
        action, rtype = "delete", "ksm_app"
        readback = lambda _u, _o, **_k: KsmAppDeleteReadbackSnapshot(params=params)  # noqa: E731
    else:
        act = "add" if route.startswith("share_add") else route.removeprefix("share_")
        edit = None if act == "remove" else False
        intent = KsmShareMutateIntent(
            action=act,  # type: ignore[arg-type]
            target_uid=APP_UID,
            secret_uids=(SEC_A,),
            editable=edit,
            use_add_app_share=(route == "share_add_fallback"),
        )
        action = "delete" if act == "remove" else "update"
        rtype = "ksm_share"
        readback = lambda _u, _o, **_k: KsmShareReadbackSnapshot(  # noqa: E731
            params=params, ksm_command=cmd, app_info=_make_app_info([])
        )

    auth, lease = _issue_for(intent, params, scope, action=action, resource_type=rtype)
    with pytest.raises((OwnershipError, CapabilityError)):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=readback,
        )
    assert calls == []
    assert lease.consumed is False


def test_holdout2_share_secret_ownership_lost_before_update_perms_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()
    scope = _scope()

    def _revoke_owner(**_kw: Any) -> None:
        params.record_owner_cache[APP_UID] = SimpleNamespace(owner=False)

    cmd = _make_cmd(calls, on_share_secret=_revoke_owner)
    monkeypatch.setattr(
        _commander_facade, "keeper_api_module", lambda: SimpleNamespace(sync_down=lambda _p: None)
    )
    intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(SEC_A,),
        editable=True,
    )
    auth, lease = _issue_for(intent, params, scope, action="update", resource_type="ksm_share")
    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda _u, _o, **_k: KsmShareReadbackSnapshot(
                params=params,
                ksm_command=cmd,
                app_info=_make_app_info([_share_entry(SEC_A, True)]),
            ),
        )
    assert [name for name, _ in calls] == ["share_secret"]


def test_holdout2_resolve_secret_uids_mismatch_or_duplicate_zero_dispatches() -> None:
    for bad_resolved in ([], [SEC_B], [SEC_A, SEC_A]):
        calls: list[tuple[str, Any]] = []
        params = _params()
        scope = _scope()
        cmd = _make_cmd(calls, resolve_fn=lambda _p, _uids, r=bad_resolved: r)
        intent = KsmShareMutateIntent(
            action="add",
            target_uid=APP_UID,
            secret_uids=(SEC_A,),
            editable=False,
        )
        auth, lease = _issue_for(intent, params, scope, action="update", resource_type="ksm_share")
        with pytest.raises(CapabilityError, match="exact requested native UIDs"):
            execute_sealed_operation(
                auth,
                scope=scope,
                params=params,
                lease=lease,
                command_cls=cmd,
                observed_revision="7",
                readback=lambda _u, _o, **_k: KsmShareReadbackSnapshot(
                    params=params, ksm_command=cmd, app_info=_make_app_info([])
                ),
            )
        assert calls == []
        assert lease.consumed is False


# ---------------------------------------------------------------------------
# Holdout 3: wrong MC / tenant scope (including target_mc mismatch)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("route", ["delete", "share_add", "share_update", "share_remove"])
@pytest.mark.parametrize("drift_mode", ["target_mc_outside", "wrong_tenant", "wrong_mc"])
def test_holdout3_wrong_mc_or_tenant_scope_raises_permission_error_zero_dispatches(
    route: str,
    drift_mode: str,
) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params(tenant="t1", mc="root")
    scope = _scope(tenant="t1", mc="root", allowed_mcs=frozenset({"mc-ok"}))
    target_mc = "mc-forbidden" if drift_mode == "target_mc_outside" else None
    cmd = _make_cmd(calls)

    if route == "delete":
        intent: KsmAppDeleteIntent | KsmShareMutateIntent = KsmAppDeleteIntent(
            target_uid=APP_UID, target_mc=target_mc
        )
        action, rtype = "delete", "ksm_app"
    else:
        act = route.removeprefix("share_")
        edit = None if act == "remove" else False
        intent = KsmShareMutateIntent(
            action=act,  # type: ignore[arg-type]
            target_uid=APP_UID,
            secret_uids=(SEC_A,),
            editable=edit,
            target_mc=target_mc,
        )
        action = "delete" if act == "remove" else "update"
        rtype = "ksm_share"

    if drift_mode == "target_mc_outside":
        with pytest.raises(PermissionError, match="target_mc"):
            _issue_for(intent, params, scope, action=action, resource_type=rtype)
        assert calls == []
        return

    auth, lease = _issue_for(intent, params, scope, action=action, resource_type=rtype)
    if drift_mode == "wrong_tenant":
        exec_params = _params(tenant="t2", mc="root")
    elif drift_mode == "wrong_mc":
        exec_params = _params(tenant="t1", mc="mc-other")
    else:
        exec_params = params

    with pytest.raises(PermissionError):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=exec_params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda _u, _o, **_k: None,
        )
    assert calls == []
    assert lease.consumed is False


# ---------------------------------------------------------------------------
# Holdout 4: ambiguous readback (duplicate share UID, mismatched appRecordUid,
#            missing app after share, empty get_app_info)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_mode", ["duplicate_share", "wrong_app_uid", "empty_info", "none_info"]
)
@pytest.mark.parametrize("action", ["add", "update", "remove"])
def test_holdout4_ksm_share_ambiguous_readback_fails_closed(
    bad_mode: str,
    action: str,
) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()
    scope = _scope()
    if bad_mode == "duplicate_share":
        app_info: Any = _make_app_info([_share_entry(SEC_A, True), _share_entry(SEC_A, True)])
    elif bad_mode == "wrong_app_uid":
        app_info = _make_app_info([_share_entry(SEC_A, True)], app_uid=OTHER_APP)
    elif bad_mode == "empty_info":
        app_info = []
    else:
        app_info = None

    cmd = _make_cmd(calls, app_info_fn=lambda _p, _u: app_info)
    intent = KsmShareMutateIntent(
        action=action,  # type: ignore[arg-type]
        target_uid=APP_UID,
        secret_uids=(SEC_A,),
        editable=None if action == "remove" else True,
    )
    lease_action = "delete" if action == "remove" else "update"
    auth, lease = _issue_for(intent, params, scope, action=lease_action, resource_type="ksm_share")
    with pytest.raises(UncertainWriteEffectError) as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda _u, _o, **_k: KsmShareReadbackSnapshot(
                params=params, ksm_command=cmd, app_info=app_info
            ),
        )
    assert exc_info.value.uncertain_effect is True
    assert exc_info.value.retryable is False


def test_holdout4_ksm_share_missing_app_after_share_fails_closed() -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()
    scope = _scope()

    def _drop_app(*_a: Any, **_k: Any) -> None:
        params.record_cache.pop(APP_UID, None)

    cmd = _make_cmd(calls, on_update_share=_drop_app)
    intent = KsmShareMutateIntent(
        action="update",
        target_uid=APP_UID,
        secret_uids=(SEC_A,),
        editable=True,
    )
    auth, lease = _issue_for(intent, params, scope, action="update", resource_type="ksm_share")
    with pytest.raises((OwnershipError, CapabilityError)):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda _u, _o, **_k: KsmShareReadbackSnapshot(
                params=params,
                ksm_command=cmd,
                app_info=_make_app_info([_share_entry(SEC_A, True)]),
            ),
        )


# ---------------------------------------------------------------------------
# Holdout 5: missing effect evidence across all 6 routes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_mode", ["still_in_cache", "still_in_app_rows", "missing_cache"])
def test_holdout5_ksm_app_delete_missing_effect_evidence_fails_closed(bad_mode: str) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()
    scope = _scope()

    def _on_remove(p: Any, uid: str, _purge: bool, _force: bool) -> None:
        if bad_mode != "still_in_cache":
            p.record_cache.pop(uid, None)

    cmd = _make_cmd(calls, on_remove_app=_on_remove)
    intent = KsmAppDeleteIntent(target_uid=APP_UID, purge=False, force=True)
    auth, lease = _issue_for(intent, params, scope, action="delete", resource_type="ksm_app")

    def _readback(_u: Any, _o: Any, **_k: Any) -> KsmAppDeleteReadbackSnapshot:
        if bad_mode == "missing_cache":
            return KsmAppDeleteReadbackSnapshot(
                params=SimpleNamespace(enterprise_id="t1", mc_context_id="root")
            )
        if bad_mode == "still_in_app_rows":
            return KsmAppDeleteReadbackSnapshot(
                params=params,
                app_rows=({"app_uid": APP_UID, "app_title": "Svc App"},),
            )
        return KsmAppDeleteReadbackSnapshot(params=params)

    with pytest.raises(UncertainWriteEffectError) as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=_readback,
        )
    assert exc_info.value.uncertain_effect is True
    assert exc_info.value.retryable is False


@pytest.mark.parametrize(
    ("action", "editable", "observed_shares"),
    [
        ("add", True, [_share_entry(SEC_A, False)]),
        ("add", True, []),
        ("add", True, [_share_entry(SEC_A, "true")]),
        ("update", True, [_share_entry(SEC_A, False)]),
        ("update", False, [_share_entry(SEC_A, 0)]),
        ("remove", None, [_share_entry(SEC_A, False)]),
    ],
)
def test_holdout5_ksm_share_missing_or_mismatched_effect_evidence_fails_closed(
    action: str,
    editable: bool | None,
    observed_shares: list[Any],
) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()
    scope = _scope()
    cmd = _make_cmd(calls)
    intent = KsmShareMutateIntent(
        action=action,  # type: ignore[arg-type]
        target_uid=APP_UID,
        secret_uids=(SEC_A,),
        editable=editable,
    )
    lease_action = "delete" if action == "remove" else "update"
    auth, lease = _issue_for(intent, params, scope, action=lease_action, resource_type="ksm_share")
    with pytest.raises(UncertainWriteEffectError) as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda _u, _o, **_k: KsmShareReadbackSnapshot(
                params=params,
                ksm_command=cmd,
                app_info=_make_app_info(observed_shares),
            ),
        )
    assert exc_info.value.uncertain_effect is True
    assert exc_info.value.retryable is False


# ---------------------------------------------------------------------------
# End-to-end happy paths & bridge routes (all 6 migrated routes)
# ---------------------------------------------------------------------------


def test_end_to_end_handler_four_routes_and_ordering(monkeypatch: pytest.MonkeyPatch) -> None:
    shares: dict[str, bool] = {}
    calls: list[tuple[str, Any]] = []
    syncs: list[str] = []
    params = _params()
    api = SimpleNamespace(sync_down=lambda _p: syncs.append("sync"))
    cmd = _make_cmd(
        calls,
        app_info_fn=lambda _p, uid: _make_app_info(
            [_share_entry(suid, ed) for suid, ed in shares.items()], app_uid=uid
        ),
        on_share_secret=lambda **kw: [
            shares.__setitem__(u, bool(kw["is_editable"])) for u in kw["secret_uids"]
        ],
        on_update_share=lambda _p, uids, _app, ed: [shares.__setitem__(u, bool(ed)) for u in uids],
        on_remove_share=lambda _p, _app, uids: [shares.pop(u, None) for u in uids],
        on_remove_app=lambda p, uid, _purge, _force: p.record_cache.pop(uid, None),
    )
    handler = _make_handler(monkeypatch, params, cmd, api=api)

    handler.ksm_app_share_add(APP_UID, [SEC_A], False)
    assert [name for name, _ in calls] == ["share_secret", "update_secrets_user_permissions"]
    assert shares == {SEC_A: False}

    handler.ksm_app_share_update(APP_UID, [SEC_A], True)
    assert shares == {SEC_A: True}

    handler.ksm_app_share_remove(APP_UID, [SEC_A])
    assert shares == {}

    handler.ksm_app_remove(APP_UID, purge=True, force=True)
    assert APP_UID not in params.record_cache
    assert [name for name, _ in calls][-1] == "remove_v5_app"


def test_end_to_end_bridge_share_and_mcp_remove(monkeypatch: pytest.MonkeyPatch) -> None:
    shares: dict[str, bool] = {}
    calls: list[tuple[str, Any]] = []
    params = _params()
    api = SimpleNamespace(sync_down=lambda _p: None)
    cmd = _make_cmd(
        calls,
        app_info_fn=lambda _p, uid: _make_app_info(
            [_share_entry(suid, ed) for suid, ed in shares.items()], app_uid=uid
        ),
        on_share_secret=lambda **kw: [
            shares.__setitem__(u, bool(kw["is_editable"])) for u in kw["secret_uids"]
        ],
        on_remove_share=lambda _p, _app, uids: [shares.pop(u, None) for u in uids],
    )
    _install_bridge_modules(monkeypatch, cmd, api)
    provider = SimpleNamespace(
        _get_keeper_params=lambda: params,
        _with_keeper_session_refresh=lambda fn: fn(),
    )

    # Create (share_secret + update_secrets_user_permissions)
    create_plan = Plan(
        "mcp",
        [
            Change(
                ChangeKind.CREATE,
                "mcp.1",
                "mcp_binding",
                "mcp.1",
                after={"app_uid": APP_UID, "record_uid": SEC_A, "access_mode": "write"},
            )
        ],
    )
    out_c = bridges.apply_mcp_binding_plan(provider, create_plan, dry_run=False)
    assert out_c[0].action == "create"
    assert shares == {SEC_A: True}
    assert [name for name, _ in calls] == ["share_secret", "update_secrets_user_permissions"]

    # Delete (_remove_mcp_shares)
    delete_plan = Plan(
        "mcp",
        [
            Change(
                ChangeKind.DELETE,
                "mcp.1",
                "mcp_binding",
                "mcp.1",
                before={"app_uid": APP_UID, "record_uid": SEC_A},
            )
        ],
        allow_delete=True,
    )
    out_d = bridges.apply_mcp_binding_plan(provider, delete_plan, dry_run=False)
    assert out_d[0].action == "delete"
    assert shares == {}
    assert [name for name, _ in calls][-1] == "remove_share"

    # Negative: delete readback still containing share fails closed
    shares[SEC_A] = True
    cmd_noop = _make_cmd(
        [],
        app_info_fn=lambda _p, uid: _make_app_info(
            [_share_entry(suid, ed) for suid, ed in shares.items()], app_uid=uid
        ),
    )
    _install_bridge_modules(monkeypatch, cmd_noop, api)
    with pytest.raises(UncertainWriteEffectError):
        bridges.apply_mcp_binding_plan(provider, delete_plan, dry_run=False)


def test_bridge_add_app_share_fallback_happy_and_wrong_editable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shares: dict[str, bool] = {}
    calls: list[tuple[str, Any]] = []
    params = _params()
    api = SimpleNamespace(sync_down=lambda _p: None)
    cmd = SimpleNamespace(
        get_app_record=lambda p, uid: p.record_cache.get(uid),
        get_app_info=lambda _p, uid: _make_app_info(
            [_share_entry(suid, ed) for suid, ed in shares.items()], app_uid=uid
        ),
        add_app_share=lambda _p, uids, app_name_or_uid, is_editable: (
            calls.append(("add_app_share", (app_name_or_uid, list(uids), is_editable))),
            [shares.__setitem__(u, bool(is_editable)) for u in uids],
        ),
    )
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: api)
    bridges._share_verified_ksm_secrets_for_bridge(
        cmd,
        params,
        api,
        app_uid=APP_UID,
        secret_uids=[SEC_A],
        is_editable=True,
        family="mcp-secrets-binding.v1",
    )
    assert calls == [("add_app_share", (APP_UID, [SEC_A], True))]
    assert shares == {SEC_A: True}

    # Silent no-op returning wrong editable fails closed
    cmd_bad = SimpleNamespace(
        get_app_record=lambda p, uid: p.record_cache.get(uid),
        get_app_info=lambda _p, uid: _make_app_info([_share_entry(SEC_A, False)], app_uid=uid),
        add_app_share=lambda *_a, **_k: None,
    )
    with pytest.raises(UncertainWriteEffectError):
        bridges._share_verified_ksm_secrets_for_bridge(
            cmd_bad,
            params,
            api,
            app_uid=APP_UID,
            secret_uids=[SEC_A],
            is_editable=True,
            family="mcp-secrets-binding.v1",
        )


def test_ksm_raw_readback_enforces_target_mc_scope() -> None:
    """Raw readback verification must not skip scope checks when intent.target_mc is set."""
    from keeper_manifest.providers._gateway._contracts_ksm import (
        _verify_ksm_app_delete_raw,
        _verify_ksm_share_mutate_raw,
    )

    scope = _scope(tenant="t1", mc="root", allowed_mcs=frozenset({"mc-allowed"}))
    bad_params = _params(tenant="t2", mc="root")
    del_intent = KsmAppDeleteIntent(target_uid=APP_UID, target_mc="mc-allowed")
    with pytest.raises(PermissionError):
        _verify_ksm_app_delete_raw(
            del_intent,
            scope,
            APP_UID,
            KsmAppDeleteReadbackSnapshot(params=bad_params, app_rows=()),
        )

    share_intent = KsmShareMutateIntent(
        action="add",
        target_uid=APP_UID,
        secret_uids=(SEC_A,),
        editable=True,
        target_mc="mc-allowed",
    )
    with pytest.raises(PermissionError):
        _verify_ksm_share_mutate_raw(
            share_intent,
            scope,
            APP_UID,
            KsmShareReadbackSnapshot(
                params=bad_params,
                ksm_command=SimpleNamespace(get_app_record=lambda p, u: p.record_cache.get(u)),
                app_info=_make_app_info([_share_entry(SEC_A, True)]),
            ),
        )

    # Unauthorized target_mc on raw readback also fails closed even with matching params.
    good_params = _params(tenant="t1", mc="root")
    unauth_intent = KsmAppDeleteIntent(target_uid=APP_UID, target_mc="mc-forbidden")
    with pytest.raises(PermissionError, match="target_mc"):
        _verify_ksm_app_delete_raw(
            unauth_intent,
            scope,
            APP_UID,
            KsmAppDeleteReadbackSnapshot(params=good_params, app_rows=()),
        )


def test_verify_ksm_app_owned_rejects_shared_true() -> None:
    from keeper_manifest.providers._gateway._contracts_ksm import _verify_ksm_app_owned

    params = _params(tenant="t1", mc="root")
    params.record_cache[APP_UID]["shared"] = True
    cmd = SimpleNamespace(get_app_record=lambda p, u: p.record_cache.get(u))
    with pytest.raises(OwnershipError, match="unverified"):
        _verify_ksm_app_owned(params, cmd, APP_UID, label="test-shared-ksm")
