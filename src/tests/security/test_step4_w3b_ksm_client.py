"""Step 4 Wave 3B holdouts: sealed KSM client mutate routes and token redaction."""

from __future__ import annotations

import base64
import json
import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import _commander_facade
from keeper_manifest.providers._commander_handlers import _ksm_helpers, ksm
from keeper_manifest.providers._commander_mixins import _workflow_epm_bridges_cloud as bridges
from keeper_manifest.providers._gateway import (
    DEFERRED_LEGACY_WRITE_ROUTES,
    SEALED_OPERATION_CONTRACTS,
    ImmutableStartupScope,
    IntentAuthorityIssuer,
    KsmClientMutateIntent,
    KsmClientReadbackSnapshot,
    UncertainWriteEffectError,
    execute_sealed_operation,
)
from keeper_manifest.providers._gateway._contracts_ksm import _assert_ksm_scope_and_target_mc
from keeper_manifest.providers._gateway.operations import TRANSPORT_DISPATCHERS
from keeper_manifest.providers._write_leases import acquire_write_lease
from keeper_manifest.providers.ai_token_provider import AiTokenProvider

APP_UID = base64.urlsafe_b64encode(b"\x10" * 16).decode("ascii").rstrip("=")
OTHER_APP = base64.urlsafe_b64encode(b"\x20" * 16).decode("ascii").rstrip("=")
NON_CANONICAL_UID = "AAAAAAAAAAAAAAAAAAAAAB"  # non-zero trailing padding bits
CLIENT_A = base64.urlsafe_b64encode(b"\xaa" * 32).decode("ascii").rstrip("=")
CLIENT_B = base64.urlsafe_b64encode(b"\xbb" * 32).decode("ascii").rstrip("=")
CLIENT_C = base64.urlsafe_b64encode(b"\xcc" * 32).decode("ascii").rstrip("=")
NON_CANONICAL_CLIENT = "AAAAAAAAAAAAAAAAAAAAAB"  # non-zero trailing padding bits
SYNTHETIC_OTT = "US:CANARY-ONE-TIME-VALUE-999"
SYNTHETIC_DEV = "CANARY-DEVICE-VALUE-888"


def _app_record(
    uid: str = APP_UID,
    *,
    version: int = 5,
    title: str = "Client App",
    revision: int = 7,
) -> dict[str, Any]:
    return {
        "record_uid": uid,
        "version": version,
        "data_unencrypted": json.dumps({"type": "app", "title": title}).encode(),
        "record_key_unencrypted": b"k" * 32,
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
    revision: int = 7,
) -> SimpleNamespace:
    rec = _app_record(uid=APP_UID, version=version, revision=revision)
    rec["record_uid"] = record_uid
    return SimpleNamespace(
        enterprise_id=tenant,
        mc_context_id=mc,
        record_cache={APP_UID: rec},
        record_owner_cache={APP_UID: SimpleNamespace(owner=owner)},
    )


def _client_entry(cid: str, name: str = "cli") -> SimpleNamespace:
    return SimpleNamespace(clientId=cid, id=name, clientName=name)


def _make_app_info(clients: list[Any], *, app_uid: str = APP_UID) -> list[SimpleNamespace]:
    return [SimpleNamespace(appRecordUid=app_uid, clients=clients, shares=[])]


def _make_cmd(
    calls: list[tuple[str, Any]],
    *,
    clients_state: list[tuple[str, str]] | None = None,
    get_app_record_fn: Any = None,
    app_info_fn: Any = None,
    on_add_client: Any = None,
    on_remove_client: Any = None,
    include_remove_client: bool = True,
) -> SimpleNamespace:
    state = list(clients_state if clients_state is not None else [(CLIENT_A, "existing")])

    def _default_get_app_record(p: Any, uid: str) -> Any:
        return p.record_cache.get(uid)

    def _add_client(*args: Any, **kwargs: Any) -> Any:
        calls.append(("add_client", (args, kwargs)))
        if on_add_client is not None:
            return on_add_client(*args, **kwargs)
        count = kwargs.get("count") if "count" in kwargs else args[2]
        cname = kwargs.get("client_name") or "cli"
        out = []
        for idx in range(count):
            cid = (
                base64.urlsafe_b64encode(bytes([0x50 + len(state) + idx]) * 32).decode().rstrip("=")
            )
            state.append((cid, cname))
            out.append({"oneTimeToken": SYNTHETIC_OTT, "deviceToken": SYNTHETIC_DEV})
        return out

    def _remove_client(*args: Any, **kwargs: Any) -> Any:
        calls.append(("remove_client", (args, kwargs)))
        if on_remove_client is not None:
            return on_remove_client(*args, **kwargs)
        cids = kwargs["client_names_and_hashes"] if "client_names_and_hashes" in kwargs else args[2]
        drop = set(cids)
        state[:] = [(cid, cname) for cid, cname in state if cid not in drop]
        return None

    attrs: dict[str, Any] = {
        "get_app_record": get_app_record_fn or _default_get_app_record,
        "get_app_info": app_info_fn
        or (lambda _p, uid: _make_app_info([_client_entry(c, n) for c, n in state], app_uid=uid)),
        "add_client": _add_client,
    }
    if include_remove_client:
        attrs["remove_client"] = _remove_client
    return SimpleNamespace(**attrs)


def _issue_for(
    intent: KsmClientMutateIntent,
    params: Any,
    scope: ImmutableStartupScope,
    *,
    observed_rev: str = "7",
) -> tuple[Any, Any]:
    action = "delete" if intent.action == "remove" else "update"
    _verified, lease = acquire_write_lease(
        [{"uid": intent.target_uid, "title": intent.target_uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action=action,  # type: ignore[arg-type]
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type="ksm_client",
        observed_revision=observed_rev,
        owner_proof=True,
        target_id=intent.target_uid,
    )
    auth = IntentAuthorityIssuer.issue_direct_cli(
        intent,
        canonical_bytes=json.dumps(
            {"action": intent.action, "target_uid": intent.target_uid}
        ).encode("utf-8"),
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


def _install_ai_token_ksm_mod(monkeypatch: pytest.MonkeyPatch, cmd: Any) -> None:
    fake_ksm = ModuleType("keepercommander.commands.ksm")
    fake_ksm.KSMCommand = cmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", fake_ksm)


# ---------------------------------------------------------------------------
# Registry and deferral allowlist invariants (no brittle global count pins)
# ---------------------------------------------------------------------------


def test_wave3b_registry_and_migrated_routes_removed_from_allowlist() -> None:
    contract = SEALED_OPERATION_CONTRACTS[KsmClientMutateIntent]
    assert contract.operation_name == "ksm.client.mutate"
    assert contract.transport_kind == "ksm_client_sdk"
    assert "ksm_client_sdk" in TRANSPORT_DISPATCHERS

    legacy = {v for v in DEFERRED_LEGACY_WRITE_ROUTES.values() if v.startswith("legacy_verified:")}
    assert legacy == {
        "legacy_verified:deferred_post_rpc_batch_verify",
        "legacy_verified:deferred_scim_create_readback_id",
        "legacy_verified:deferred_non_keeper_kubectl_store",
        "legacy_verified:deferred_non_keeper_kubectl_externalsecret",
    }
    migrated_qns = {
        "_ksm_run_remove_clients",
        "KsmHandler.ksm_client_add.add",
        "KsmHandler.ksm_client_remove.remove",
        "apply_pipeline_env_plan._add_pipeline_client",
        "apply_spiffe_plan._add_spiffe_client",
        "_apply_agent_identity_plan._apply_agent_ksm",
        "AiTokenProvider._apply_ksm_ai_token_plan",
    }
    remaining_qns = {qn for _path, qn, _idx in DEFERRED_LEGACY_WRITE_ROUTES}
    assert remaining_qns.isdisjoint(migrated_qns)


# ---------------------------------------------------------------------------
# Holdout 1: malformed / duplicate / non-canonical / invalid count / flag-prefixed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "exc_type"),
    [
        ({"action": "bogus", "target_uid": APP_UID, "count": 1}, ValueError),
        ({"action": "add", "target_uid": "--app", "count": 1}, ValueError),
        ({"action": "add", "target_uid": NON_CANONICAL_UID, "count": 1}, ValueError),
        ({"action": "add", "target_uid": 123, "count": 1}, TypeError),
        ({"action": "add", "target_uid": APP_UID, "count": 0}, ValueError),
        ({"action": "add", "target_uid": APP_UID, "count": -1}, ValueError),
        ({"action": "add", "target_uid": APP_UID, "count": True}, TypeError),
        ({"action": "add", "target_uid": APP_UID, "count": "1"}, TypeError),
        ({"action": "add", "target_uid": APP_UID, "count": 1, "client_name": "--name"}, ValueError),
        ({"action": "add", "target_uid": APP_UID, "count": 1, "config_init": "--init"}, ValueError),
        (
            {
                "action": "add",
                "target_uid": APP_UID,
                "count": 1,
                "before_client_ids": (CLIENT_A, CLIENT_A),
            },
            ValueError,
        ),
        (
            {"action": "add", "target_uid": APP_UID, "count": 1, "client_ids": (CLIENT_A,)},
            ValueError,
        ),
        ({"action": "remove", "target_uid": APP_UID, "client_ids": ()}, ValueError),
        (
            {"action": "remove", "target_uid": APP_UID, "client_ids": (CLIENT_A, CLIENT_A)},
            ValueError,
        ),
        ({"action": "remove", "target_uid": APP_UID, "client_ids": ("all",)}, ValueError),
        ({"action": "remove", "target_uid": APP_UID, "client_ids": ("*",)}, ValueError),
        ({"action": "remove", "target_uid": APP_UID, "client_ids": ("--force",)}, ValueError),
        (
            {"action": "remove", "target_uid": APP_UID, "client_ids": (NON_CANONICAL_CLIENT,)},
            ValueError,
        ),
        ({"action": "remove", "target_uid": APP_UID, "client_ids": [CLIENT_A]}, TypeError),
        (
            {"action": "remove", "target_uid": APP_UID, "count": 1, "client_ids": (CLIENT_A,)},
            ValueError,
        ),
    ],
)
def test_holdout1_ksm_client_intent_rejects_malformed_inputs(
    kwargs: dict[str, Any], exc_type: type[Exception]
) -> None:
    with pytest.raises(exc_type):
        KsmClientMutateIntent(**kwargs)


# ---------------------------------------------------------------------------
# Holdout 2: missing ownership (owner != True, non-v5, mismatched get_app_record)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("owner", "version", "bad_record_uid", "mismatch_get_app_record"),
    [
        (False, 5, APP_UID, False),
        (None, 5, APP_UID, False),
        (True, 3, APP_UID, False),
        (True, 5, OTHER_APP, False),
        (True, 5, APP_UID, True),
    ],
)
def test_holdout2_missing_ownership_refused_zero_dispatch(
    monkeypatch: pytest.MonkeyPatch,
    owner: Any,
    version: int,
    bad_record_uid: str,
    mismatch_get_app_record: bool,
) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params(owner=owner, version=version, record_uid=bad_record_uid)
    scope = _scope()
    cmd = _make_cmd(
        calls,
        get_app_record_fn=(
            (lambda _p, _uid: dict(_app_record(APP_UID))) if mismatch_get_app_record else None
        ),
    )

    # 1. Direct sealed execution
    intent = KsmClientMutateIntent(
        action="add", target_uid=APP_UID, count=1, before_client_ids=(CLIENT_A,)
    )
    auth, lease = _issue_for(intent, params, scope)
    with pytest.raises(OwnershipError):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda *_a, **_k: KsmClientReadbackSnapshot(
                params=params, ksm_command=cmd, app_info=cmd.get_app_info(params, APP_UID)
            ),
        )
    assert calls == []

    # 2. _ksm_run_remove_clients
    with pytest.raises(OwnershipError):
        _ksm_helpers._ksm_run_remove_clients(
            params,
            cmd,
            SimpleNamespace(sync_down=lambda _p: None),
            APP_UID,
            [CLIENT_A],
            force=True,
        )
    assert calls == []

    # 3. KsmHandler.ksm_client_add & ksm_client_remove
    handler = _make_handler(monkeypatch, params, cmd)
    with pytest.raises(CapabilityError):
        handler.ksm_client_add(
            APP_UID,
            count=1,
            unlock_ip=False,
            first_access_expire_on=60,
            access_expire_in_min=None,
            client_name="c1",
            config_init=None,
            client_type=1,
        )
    with pytest.raises(CapabilityError):
        handler.ksm_client_remove(APP_UID, [CLIENT_A], force=True)
    assert calls == []

    # 4. Bridge routes (pipeline, spiffe, nhi)
    _install_bridge_modules(monkeypatch, cmd, SimpleNamespace(sync_down=lambda _p: None))
    provider = SimpleNamespace(
        _get_keeper_params=lambda: params,
        _with_keeper_session_refresh=lambda fn: fn(),
    )
    for fn, change in (
        (
            bridges.apply_pipeline_env_plan,
            Change(
                ChangeKind.CREATE,
                "p.1",
                "pipeline_env",
                "P",
                after={"name": "p1", "ksm_app_uid": APP_UID},
            ),
        ),
        (
            bridges.apply_spiffe_plan,
            Change(
                ChangeKind.CREATE,
                "s.1",
                "spiffe_binding",
                "S",
                after={"spiffe_id": "spiffe://x/ns/a/sa/b", "ksm_app_uid": APP_UID},
            ),
        ),
        (
            bridges.apply_nhi_plan,
            Change(
                ChangeKind.CREATE,
                "n.1",
                "nhi_agent",
                "N",
                after={"name": "bot", "ksm_app_uid": APP_UID},
            ),
        ),
    ):
        with pytest.raises(CapabilityError):
            fn(provider, Plan("t", [change]), dry_run=False)
    assert calls == []

    # 5. AiTokenProvider add & remove
    _install_ai_token_ksm_mod(monkeypatch, cmd)
    ai_prov = AiTokenProvider(manifest_source={})
    monkeypatch.setattr(ai_prov, "_get_keeper_params", lambda: params)
    with pytest.raises(OwnershipError):
        ai_prov._apply_ksm_ai_token_plan(
            Plan(
                "ai",
                [
                    Change(
                        ChangeKind.CREATE,
                        "t.1",
                        "ai_capability_token",
                        "T",
                        after={"name": "tok", "ksm_app_uid": APP_UID},
                    )
                ],
            )
        )
    del_plan = Plan(
        "ai",
        [
            Change(
                ChangeKind.DELETE,
                "t.1",
                "ai_capability_token",
                "T",
                before={"name": "tok", "ksm_app_uid": APP_UID, "client_id": CLIENT_A},
            )
        ],
    )
    del_plan.allow_delete = True
    with pytest.raises(OwnershipError):
        ai_prov._apply_ksm_ai_token_plan(del_plan)
    assert calls == []


# ---------------------------------------------------------------------------
# Holdout 3: wrong MC / tenant scope (including empty allowed_target_mcs)
# ---------------------------------------------------------------------------


def test_holdout3_scope_and_target_mc_enforcement_zero_dispatch() -> None:
    calls: list[tuple[str, Any]] = []
    cmd = _make_cmd(calls)
    root_params = _params(tenant="t1", mc="root")
    empty_allowed_scope = _scope(tenant="t1", mc="root", allowed_mcs=frozenset())

    # Empty allowed_target_mcs must refuse non-root target_mc
    with pytest.raises(PermissionError, match="target_mc|outside"):
        _assert_ksm_scope_and_target_mc(
            empty_allowed_scope, root_params, target_mc="999", label="ksm.client.mutate"
        )

    # Issuer rejects target_mc outside empty allowed_target_mcs
    intent_mc = KsmClientMutateIntent(
        action="add",
        target_uid=APP_UID,
        count=1,
        before_client_ids=(CLIENT_A,),
        target_mc="999",
    )
    _v, lease_mc = acquire_write_lease(
        [{"uid": APP_UID, "title": APP_UID}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action="update",
        tenant_id="t1",
        mc_context_id="root",
        resource_type="ksm_client",
        observed_revision="7",
        owner_proof=True,
        target_id=APP_UID,
    )
    with pytest.raises(PermissionError, match="target_mc|outside"):
        IntentAuthorityIssuer.issue_direct_cli(
            intent_mc,
            canonical_bytes=b'{"action":"add"}',
            params=root_params,
            scope=empty_allowed_scope,
            lease=lease_mc,
            observed_revision="7",
        )
    assert calls == []

    # Wrong tenant/MC at execution time -> PermissionError, zero dispatches
    allowed_scope = _scope(tenant="t1", mc="root", allowed_mcs=frozenset({"999"}))
    intent = KsmClientMutateIntent(
        action="add", target_uid=APP_UID, count=1, before_client_ids=(CLIENT_A,)
    )
    auth, lease = _issue_for(intent, root_params, allowed_scope)
    wrong_tenant_params = _params(tenant="t2", mc="root")
    with pytest.raises(PermissionError, match="tenant_id|scope"):
        execute_sealed_operation(
            auth,
            scope=allowed_scope,
            params=wrong_tenant_params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda *_a, **_k: KsmClientReadbackSnapshot(
                params=wrong_tenant_params, ksm_command=cmd, app_info=None
            ),
        )
    wrong_mc_params = _params(tenant="t1", mc="mc-other")
    with pytest.raises(PermissionError, match="mc_context_id|scope"):
        execute_sealed_operation(
            auth,
            scope=allowed_scope,
            params=wrong_mc_params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda *_a, **_k: KsmClientReadbackSnapshot(
                params=wrong_mc_params, ksm_command=cmd, app_info=None
            ),
        )
    assert calls == []


# ---------------------------------------------------------------------------
# Holdout 4 & 5: ambiguous readback, zero/wrong delta, missing effect evidence,
# NO auto-replay, and one-time token redaction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    [
        "zero_delta",
        "two_new_for_count_one",
        "missing_app_info",
        "wrong_app_uid",
        "duplicate_client_id",
        "unexpected_removal",
        "empty_client_id",
    ],
)
def test_holdout4_and_5_add_client_ambiguous_or_missing_readback_no_replay(
    case: str,
) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()
    scope = _scope()

    def _app_info(_p: Any, uid: str) -> Any:
        if not calls:
            return _make_app_info([_client_entry(CLIENT_A, "existing")], app_uid=uid)
        if case == "zero_delta":
            return _make_app_info([_client_entry(CLIENT_A, "existing")], app_uid=uid)
        if case == "two_new_for_count_one":
            return _make_app_info(
                [
                    _client_entry(CLIENT_A, "existing"),
                    _client_entry(CLIENT_B, "c1"),
                    _client_entry(CLIENT_C, "c2"),
                ],
                app_uid=uid,
            )
        if case == "missing_app_info":
            return []
        if case == "wrong_app_uid":
            return _make_app_info(
                [_client_entry(CLIENT_A, "existing"), _client_entry(CLIENT_B, "c1")],
                app_uid=OTHER_APP,
            )
        if case == "duplicate_client_id":
            return _make_app_info(
                [
                    _client_entry(CLIENT_A, "existing"),
                    _client_entry(CLIENT_B, "c1"),
                    _client_entry(CLIENT_B, "c1"),
                ],
                app_uid=uid,
            )
        if case == "unexpected_removal":
            return _make_app_info([_client_entry(CLIENT_B, "c1")], app_uid=uid)
        if case == "empty_client_id":
            return _make_app_info(
                [_client_entry(CLIENT_A, "existing"), _client_entry("", "c1")],
                app_uid=uid,
            )
        raise AssertionError(case)

    cmd = _make_cmd(
        calls,
        app_info_fn=_app_info,
        on_add_client=lambda *_a, **_kw: [
            {"oneTimeToken": SYNTHETIC_OTT, "deviceToken": SYNTHETIC_DEV}
        ],
    )
    intent = KsmClientMutateIntent(
        action="add",
        target_uid=APP_UID,
        count=1,
        before_client_ids=(CLIENT_A,),
        client_name="c1",
        require_tokens=True,
    )
    auth, lease = _issue_for(intent, params, scope)
    with pytest.raises(UncertainWriteEffectError) as exc_info:
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda tid, _wo, **_k: KsmClientReadbackSnapshot(
                params=params,
                ksm_command=cmd,
                app_info=cmd.get_app_info(params, tid),
                token_counts=(1, 1),
            ),
        )
    assert exc_info.value.uncertain_effect is True
    assert exc_info.value.retryable is False
    assert len(calls) == 1  # NO auto-replay
    assert SYNTHETIC_OTT not in str(exc_info.value)
    assert SYNTHETIC_DEV not in str(exc_info.value)
    receipt_json = json.dumps(auth.to_receipt_dict())
    assert SYNTHETIC_OTT not in receipt_json
    assert SYNTHETIC_DEV not in receipt_json

    # Attempting to replay with consumed lease refuses with 0 additional dispatches
    with pytest.raises(RuntimeError, match="already been consumed"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda *_a, **_k: KsmClientReadbackSnapshot(
                params=params, ksm_command=cmd, app_info=None
            ),
        )
    assert len(calls) == 1


def test_holdout5_remove_client_still_present_fails_closed() -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()
    scope = _scope()
    # Transport returns success/None but does NOT remove CLIENT_A
    cmd = _make_cmd(
        calls,
        clients_state=[(CLIENT_A, "stay")],
        on_remove_client=lambda *_a, **_kw: None,
    )
    intent = KsmClientMutateIntent(
        action="remove",
        target_uid=APP_UID,
        client_ids=(CLIENT_A,),
        before_client_ids=(CLIENT_A,),
        force=True,
    )
    auth, lease = _issue_for(intent, params, scope)
    with pytest.raises(UncertainWriteEffectError):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            readback=lambda tid, _wo, **_k: KsmClientReadbackSnapshot(
                params=params, ksm_command=cmd, app_info=cmd.get_app_info(params, tid)
            ),
        )
    assert len(calls) == 1


def test_one_time_token_redacted_on_add_client_exception_and_ai_token_missing_remove_guard(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[tuple[str, Any]] = []
    params = _params()

    def _boom_add(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError(f"leaked {SYNTHETIC_OTT} and {SYNTHETIC_DEV}")

    cmd_boom = _make_cmd(calls, on_add_client=_boom_add)
    handler = _make_handler(monkeypatch, params, cmd_boom)
    with pytest.raises(CapabilityError) as exc_info:
        handler.ksm_client_add(
            APP_UID,
            count=1,
            unlock_ip=False,
            first_access_expire_on=60,
            access_expire_in_min=None,
            client_name="tok-redaction",
            config_init=None,
            client_type=1,
        )
    captured = capsys.readouterr()
    combined = f"{exc_info.value}{captured.out}{captured.err}{caplog.text}"
    assert SYNTHETIC_OTT not in combined
    assert SYNTHETIC_DEV not in combined
    assert len(calls) == 1

    # Preserve ai_token_provider missing remove_client guard
    cmd_no_remove = _make_cmd([], include_remove_client=False)
    _install_ai_token_ksm_mod(monkeypatch, cmd_no_remove)
    ai_prov = AiTokenProvider(manifest_source={})
    monkeypatch.setattr(ai_prov, "_get_keeper_params", lambda: params)
    del_plan = Plan(
        "ai",
        [
            Change(
                ChangeKind.DELETE,
                "t.1",
                "ai_capability_token",
                "T",
                before={"name": "tok", "ksm_app_uid": APP_UID, "client_id": CLIENT_A},
            )
        ],
    )
    del_plan.allow_delete = True
    with pytest.raises(CapabilityError, match="remove_client"):
        ai_prov._apply_ksm_ai_token_plan(del_plan)


def test_ksm_client_mutate_intent_repr_redacts_config_init() -> None:
    """KsmClientMutateIntent.config_init must have repr=False."""
    marker = "synthetic-init-marker-not-for-repr"
    intent = KsmClientMutateIntent(
        action="add",
        target_uid=APP_UID,
        count=1,
        config_init=marker,
    )
    assert marker not in repr(intent)


def test_executor_validates_explicit_mc_scope_when_intent_target_mc_is_none() -> None:
    """execute_sealed_operation rejects unauthorized mc_scope when intent.target_mc is None."""
    calls: list[Any] = []
    params = _params()
    scope = _scope(allowed_mcs=frozenset({"mc-allowed"}))
    cmd = _make_cmd(calls)
    intent = KsmClientMutateIntent(
        action="add",
        target_uid=APP_UID,
        count=1,
        target_mc=None,
    )
    auth, lease = _issue_for(intent, params, scope)
    with pytest.raises(PermissionError, match="target_mc|outside"):
        execute_sealed_operation(
            auth,
            scope=scope,
            params=params,
            lease=lease,
            command_cls=cmd,
            observed_revision="7",
            mc_scope="mc-unauthorized",
            readback=lambda *_a, **_k: KsmClientReadbackSnapshot(
                params=params, ksm_command=cmd, app_info=_make_app_info([])
            ),
        )
    assert calls == []
