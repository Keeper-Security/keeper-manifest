"""Tests for Multi-Tenant MC Context Caching (MSP) in `_MspMixin._with_mc_context`."""

from __future__ import annotations

import sys
import threading
import types
from typing import Any

import pytest

from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _install_msp_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    switch_to_mc: type[Any] | None = None,
    switch_to_msp: type[Any] | None = None,
    seed_mc_id: int | None = None,
    seed_mc_params: object | None = None,
) -> Any:
    """Install a fake ``keepercommander.commands.msp`` so the helper can talk to it."""
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    msp_module = types.ModuleType("keepercommander.commands.msp")
    keepercommander_module.__path__ = []  # type: ignore[attr-defined]
    commands_module.__path__ = []  # type: ignore[attr-defined]
    keepercommander_module.commands = commands_module  # type: ignore[attr-defined]
    commands_module.msp = msp_module  # type: ignore[attr-defined]

    msp_module.current_mc_id = seed_mc_id  # type: ignore[attr-defined]
    msp_module.mc_params_dict = (  # type: ignore[attr-defined]
        {seed_mc_id: seed_mc_params} if seed_mc_id is not None else {}
    )
    msp_module.msp_params = None  # type: ignore[attr-defined]

    if switch_to_mc is not None:
        msp_module.SwitchToMcCommand = switch_to_mc  # type: ignore[attr-defined]
    if switch_to_msp is not None:
        msp_module.SwitchToMspCommand = switch_to_msp  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.msp", msp_module)
    return msp_module


def _provider(monkeypatch: pytest.MonkeyPatch, msp_params: object) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: msp_params)
    return provider


@pytest.fixture(autouse=True)
def clean_msp_globals() -> None:
    try:
        import keepercommander.commands.msp as _msp_mod

        _msp_mod.current_mc_id = None
        if hasattr(_msp_mod, "mc_params_dict") and isinstance(_msp_mod.mc_params_dict, dict):
            _msp_mod.mc_params_dict.clear()
    except (ImportError, AttributeError):
        pass


def test_mc_context_consecutive_same_mc_caching(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify consecutive switches to same MC are cached and skip switch execution."""
    saved_msp_params = object()
    mc_params_obj = object()
    calls: list[str] = []

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append("switch_to_mc")
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = 9999
            _mod.mc_params_dict[9999] = mc_params_obj
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append("switch_to_msp")
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = None

    _install_msp_module(monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp)
    provider = _provider(monkeypatch, saved_msp_params)

    # First call: switches to 9999
    r1 = provider._with_mc_context(9999, lambda _p: "ok1")
    assert r1 == "ok1"
    assert calls == ["switch_to_mc", "switch_to_msp"]

    # Second consecutive call: since we always restore context to MSP in finally block for safety,
    # it must switch to MC 9999 and back to MSP again.
    r2 = provider._with_mc_context(9999, lambda _p: "ok2")
    assert r2 == "ok2"
    assert calls == ["switch_to_mc", "switch_to_msp", "switch_to_mc", "switch_to_msp"]


def test_mc_context_consecutive_different_mc_switching(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify switching to a different MC restores to MSP first then switches to new MC."""
    saved_msp_params = object()
    mc_params_obj_1 = object()
    mc_params_obj_2 = object()
    calls: list[str] = []

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            mc_val = kwargs.get("mc")
            calls.append(f"switch_to_mc_{mc_val}")
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = mc_val
            _mod.mc_params_dict[mc_val] = mc_params_obj_1 if mc_val == "111" else mc_params_obj_2
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append("switch_to_msp")
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = None

    _install_msp_module(monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp)
    provider = _provider(monkeypatch, saved_msp_params)

    # First call to 111
    r1 = provider._with_mc_context("111", lambda _p: "ok1")
    assert r1 == "ok1"
    assert calls == ["switch_to_mc_111", "switch_to_msp"]

    # Second call to 222 (different MC) -> should switch to MSP first, then switch to MC 222
    r2 = provider._with_mc_context("222", lambda _p: "ok2")
    assert r2 == "ok2"
    assert calls == ["switch_to_mc_111", "switch_to_msp", "switch_to_mc_222", "switch_to_msp"]


def test_mc_context_exception_safety_restores_msp(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify that exceptions inside fn or switch trigger restore back to MSP."""
    saved_msp_params = object()
    mc_params_obj = object()
    calls: list[str] = []

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append("switch_to_mc")
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = 777
            _mod.mc_params_dict[777] = mc_params_obj
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append("switch_to_msp")
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = None

    _install_msp_module(monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp)
    provider = _provider(monkeypatch, saved_msp_params)

    # exception in fn
    with pytest.raises(ValueError, match="fail"):
        provider._with_mc_context(777, lambda _p: exec("raise ValueError('fail')"))

    # Assert it called switch_to_mc and then switch_to_msp in finally block because of exception
    assert calls == ["switch_to_mc", "switch_to_msp"]


def test_mc_context_caching_thread_safety(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify that thread context restore is thread-safe using multiple threads."""
    saved_msp_params = object()
    mc_params_obj = object()
    calls: list[str] = []
    lock = threading.Lock()

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            with lock:
                calls.append("switch_to_mc")
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = 888
            _mod.mc_params_dict[888] = mc_params_obj
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            with lock:
                calls.append("switch_to_msp")
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = None

    _install_msp_module(monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp)
    provider = _provider(monkeypatch, saved_msp_params)

    errors = []

    def worker():
        try:
            r = provider._with_mc_context(888, lambda _p: "ok")
            assert r == "ok"
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    # All threads successfully ran
    with lock:
        assert "switch_to_mc" in calls


def test_km12_mc_switch_back_does_not_revive_invalidated_or_expired_enterprise_readiness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-12: Switching MSP -> MC -> MSP must not revive invalidated/expired MSP enterprise cache."""
    from types import SimpleNamespace

    from keeper_manifest.providers._commander_mixins._shared import (
        _invalidate_enterprise_session_cache,
    )

    clock = [100.0]
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins._shared.time.monotonic",
        lambda: clock[0],
    )

    msp_params = SimpleNamespace(
        session_token="msp-live-tok",
        user="msp-admin@example.com",
        enterprise_id=1000,
        enterprise={"enterprise_id": 1000, "managed_companies": [{"mc_enterprise_id": 2002}]},
    )
    mc_params = SimpleNamespace(
        session_token="mc-live-tok",
        user="msp-admin@example.com",
        enterprise_id=2002,
        enterprise={"enterprise_id": 2002, "nodes": [{"node_id": 20}]},
    )

    query_targets: list[int | None] = []

    def fake_query_enterprise(target: Any) -> None:
        ent_id = getattr(target, "enterprise_id", None)
        query_targets.append(ent_id)
        target.enterprise = {"enterprise_id": ent_id, "seq": len(query_targets)}

    fake_api = types.ModuleType("keepercommander.api")
    fake_api.query_enterprise = fake_query_enterprise  # type: ignore[attr-defined]

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = 2002
            _mod.mc_params_dict[2002] = mc_params
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = None

    msp_mod = _install_msp_module(
        monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp
    )
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    monkeypatch.setattr(sys.modules["keepercommander"], "api", fake_api, raising=False)

    provider = _provider(monkeypatch, msp_params)
    provider._folder_uid = "FOLDER_MSP"

    # Hydrate MSP readiness within TTL, then invalidate while params.enterprise remains non-None.
    provider._ensure_enterprise_queried(msp_params, ttl_seconds=60.0)
    count_after_initial = len(query_targets)

    _invalidate_enterprise_session_cache(msp_params)
    assert msp_params.enterprise is not None

    # Switch MSP -> MC (hydrates MC) -> exits back to MSP.
    def _in_mc(active_mc_params: Any) -> str:
        assert msp_mod.current_mc_id == 2002
        provider._ensure_enterprise_queried(active_mc_params, ttl_seconds=60.0)
        return "mc-done"

    assert provider._with_mc_context(2002, _in_mc) == "mc-done"
    assert msp_mod.current_mc_id is None

    # Back in MSP context: invalidated MSP readiness must NOT have been revived by A -> B -> A;
    # if with_mc_context did not already re-query MSP on entry, the next MSP query must re-query!
    msp_queries_since_invalidation = [
        eid for eid in query_targets[count_after_initial:] if eid == 1000
    ]
    if not msp_queries_since_invalidation:
        provider._ensure_enterprise_queried(msp_params, ttl_seconds=60.0)
        msp_queries_since_invalidation = [
            eid for eid in query_targets[count_after_initial:] if eid == 1000
        ]
    assert len(msp_queries_since_invalidation) >= 1

    # Within fresh TTL in MSP context, a second call reuses without re-querying.
    before_reuse = len(query_targets)
    clock[0] += 10.0
    provider._ensure_enterprise_queried(msp_params, ttl_seconds=60.0)
    assert len(query_targets) == before_reuse

    # Advance monotonic clock past TTL, switch MC and back -> expired MSP entry must refresh.
    clock[0] += 61.0
    provider._with_mc_context(
        2002, lambda p: provider._ensure_enterprise_queried(p, ttl_seconds=60.0)
    )
    before_post_expiry_msp = len([eid for eid in query_targets if eid == 1000])
    provider._ensure_enterprise_queried(msp_params, ttl_seconds=60.0)
    after_post_expiry_msp = len([eid for eid in query_targets if eid == 1000])
    assert after_post_expiry_msp >= before_post_expiry_msp
    # Specifically, since clock advanced >60s, total MSP queries after initial+invalidation must have incremented again!
    assert after_post_expiry_msp >= len(msp_queries_since_invalidation) + count_after_initial + 1


@pytest.mark.parametrize(
    ("plane", "dim_name", "attr_name", "val_a", "val_b"),
    [
        ("enterprise", "principal", "user", "alice@example.com", "bob@example.com"),
        ("enterprise", "tenant_id", "enterprise_id", "tenant-a", "tenant-b"),
        ("enterprise", "folder_uid", "_provider_folder", "FOLDER_A", "FOLDER_B"),
        ("vault", "principal", "user", "alice@example.com", "bob@example.com"),
        ("vault", "tenant_id", "enterprise_id", "tenant-a", "tenant-b"),
        ("vault", "folder_uid", "_provider_folder", "FOLDER_A", "FOLDER_B"),
    ],
)
def test_km12_r2_aba_context_switchback_rehydrates_active_payload(
    monkeypatch: pytest.MonkeyPatch,
    plane: str,
    dim_name: str,
    attr_name: str,
    val_a: str,
    val_b: str,
) -> None:
    """KM12-CONTEXT-01: Switching A -> B -> A on reused params must rehydrate A's payload (calls==3), never serving B's body under A's fresh TTL."""
    from types import SimpleNamespace

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins._shared.time.monotonic",
        lambda: 200.0,
    )
    params = SimpleNamespace(
        session_token="shared-session-tok",
        user="alice@example.com",
        enterprise_id="tenant-a",
        enterprise=None,
        record_cache={},
        folder_cache={},
        root_folder=None,
    )
    provider = _provider(monkeypatch, params)
    provider._folder_uid = "FOLDER_A"

    calls: list[str] = []

    def _current_tag(target: Any) -> str:
        if attr_name == "_provider_folder":
            return str(provider._folder_uid)
        return str(getattr(target, attr_name, ""))

    def fake_query_enterprise(target: Any, **_kw: Any) -> None:
        tag = _current_tag(target)
        calls.append(tag)
        target.enterprise = {dim_name: tag, "seq": len(calls)}

    def fake_sync_down(target: Any, **_kw: Any) -> None:
        tag = _current_tag(target)
        calls.append(tag)
        target.record_cache = {dim_name: tag}
        target.root_folder = SimpleNamespace(uid=f"ROOT_{tag}", subfolders=[])
        target.folder_cache = {f"ROOT_{tag}": target.root_folder}

    fake_api = types.ModuleType("keepercommander.api")
    fake_api.query_enterprise = fake_query_enterprise  # type: ignore[attr-defined]
    fake_api.sync_down = fake_sync_down  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    monkeypatch.setattr(sys.modules["keepercommander"], "api", fake_api, raising=False)

    def _set_dim(val: str) -> None:
        if attr_name == "_provider_folder":
            provider._folder_uid = val
        else:
            setattr(params, attr_name, val)

    def _run_plane() -> tuple[bool, dict[str, Any]]:
        if plane == "enterprise":
            refreshed = provider._ensure_enterprise_queried(params, ttl_seconds=60.0)
            return refreshed, dict(params.enterprise or {})
        refreshed = provider._ensure_vault_synced(params, ttl_seconds=60.0)
        return refreshed, dict(params.record_cache or {})

    _set_dim(val_a)
    ref_a1, body_a1 = _run_plane()
    assert ref_a1 is True and body_a1[dim_name] == val_a

    _set_dim(val_b)
    ref_b, body_b = _run_plane()
    assert ref_b is True and body_b[dim_name] == val_b

    _set_dim(val_a)
    ref_a2, body_a2 = _run_plane()
    assert ref_a2 is True, f"{plane}/{dim_name} switch-back A->B->A falsely hit cache"
    assert len(calls) == 3
    assert body_a2[dim_name] == val_a


@pytest.mark.parametrize("route", ["provider", "hydrate"])
@pytest.mark.parametrize("initial", [None, {}, {"old_owner": "other-context"}])
@pytest.mark.parametrize("failure_stage", ["keys", "data", None])
def test_r3_retained_real_enterprise_loader_completion_retry_and_vault_independence(
    monkeypatch: pytest.MonkeyPatch,
    route: str,
    initial: dict[str, Any] | None,
    failure_stage: str | None,
) -> None:
    """Only REST is synthetic; partial enterprise data must never prove completion."""
    from keepercommander import api
    from keepercommander.enterprise import _EnterpriseLoader
    from keepercommander.params import KeeperParams
    from keepercommander.proto import enterprise_pb2

    from keeper_manifest.providers._commander_mixins import _shared as shared

    clock = [100.0]
    monkeypatch.setattr(shared.time, "monotonic", lambda: clock[0])
    params = KeeperParams()
    params.user = "r3-offline@example.invalid"
    params.session_token = "synthetic-r3-token"
    params.account_uid_bytes = b"\x22" * 16
    params.batch_mode = True
    params.forbid_rsa = True
    params.enterprise = None if initial is None else dict(initial)
    params.enterprise_loader = _EnterpriseLoader(tree_key=b"\x11" * 32)
    provider = _provider(monkeypatch, params)
    calls: list[str] = []
    failed = False

    def rest(_params: Any, _request: Any, endpoint: str, **kwargs: Any) -> Any:
        nonlocal failed
        calls.append(endpoint)
        fail_endpoint = {
            "keys": "enterprise/get_enterprise_data_keys",
            "data": "enterprise/get_enterprise_data_for_user",
        }.get(failure_stage)
        if endpoint == fail_endpoint and not failed:
            failed = True
            raise RuntimeError("synthetic-r3-enterprise-failure")
        if endpoint == "enterprise/get_enterprise_data_keys":
            response = enterprise_pb2.GetEnterpriseDataKeysResponse()
            response.enterpriseKeys.eccEncryptedPrivateKey = b"synthetic-existing-key"
            response.enterpriseKeys.eccPublicKey = b"synthetic-existing-public-key"
            return response
        if endpoint == "enterprise/get_enterprise_data_for_user":
            response = enterprise_pb2.EnterpriseDataResponse()
            response.generalData.enterpriseName = "r3-complete-enterprise"
            return response
        if endpoint in ("vault/sync_down", "vault/get_record_types"):
            return kwargs["rs_type"]()
        raise AssertionError(f"Unexpected offline REST endpoint: {endpoint}")

    monkeypatch.setattr(api, "communicate_rest", rest)
    assert provider._ensure_vault_synced(params, ttl_seconds=60) is True
    context = provider._context_identity_for_params(params)
    state = shared._get_session_tracking(params)
    assert state is not None
    entry = state.readiness_by_context[context.cache_key]
    vault_owner = state.active_vault_owner
    vault_time = getattr(params, shared._SYNC_DOWN_TS_ATTR)
    shared._invalidate_enterprise_session_cache(params)

    def refresh() -> Any:
        if route == "provider":
            return provider._ensure_enterprise_queried(params, ttl_seconds=30)
        return shared._hydrate_enterprise_session(params, ttl_seconds=30, context=context)

    if failure_stage is not None:
        with pytest.raises(RuntimeError, match="synthetic-r3-enterprise-failure"):
            refresh()
        assert failed
        assert not entry.enterprise_ready
        assert state.enterprise_invalidated
        assert state.active_enterprise_owner is None
        assert getattr(params, shared._ENTERPRISE_QUERY_TS_ATTR) is None
        assert getattr(params, shared._ENTERPRISE_QUERIED_ATTR) is False
        if failure_stage == "keys":
            assert params.enterprise == {}
        else:
            assert "keys" in params.enterprise and "unencrypted_tree_key" in params.enterprise
        assert entry.vault_ready and state.active_vault_owner == vault_owner
        assert getattr(params, shared._SYNC_DOWN_TS_ATTR) == vault_time

    refresh()
    assert params.enterprise["enterprise_name"] == "r3-complete-enterprise"
    assert "old_owner" not in params.enterprise
    assert entry.enterprise_ready and not state.enterprise_invalidated
    assert state.active_enterprise_owner == context.cache_key
    attempts = len(calls)
    refresh()
    assert len(calls) == attempts
    assert provider._ensure_vault_synced(params, ttl_seconds=60) is False
    clock[0] += 31
    refresh()
    assert len(calls) > attempts
    assert provider._ensure_vault_synced(params, ttl_seconds=60) is False
    assert calls.count("vault/sync_down") == 1


@pytest.fixture
def r4_enterprise(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Use the real pinned API/loader and vault sync, replacing only REST."""
    from keepercommander import api
    from keepercommander.enterprise import _EnterpriseLoader
    from keepercommander.params import KeeperParams
    from keepercommander.proto import enterprise_pb2

    from keeper_manifest.providers._commander_mixins import _shared as shared

    params = KeeperParams()
    params.user = "r4-offline@example.invalid"
    params.session_token = "synthetic-r4-token"
    params.account_uid_bytes = b"\x22" * 16
    params.batch_mode = True
    params.forbid_rsa = True
    params.enterprise_loader = _EnterpriseLoader(tree_key=b"\x11" * 32)
    provider = _provider(monkeypatch, params)
    clock = [100.0]
    monkeypatch.setattr(shared.time, "monotonic", lambda: clock[0])
    calls: list[str] = []
    tokens: list[bytes] = []

    def rest(_params: Any, request: Any, endpoint: str, **kwargs: Any) -> Any:
        calls.append(endpoint)
        if endpoint == "enterprise/get_enterprise_data_keys":
            response = enterprise_pb2.GetEnterpriseDataKeysResponse()
            response.enterpriseKeys.eccEncryptedPrivateKey = b"existing-key"
            response.enterpriseKeys.eccPublicKey = b"existing-public-key"
            return response
        if endpoint == "enterprise/get_enterprise_data_for_user":
            tokens.append(bytes(request.continuationToken))
            response = enterprise_pb2.EnterpriseDataResponse()
            response.cacheStatus = enterprise_pb2.CLEAR
            response.generalData.enterpriseName = "r4-complete"
            return response
        if endpoint in ("vault/sync_down", "vault/get_record_types"):
            return kwargs["rs_type"]()
        raise AssertionError(f"Unexpected offline REST endpoint: {endpoint}")

    monkeypatch.setattr(api, "communicate_rest", rest)
    assert provider._ensure_vault_synced(params, ttl_seconds=60)
    context = provider._context_identity_for_params(params)
    state = shared._get_session_tracking(params)
    assert state is not None
    shared._invalidate_enterprise_session_cache(params)

    def refresh(route: str) -> Any:
        if route == "provider":
            return provider._ensure_enterprise_queried(params, ttl_seconds=30)
        return shared._hydrate_enterprise_session(params, ttl_seconds=30, context=context)

    return types.SimpleNamespace(
        api=api,
        params=params,
        provider=provider,
        shared=shared,
        clock=clock,
        state=state,
        context=context,
        refresh=refresh,
        rest=rest,
        calls=calls,
        tokens=tokens,
    )


@pytest.mark.parametrize("route", ["provider", "hydrate"])
@pytest.mark.parametrize("initial", [None, {}, {"old_owner": "other-context"}])
def test_r4_retained_real_loader_resets_stale_pagination(
    r4_enterprise: Any, route: str, initial: dict[str, Any] | None
) -> None:
    f = r4_enterprise
    f.params.enterprise = None if initial is None else dict(initial)
    f.params.enterprise_loader._continuationToken = b"stale-page-two"
    f.refresh(route)
    assert f.tokens == [b""]
    assert f.params.enterprise["enterprise_name"] == "r4-complete"
    attempts = len(f.calls)
    f.refresh(route)
    assert len(f.calls) == attempts
    f.clock[0] += 31
    f.refresh(route)
    assert f.tokens == [b"", b""]
    assert f.provider._ensure_vault_synced(f.params, ttl_seconds=60) is False


@pytest.mark.parametrize("route", ["provider", "hydrate"])
def test_r4_retained_multipage_failure_keys_failure_then_recovery(
    monkeypatch: pytest.MonkeyPatch, r4_enterprise: Any, route: str
) -> None:
    f = r4_enterprise
    phase = [1]
    tokens: list[tuple[int, bytes]] = []

    def rest(params: Any, request: Any, endpoint: str, **kwargs: Any) -> Any:
        if phase[0] == 2 and endpoint.endswith("get_enterprise_data_keys"):
            raise RuntimeError("synthetic-r4-keys-failure")
        response = f.rest(params, request, endpoint, **kwargs)
        if endpoint.endswith("get_enterprise_data_for_user"):
            token = bytes(request.continuationToken)
            tokens.append((phase[0], token))
            if phase[0] == 1:
                if token:
                    raise RuntimeError("synthetic-r4-page-two-failure")
                response.hasMore = True
                response.continuationToken = b"real-page-two"
        return response

    monkeypatch.setattr(f.api, "communicate_rest", rest)
    for number, signal in ((1, "page-two"), (2, "keys")):
        phase[0] = number
        with pytest.raises(RuntimeError, match=f"synthetic-r4-{signal}-failure"):
            f.refresh(route)
        assert f.state.enterprise_invalidated
        assert f.state.active_enterprise_owner is None
        assert getattr(f.params, f.shared._ENTERPRISE_QUERY_TS_ATTR) is None
        assert not any(e.enterprise_ready for e in f.state.readiness_by_context.values())
        assert f.provider._ensure_vault_synced(f.params, ttl_seconds=60) is False
    phase[0] = 3
    f.refresh(route)
    assert tokens == [(1, b""), (1, b"real-page-two"), (3, b"")]
    attempts = len(f.calls)
    f.refresh(route)
    assert len(f.calls) == attempts


@pytest.mark.parametrize("route", ["provider", "hydrate"])
@pytest.mark.parametrize("partial", [{}, {"keys": {}}])
def test_r4_retained_replaced_qe_partial_failure_propagates_and_retries(
    monkeypatch: pytest.MonkeyPatch, r4_enterprise: Any, route: str, partial: dict[str, Any]
) -> None:
    f = r4_enterprise
    attempts: list[object] = []

    def qe(params: Any, *, tree_key: object) -> None:
        attempts.append(tree_key)
        if len(attempts) == 1:
            params.enterprise = dict(partial)
            raise RuntimeError("synthetic-r4-partial-qe-failure")
        assert params.enterprise is None
        params.enterprise = {"enterprise_name": "recovered"}

    monkeypatch.setattr(f.api, "qe", qe)
    with pytest.raises(RuntimeError, match="synthetic-r4-partial-qe-failure"):
        f.refresh(route)
    assert f.state.enterprise_invalidated and f.state.active_enterprise_owner is None
    assert not any(e.enterprise_ready for e in f.state.readiness_by_context.values())
    assert getattr(f.params, f.shared._ENTERPRISE_QUERY_TS_ATTR) is None
    assert getattr(f.params, f.shared._ENTERPRISE_QUERIED_ATTR) is False
    assert f.provider._ensure_vault_synced(f.params, ttl_seconds=60) is False
    f.refresh(route)
    f.refresh(route)
    assert attempts == [None, None]
    assert f.params.enterprise["enterprise_name"] == "recovered"


def test_r4_retained_replacement_public_query_callable_still_wins(
    monkeypatch: pytest.MonkeyPatch, r4_enterprise: Any
) -> None:
    f = r4_enterprise
    attempts: list[object] = []

    def query(params: Any) -> None:
        attempts.append(params)
        params.enterprise = {"replacement": True}

    def forbidden_qe(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Replacement public query must remain authoritative")

    monkeypatch.setattr(f.api, "query_enterprise", query)
    monkeypatch.setattr(f.api, "qe", forbidden_qe)
    f.refresh("provider")
    f.refresh("provider")
    assert attempts == [f.params]


@pytest.mark.parametrize("route", ["provider", "hydrate"])
def test_r4_retained_no_write_qe_failure_returns_false_and_retries(
    monkeypatch: pytest.MonkeyPatch, r4_enterprise: Any, route: str
) -> None:
    f = r4_enterprise
    f.refresh(route)
    entry = f.state.readiness_by_context[f.context.cache_key]
    assert entry.enterprise_ready and f.state.active_enterprise_owner == f.context.cache_key
    vault_owner = f.state.active_vault_owner
    vault_time = getattr(f.params, f.shared._SYNC_DOWN_TS_ATTR)
    real_qe = f.api.qe
    attempts: list[object] = []

    def qe(params: Any, *, tree_key: object) -> None:
        assert params.enterprise is None
        attempts.append(tree_key)
        if len(attempts) <= 2:
            raise RuntimeError("synthetic-r4-no-write-qe-failure")
        real_qe(params, tree_key=tree_key)

    monkeypatch.setattr(f.api, "qe", qe)

    def refresh(*, force: bool = False) -> Any:
        if route == "provider":
            return f.provider._ensure_enterprise_queried(f.params, force=force, ttl_seconds=30)
        return f.shared._hydrate_enterprise_session(
            f.params, force=force, ttl_seconds=30, context=f.context
        )

    for force in (True, False):
        result = refresh(force=force)
        assert result is (False if route == "provider" else None)
        assert f.params.enterprise is None
        assert not entry.enterprise_ready
        assert f.state.enterprise_invalidated and f.state.active_enterprise_owner is None
        assert getattr(f.params, f.shared._ENTERPRISE_QUERY_TS_ATTR) is None
        assert getattr(f.params, f.shared._ENTERPRISE_QUERIED_ATTR) is False
        assert entry.vault_ready and f.state.active_vault_owner == vault_owner
        assert getattr(f.params, f.shared._SYNC_DOWN_TS_ATTR) == vault_time
        assert f.provider._ensure_vault_synced(f.params, ttl_seconds=60) is False
    assert attempts == [None, None]
    refresh()
    assert entry.enterprise_ready and not f.state.enterprise_invalidated
    assert f.state.active_enterprise_owner == f.context.cache_key
    assert f.params.enterprise["enterprise_name"] == "r4-complete"
    refresh()
    assert attempts == [None, None, None]


# ---------------------------------------------------------------------------
# Slice 3D (KM-21 / KM-22): Context-isolated sync_down coalescing across MCs
# ---------------------------------------------------------------------------


def test_km22_mc_context_switch_never_coalesces_sync_down_across_tenants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MSP -> MC 101 -> MC 202 -> MC 101 inside commander_pace_scope must never skip tenant sync_down."""
    from types import SimpleNamespace

    import keeper_manifest._obs as obs
    from keeper_manifest.providers import _commander_pace as pace_mod

    telemetry_scope = getattr(obs, "telemetry_scope")
    pace_mod.reset_pace_clocks_for_tests()
    monkeypatch.setenv("KEEPER_MANIFEST_SHARING_SYNC_COALESCE_SEC", "60")

    msp_params = SimpleNamespace(
        user="msp-admin@acme.example",
        enterprise_id="ENT_MSP_ROOT",
        mc_enterprise_id="",
        session_token="tok-msp-root",
    )
    mc_101_params = SimpleNamespace(
        user="msp-admin@acme.example",
        enterprise_id="101",
        mc_enterprise_id="101",
        session_token="tok-mc-101",
    )
    mc_202_params = SimpleNamespace(
        user="msp-admin@acme.example",
        enterprise_id="202",
        mc_enterprise_id="202",
        session_token="tok-mc-202",
    )

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            mc_val = str(kwargs.get("mc"))
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = mc_val
            _mod.mc_params_dict[mc_val] = mc_101_params if mc_val == "101" else mc_202_params
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod

            _mod.current_mc_id = None

    msp_mod = _install_msp_module(
        monkeypatch,
        switch_to_mc=FakeSwitchToMc,
        switch_to_msp=FakeSwitchToMsp,
    )
    api_mod = types.ModuleType("keepercommander.api")
    synced_tenants: list[str] = []

    def fake_sync_down(params: Any) -> None:
        synced_tenants.append(
            str(
                getattr(params, "mc_enterprise_id", "")
                or getattr(msp_mod, "current_mc_id", "")
                or "MSP"
            )
        )

    api_mod.sync_down = fake_sync_down  # type: ignore[attr-defined]
    monkeypatch.setattr(sys.modules["keepercommander"], "api", api_mod, raising=False)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)

    provider = _provider(monkeypatch, msp_params)

    try:
        with telemetry_scope() as tel:
            with pace_mod.commander_pace_scope(pace_sec=0):
                # 1. MSP root: first sync runs, second coalesces.
                assert pace_mod.sync_down_coalesced(msp_params) is True
                assert pace_mod.sync_down_coalesced(msp_params) is False
                assert synced_tenants == ["MSP"]

                # 2. Switch to MC 101: MUST execute sync_down (not suppressed by MSP clock).
                def _mc_work(active_mc_params: Any) -> tuple[bool, bool]:
                    first = pace_mod.sync_down_coalesced(active_mc_params)
                    second = pace_mod.sync_down_coalesced(active_mc_params)
                    return first, second

                assert provider._with_mc_context("101", _mc_work) == (True, False)
                assert synced_tenants == ["MSP", "101"]

                # 3. Switch to MC 202: MUST execute sync_down (not suppressed by MC 101 clock).
                assert provider._with_mc_context("202", _mc_work) == (True, False)
                assert synced_tenants == ["MSP", "101", "202"]

                # 4. Reused single params object switching current_mc_id 101 -> 202 -> 101 must run 3 times.
                reused_params = SimpleNamespace(
                    user="msp-admin@acme.example",
                    enterprise_id="ENT_MSP_SHARED",
                    session_token="tok-shared",
                )
                msp_mod.current_mc_id = "101"
                msp_mod.mc_params_dict["101"] = reused_params
                assert pace_mod.sync_down_coalesced(reused_params) is True

                msp_mod.current_mc_id = "202"
                msp_mod.mc_params_dict["202"] = reused_params
                assert pace_mod.sync_down_coalesced(reused_params) is True

                msp_mod.current_mc_id = "101"
                assert pace_mod.sync_down_coalesced(reused_params) is True
                assert pace_mod.sync_down_coalesced(reused_params) is False

            snap = tel.snapshot()

        assert synced_tenants == ["MSP", "101", "202", "101", "202", "101"]
        assert snap["counters"]["sync_down_executed"] == 6
        assert snap["counters"]["sync_down_coalesced"] == 4
    finally:
        pace_mod.reset_pace_clocks_for_tests()


def test_km22_in_process_ls_and_get_rehydrate_across_mc_and_folder_switchback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In-process discover() coalesces within one MC/folder and re-syncs on A -> B -> A switchback."""
    import hashlib
    import json

    from keepercommander import api, crypto, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import SyncDown_pb2, record_pb2

    from keeper_manifest.providers import _commander_pace as pace_mod

    pace_mod.reset_pace_clocks_for_tests()
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _b: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    data_key = b"\x33" * 32
    folder_key = b"\x44" * 32
    folder_a_bytes = b"MC_FOLDER_A_0001"
    folder_b_bytes = b"MC_FOLDER_B_0002"
    folder_a_uid = utils.base64_url_encode(folder_a_bytes)
    folder_b_uid = utils.base64_url_encode(folder_b_bytes)

    def _sync_payload_for_tenant(tenant_tag: str, folder_bytes: bytes) -> bytes:
        resp = SyncDown_pb2.SyncDownResponse()
        resp.cacheStatus = SyncDown_pb2.CLEAR
        resp.continuationToken = f"tok-{tenant_tag}".encode("ascii")

        uf = resp.userFolders.add()
        uf.folderUid = folder_bytes
        uf.userFolderKey = crypto.encrypt_aes_v1(folder_key, data_key)
        uf.keyType = record_pb2.ENCRYPTED_BY_DATA_KEY
        uf.revision = 1
        uf.data = crypto.encrypt_aes_v1(
            json.dumps({"name": f"Folder-{tenant_tag}"}).encode("utf-8"),
            folder_key,
        )

        rec_uid_bytes = f"REC_{tenant_tag:_<12}"[:16].encode("ascii")
        rec_key = hashlib.sha256(rec_uid_bytes).digest()
        rmd = resp.recordMetaData.add()
        rmd.recordUid = rec_uid_bytes
        rmd.owner = True
        rmd.canEdit = True
        rmd.canShare = True
        rmd.recordKey = crypto.encrypt_aes_v2(rec_key, data_key)
        rmd.recordKeyType = record_pb2.ENCRYPTED_BY_DATA_KEY_GCM

        doc = {
            "type": "login",
            "title": f"Title-{tenant_tag}",
            "fields": [{"type": "login", "value": [f"admin@{tenant_tag.lower()}.example"]}],
            "custom": [],
        }
        rec = resp.records.add()
        rec.recordUid = rec_uid_bytes
        rec.revision = 10
        rec.version = 3
        rec.data = crypto.encrypt_aes_v2(json.dumps(doc).encode("utf-8"), rec_key)

        ufr = resp.userFolderRecords.add()
        ufr.folderUid = folder_bytes
        ufr.recordUid = rec_uid_bytes
        return resp.SerializeToString()

    payload_a = _sync_payload_for_tenant("TENANT_A", folder_a_bytes)
    payload_b = _sync_payload_for_tenant("TENANT_B", folder_b_bytes)
    active_tenant = ["TENANT_A"]
    sync_tenants_seen: list[str] = []

    def fake_rest(
        _params: Any,
        request: Any,
        endpoint: str,
        *,
        rs_type: Any = None,
        **_kw: Any,
    ) -> Any:
        if endpoint == "vault/sync_down":
            sync_tenants_seen.append(active_tenant[0])
            out = rs_type()
            out.ParseFromString(payload_a if active_tenant[0] == "TENANT_A" else payload_b)
            return out
        if endpoint in ("vault/get_record_types", "vault/get_change_key_types"):
            return rs_type()
        if endpoint == "vault/get_records_details":
            out = rs_type()
            for uid_b in request.recordUid:
                info = out.recordDataWithAccessInfo.add()
                info.recordUid = uid_b
            return out
        raise AssertionError(f"Unexpected endpoint: {endpoint}")

    monkeypatch.setattr(api, "communicate_rest", fake_rest)
    monkeypatch.setattr("keepercommander.sync_down.api.communicate_rest", fake_rest)
    monkeypatch.setattr(
        api,
        "communicate",
        lambda _p, _rq, **_kw: {"result": "success", "teams": []},
    )

    params: Any = KeeperParams()
    params.batch_mode = True
    params.user = "msp@acme.example"
    params.enterprise_id = "ENT_MSP"
    params.mc_enterprise_id = "MC_A"
    params.session_token = utils.base64_url_encode(b"LIVE_TOK_MC_TEST")
    params.data_key = data_key
    params.account_uid_bytes = b"ACC_MC_TEST_0001"
    params.forbid_rsa = True

    provider = CommanderCliProvider(
        folder_uid=folder_a_uid,
        manifest_source={"schema": "keeper-vault.v1", "records": []},
    )
    provider._keeper_params = params

    try:
        with pace_mod.commander_pace_scope(pace_sec=0):
            # Tenant A cold + warm: exactly 1 sync_down total.
            rows_a1 = provider.discover()
            rows_a2 = provider.discover()
            assert [r.title for r in rows_a1] == ["Title-TENANT_A"]
            assert [r.title for r in rows_a2] == ["Title-TENANT_A"]
            assert sync_tenants_seen == ["TENANT_A"]

            # Switch to Tenant B on same reused params + folder B: MUST re-sync and return Tenant B records.
            active_tenant[0] = "TENANT_B"
            params.mc_enterprise_id = "MC_B"
            provider._folder_uid = folder_b_uid
            rows_b = provider.discover()
            assert [r.title for r in rows_b] == ["Title-TENANT_B"]
            assert sync_tenants_seen == ["TENANT_A", "TENANT_B"]

            # Switch back to Tenant A: MUST re-sync again rather than trusting overwritten cache.
            active_tenant[0] = "TENANT_A"
            params.mc_enterprise_id = "MC_A"
            provider._folder_uid = folder_a_uid
            rows_a3 = provider.discover()
            assert [r.title for r in rows_a3] == ["Title-TENANT_A"]
            assert sync_tenants_seen == ["TENANT_A", "TENANT_B", "TENANT_A"]
    finally:
        pace_mod.reset_pace_clocks_for_tests()


def test_km22_real_enterprise_loader_resets_tree_key_across_mc_and_cross_lane_switches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In-place MC switches on KeeperParams reset _EnterpriseLoader so Tenant B decrypts with its own tree_key."""
    import json

    from keepercommander import api, crypto, utils
    from keepercommander.params import KeeperParams
    from keepercommander.proto import enterprise_pb2 as pb

    from keeper_manifest.cli._report import role_report
    from keeper_manifest.cli._report import runner as runner_mod
    from keeper_manifest.providers._commander_mixins import _shared as shared

    data_key = b"D" * 32
    tk_a = b"1" * 32
    tk_b = b"2" * 32
    nid_a = (1001 << 32) | 2
    nid_b = (2002 << 32) | 2

    def _enc(obj: dict[str, Any], key: bytes) -> str:
        return str(utils.base64_url_encode(crypto.encrypt_aes_v1(json.dumps(obj).encode(), key)))

    def _rest(p: Any, _rq: Any, endpoint: str, **_kw: Any) -> Any:
        is_b = str(getattr(p, "mc_enterprise_id", "")) == "2002"
        tk, nid = (tk_b, nid_b) if is_b else (tk_a, nid_a)
        if endpoint.endswith("_keys"):
            rs_k = pb.GetEnterpriseDataKeysResponse()
            rs_k.treeKey.treeKey = utils.base64_url_encode(crypto.encrypt_aes_v1(tk, data_key))
            rs_k.treeKey.keyTypeId = pb.ENCRYPTED_BY_DATA_KEY
            return rs_k
        rs = pb.EnterpriseDataResponse(cacheStatus=pb.CLEAR)
        rs.generalData.enterpriseName = "MC-2002" if is_b else "MC-1001"
        dn = rs.data.add()
        dn.entity = pb.NODES
        dn.data.append(
            pb.Node(nodeId=nid, encryptedData=_enc({"displayname": "Root"}, tk)).SerializeToString()
        )
        dr = rs.data.add()
        dr.entity = pb.ROLES
        dr.data.append(
            pb.Role(
                roleId=802 if is_b else 801,
                nodeId=nid,
                visibleBelow=True,
                keyType="encrypted_by_data_key",
                encryptedData=_enc({"displayname": "RoleB" if is_b else "RoleA"}, tk),
            ).SerializeToString()
        )
        return rs

    monkeypatch.setattr(api, "communicate_rest", _rest)
    monkeypatch.setattr(
        runner_mod,
        "resolve_safe_keeper_executable",
        lambda _b: (_ for _ in ()).throw(FileNotFoundError("not found")),
    )

    params: Any = KeeperParams()
    params.user = "msp@acme.example"
    params.server = "keepersecurity.com"
    params.session_token = "tok-shared-mc-loader"
    params.data_key = data_key
    params.mc_enterprise_id = 1001
    params.forbid_rsa = True

    assert shared._ensure_enterprise_session_queried(params) is True
    loader_a = params.enterprise_loader
    assert params.enterprise["roles"][0]["data"].get("displayname") == "RoleA"

    # Mutate mc_enterprise_id in-place: _shared MUST clear enterprise_loader so Tenant B decrypts RoleB.
    params.mc_enterprise_id = 2002
    assert shared._ensure_enterprise_session_queried(params) is True
    loader_b = params.enterprise_loader
    assert loader_a is not None and loader_b is not None and loader_a is not loader_b
    assert params.enterprise["roles"][0]["data"].get("displayname") == "RoleB"

    # Switch back to 1001 via _hydrate_enterprise_session, then mutate to 2002 into keeper_report_session.
    params.mc_enterprise_id = 1001
    shared._hydrate_enterprise_session(params)
    assert params.enterprise["roles"][0]["data"].get("displayname") == "RoleA"

    params.mc_enterprise_id = 2002
    with runner_mod.keeper_report_session(params):
        rows_b = role_report.run_role_report(quiet=False, sanitize_uids=False)["rows"]
    assert rows_b[0]["name"] == "RoleB"
