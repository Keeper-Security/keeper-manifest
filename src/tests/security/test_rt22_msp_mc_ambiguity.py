"""Regression tests for RT-22: MSP with_mc_context cross-tenant disambiguation."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_handlers import msp as msp_handler_mod
from keeper_manifest.providers._commander_handlers.msp import MspHandler


def _install_fake_msp_mod(
    monkeypatch: pytest.MonkeyPatch,
    *,
    current_mc_id: int | None = None,
    mc_params_dict: dict[int, Any] | None = None,
    switch_calls: list[Any] | None = None,
) -> types.ModuleType:
    kc = types.ModuleType("keepercommander")
    cmds = types.ModuleType("keepercommander.commands")
    mod = types.ModuleType("keepercommander.commands.msp")
    kc.__path__ = []  # type: ignore[attr-defined]
    cmds.__path__ = []  # type: ignore[attr-defined]
    kc.commands = cmds  # type: ignore[attr-defined]
    cmds.msp = mod  # type: ignore[attr-defined]
    mod.current_mc_id = current_mc_id  # type: ignore[attr-defined]
    mod.mc_params_dict = dict(mc_params_dict or {})  # type: ignore[attr-defined]

    class _SwitchToMc:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            if switch_calls is not None:
                switch_calls.append(kwargs.get("mc"))
            target = int(kwargs["mc"]) if str(kwargs["mc"]).isdigit() else 999
            mod.current_mc_id = target  # type: ignore[attr-defined]
            mod.mc_params_dict[target] = f"MC_{target}"  # type: ignore[attr-defined]

    class _SwitchToMsp:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            mod.current_mc_id = None  # type: ignore[attr-defined]

    mod.SwitchToMcCommand = _SwitchToMc  # type: ignore[attr-defined]
    mod.SwitchToMspCommand = _SwitchToMsp  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", kc)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.msp", mod)
    return mod


def _handler(managed_companies: list[dict[str, Any]]) -> MspHandler:
    params = types.SimpleNamespace(enterprise={"managed_companies": managed_companies})
    return MspHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: managed_companies,
        invalidate_keeper_params=lambda: None,
    )


def _companies() -> list[dict[str, Any]]:
    return [
        {"mc_enterprise_id": 101, "mc_enterprise_name": "Acme"},
        {"mc_enterprise_id": 102, "mc_enterprise_name": "acme"},
        {"mc_enterprise_id": 303, "mc_enterprise_name": "404"},
        {"mc_enterprise_id": 404, "mc_enterprise_name": "TenantB"},
        {"mc_enterprise_id": 505, "mc_enterprise_name": "MSP"},
        {"mc_enterprise_id": 606, "mc_enterprise_name": "UniqueCo"},
    ]


def test_rt22_case_a_duplicate_name_refused_and_does_not_reuse_active(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_msp_mod(
        monkeypatch,
        current_mc_id=101,
        mc_params_dict={101: "MC_101_TENANT_A"},
    )
    monkeypatch.setattr(msp_handler_mod._MSP_THREAD_LOCAL, "in_mc_context", True, raising=False)
    monkeypatch.setattr(
        msp_handler_mod._MSP_THREAD_LOCAL,
        "active_mc_aliases",
        {"101", "acme"},
        raising=False,
    )
    handler = _handler(_companies())
    with pytest.raises(CapabilityError, match="ambiguous managed company name"):
        handler.with_mc_context("acme", lambda p: p)


def test_rt22_case_b_numeric_id_beats_name_collision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    switch_calls: list[Any] = []
    _install_fake_msp_mod(
        monkeypatch,
        current_mc_id=303,
        mc_params_dict={303: "MC_303_NAMED_404"},
        switch_calls=switch_calls,
    )
    monkeypatch.setattr(msp_handler_mod._MSP_THREAD_LOCAL, "in_mc_context", True, raising=False)
    monkeypatch.setattr(
        msp_handler_mod._MSP_THREAD_LOCAL,
        "active_mc_aliases",
        {"303", "404"},
        raising=False,
    )
    handler = _handler(_companies())
    # Active is 303 (named "404"), asking for numeric 404 must NOT reuse MC 303.
    with pytest.raises(CapabilityError, match="already switched to managed company"):
        handler.with_mc_context(404, lambda p: p)

    # Fresh switch to quoted numeric string "404" must fail closed as ambiguous (MC 303 named "404" vs ID 404).
    monkeypatch.setattr(msp_handler_mod._MSP_THREAD_LOCAL, "in_mc_context", False, raising=False)
    _install_fake_msp_mod(monkeypatch, current_mc_id=None, switch_calls=switch_calls)
    with pytest.raises(CapabilityError, match="ambiguous managed company target"):
        handler.with_mc_context("404", lambda p: p)
    assert switch_calls == []

    # Fresh switch to integer 404 must pass explicit ID "404", never name.
    out = handler.with_mc_context(404, lambda p: p)
    assert out == "MC_404"
    assert switch_calls == ["404"]


def test_rt22_case_c_msp_sentinel_refused_when_mc_named_msp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_msp_mod(monkeypatch)
    handler = _handler(_companies())
    with pytest.raises(CapabilityError, match="MSP parent sentinel"):
        handler.with_mc_context("MSP", lambda p: "MSP_PARENT")

    # Uncached params.enterprise=None must hydrate live managed companies before short-circuiting.
    cold_params = types.SimpleNamespace(enterprise=None)
    cold_handler = MspHandler(
        get_keeper_params=lambda: cold_params,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: _companies(),
        invalidate_keeper_params=lambda: None,
    )
    with pytest.raises(CapabilityError, match="MSP parent sentinel"):
        cold_handler.with_mc_context("msp", lambda p: "MSP_PARENT")


def test_rt22_unicode_digit_does_not_bypass_alias_safety(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    switch_calls: list[Any] = []
    _install_fake_msp_mod(monkeypatch, current_mc_id=None, switch_calls=switch_calls)
    monkeypatch.setattr(msp_handler_mod._MSP_THREAD_LOCAL, "in_mc_context", False, raising=False)
    handler = _handler([{"mc_enterprise_id": 2, "mc_enterprise_name": "²"}])
    # "²" is NOT an ASCII integer ID; must resolve strictly by name, never numeric ID 2.
    assert handler.with_mc_context("²", lambda p: p) == "MC_2"
    assert switch_calls == ["2"]


def test_rt22_normal_use_unique_name_numeric_id_and_unambiguous_msp_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    switch_calls: list[Any] = []
    _install_fake_msp_mod(monkeypatch, switch_calls=switch_calls)
    monkeypatch.setattr(msp_handler_mod._MSP_THREAD_LOCAL, "in_mc_context", False, raising=False)
    without_msp_mc = [c for c in _companies() if c["mc_enterprise_id"] != 505]
    handler = _handler(without_msp_mc)

    assert handler.with_mc_context("msp", lambda p: "PARENT" if p.enterprise else "") == "PARENT"
    cold_ok_params = types.SimpleNamespace(enterprise=None)
    cold_ok_handler = MspHandler(
        get_keeper_params=lambda: cold_ok_params,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: without_msp_mc,
        invalidate_keeper_params=lambda: None,
    )
    assert cold_ok_handler.with_mc_context("msp", lambda p: "COLD_PARENT") == "COLD_PARENT"
    assert handler.with_mc_context("UniqueCo", lambda p: p) == "MC_606"
    assert handler.with_mc_context(102, lambda p: p) == "MC_102"
    assert switch_calls == ["606", "102"]


def test_rt22_cold_session_hydrates_before_ambiguity_and_rechecks_on_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    switch_calls: list[Any] = []
    _install_fake_msp_mod(monkeypatch, current_mc_id=None, switch_calls=switch_calls)
    monkeypatch.setattr(msp_handler_mod._MSP_THREAD_LOCAL, "in_mc_context", False, raising=False)

    fake_api = types.ModuleType("keepercommander.api")

    def _hydrate(params: Any) -> None:
        params.enterprise = {"managed_companies": _companies()}

    fake_api.query_enterprise = _hydrate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    monkeypatch.setattr(sys.modules["keepercommander"], "api", fake_api, raising=False)

    # (a) Cold enterprise=None + duplicate name "Acme"/"acme" -> CapabilityError, zero switch calls.
    cold_dup = types.SimpleNamespace(enterprise=None)
    cold_dup_handler = MspHandler(
        get_keeper_params=lambda: cold_dup,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: _companies(),
        invalidate_keeper_params=lambda: None,
    )
    with pytest.raises(CapabilityError, match="ambiguous managed company name"):
        cold_dup_handler.with_mc_context("Acme", lambda p: p)
    assert switch_calls == []

    # (b) Cold enterprise=None + quoted "404" collision -> CapabilityError, zero switch calls.
    cold_num = types.SimpleNamespace(enterprise=None)
    cold_num_handler = MspHandler(
        get_keeper_params=lambda: cold_num,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: _companies(),
        invalidate_keeper_params=lambda: None,
    )
    with pytest.raises(CapabilityError, match="ambiguous managed company target"):
        cold_num_handler.with_mc_context("404", lambda p: p)
    assert switch_calls == []

    # (c) Dict lacking "managed_companies" key hydrates and detects collision (both "msp" and name).
    partial_dict = types.SimpleNamespace(enterprise={"enterprise_id": 1})
    partial_handler = MspHandler(
        get_keeper_params=lambda: partial_dict,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: _companies(),
        invalidate_keeper_params=lambda: None,
    )
    with pytest.raises(CapabilityError, match="MSP parent sentinel"):
        partial_handler.with_mc_context("msp", lambda p: p)
    partial_dict.enterprise = {"enterprise_id": 1}
    with pytest.raises(CapabilityError, match="ambiguous managed company name"):
        partial_handler.with_mc_context("Acme", lambda p: p)
    assert switch_calls == []

    # (d) Post-refresh retry re-resolves and refuses duplicate name introduced on refresh.
    retry_state = {"calls": 0}
    msp_mod = sys.modules["keepercommander.commands.msp"]

    class _RefreshFailOnce:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            retry_state["calls"] += 1
            if retry_state["calls"] == 1:
                raise RuntimeError("session_token_expired")
            switch_calls.append(kwargs.get("mc"))
            msp_mod.current_mc_id = 101  # type: ignore[attr-defined]
            msp_mod.mc_params_dict[101] = "MC_101"  # type: ignore[attr-defined]

    msp_mod.SwitchToMcCommand = _RefreshFailOnce  # type: ignore[attr-defined]
    retry_params = types.SimpleNamespace(
        enterprise={"managed_companies": [{"mc_enterprise_id": 101, "mc_enterprise_name": "Acme"}]}
    )
    retry_handler = MspHandler(
        get_keeper_params=lambda: retry_params,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: _companies(),
        invalidate_keeper_params=lambda: setattr(retry_params, "enterprise", None),
    )
    with pytest.raises(CapabilityError, match="ambiguous managed company name"):
        retry_handler.with_mc_context("Acme", lambda p: p)
    assert switch_calls == []


def test_rt22_nested_stale_cache_refuses_name_alias_and_allows_verified_or_int(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_msp_mod(monkeypatch, current_mc_id=None)
    monkeypatch.setattr(msp_handler_mod._MSP_THREAD_LOCAL, "in_mc_context", False, raising=False)
    monkeypatch.setattr(
        msp_handler_mod._MSP_THREAD_LOCAL, "active_mc_aliases", set(), raising=False
    )

    # (a) Enter 101 with dup Acme/acme cache, clear enterprise=None inside callback,
    #     then call with_mc_context("Acme", ...) -> must fail closed (CapabilityError).
    params_a = types.SimpleNamespace(
        enterprise={
            "managed_companies": [
                {"mc_enterprise_id": 101, "mc_enterprise_name": "Acme"},
                {"mc_enterprise_id": 102, "mc_enterprise_name": "acme"},
            ]
        }
    )
    handler_a = MspHandler(
        get_keeper_params=lambda: params_a,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: [],
        invalidate_keeper_params=lambda: None,
    )

    def _stale_nested_name(outer: Any) -> Any:
        params_a.enterprise = None
        return handler_a.with_mc_context("Acme", lambda inner: (outer, inner))

    with pytest.raises(CapabilityError, match="nested switch-to-mc|already switched"):
        handler_a.with_mc_context(101, _stale_nested_name)

    # (b) Enter 101 with valid parent cache where UniqueCo uniquely resolves to 101 -> succeeds.
    params_b = types.SimpleNamespace(
        enterprise={
            "managed_companies": [
                {"mc_enterprise_id": 101, "mc_enterprise_name": "UniqueCo"},
            ]
        }
    )
    handler_b = MspHandler(
        get_keeper_params=lambda: params_b,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: [],
        invalidate_keeper_params=lambda: None,
    )
    nested_b = handler_b.with_mc_context(
        101, lambda outer: handler_b.with_mc_context("UniqueCo", lambda inner: (outer, inner))
    )
    assert nested_b == ("MC_101", "MC_101")

    # (c) Enter 101 with valid parent cache containing dup Acme/acme -> re-enter "Acme" raises.
    params_c = types.SimpleNamespace(
        enterprise={
            "managed_companies": [
                {"mc_enterprise_id": 101, "mc_enterprise_name": "Acme"},
                {"mc_enterprise_id": 102, "mc_enterprise_name": "acme"},
            ]
        }
    )
    handler_c = MspHandler(
        get_keeper_params=lambda: params_c,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: [],
        invalidate_keeper_params=lambda: None,
    )
    with pytest.raises(CapabilityError, match="ambiguous managed company name"):
        handler_c.with_mc_context(
            101, lambda _outer: handler_c.with_mc_context("Acme", lambda inner: inner)
        )

    # (d) Enter 101, clear enterprise=None, re-enter exact matching int 101 -> succeeds.
    params_d = types.SimpleNamespace(
        enterprise={
            "managed_companies": [
                {"mc_enterprise_id": 101, "mc_enterprise_name": "Acme"},
                {"mc_enterprise_id": 102, "mc_enterprise_name": "acme"},
            ]
        }
    )
    handler_d = MspHandler(
        get_keeper_params=lambda: params_d,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: [],
        invalidate_keeper_params=lambda: None,
    )

    def _stale_nested_int(outer: Any) -> Any:
        params_d.enterprise = None
        return handler_d.with_mc_context(101, lambda inner: (outer, inner))

    assert handler_d.with_mc_context(101, _stale_nested_int) == ("MC_101", "MC_101")

    # (e) Enter 101, clear enterprise=None, re-enter quoted numeric string "101" -> fails closed.
    params_e = types.SimpleNamespace(
        enterprise={
            "managed_companies": [
                {"mc_enterprise_id": 101, "mc_enterprise_name": "Acme"},
                {"mc_enterprise_id": 202, "mc_enterprise_name": "101"},
            ]
        }
    )
    handler_e = MspHandler(
        get_keeper_params=lambda: params_e,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: [],
        invalidate_keeper_params=lambda: None,
    )

    def _stale_nested_str_id(outer: Any) -> Any:
        params_e.enterprise = None
        return handler_e.with_mc_context("101", lambda inner: (outer, inner))

    with pytest.raises(CapabilityError, match="nested switch-to-mc|already switched"):
        handler_e.with_mc_context(101, _stale_nested_str_id)
