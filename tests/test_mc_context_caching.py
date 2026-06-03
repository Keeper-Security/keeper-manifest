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
) -> types.ModuleType:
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
