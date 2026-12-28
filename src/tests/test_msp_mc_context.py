"""Tests for ``_MspMixin._with_mc_context`` - Commander session-context switcher.

Mirrors ``Commander/keepercommander/commands/msp.py``'s switching pattern:
- ``SwitchToMcCommand.execute(msp_params, mc=<id_or_name>)`` populates module
  globals ``current_mc_id`` and ``mc_params_dict`` on
  ``keepercommander.commands.msp``. ``mc_params_dict[current_mc_id]`` is the
  MC-scoped ``KeeperParams`` and is what should reach ``fn``.
- ``SwitchToMspCommand.execute(msp_params)`` clears ``current_mc_id``.

The helper must wrap that lifecycle as a context manager-like callable so
``apply_enterprise_plan`` can run inside a managed-company tenant safely
(restore on success and on exception).
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


@pytest.fixture(autouse=True)
def clean_msp_globals() -> None:
    try:
        import keepercommander.commands.msp as _msp_mod

        _msp_mod.current_mc_id = None
        if hasattr(_msp_mod, "mc_params_dict") and isinstance(_msp_mod.mc_params_dict, dict):
            _msp_mod.mc_params_dict.clear()
    except (ImportError, AttributeError):
        pass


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


def test_failed_mc_switch_does_not_restore_or_invalidate_healthy_parent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    class FailedSwitch:
        def execute(self, params, **kwargs):
            raise RuntimeError("switch failed before entering MC")

    class Restore:
        def execute(self, params, **kwargs):
            calls.append("restore")
            raise RuntimeError("Already MSP")

    _install_msp_module(monkeypatch, switch_to_mc=FailedSwitch, switch_to_msp=Restore)
    provider = _provider(monkeypatch, object())
    provider._invalidate_keeper_params = lambda: calls.append("invalidate")
    with pytest.raises(CapabilityError, match="switch failed") as exc_info:
        provider._with_mc_context("customer", lambda params: pytest.fail("not entered"))
    assert isinstance(exc_info.value.__cause__, RuntimeError)
    assert calls == []


def test_with_mc_context_switches_and_restores(monkeypatch: pytest.MonkeyPatch) -> None:
    """Happy path - switch in, fn, switch back."""
    saved_msp_params = object()
    mc_params_obj = object()
    calls: list[tuple[str, dict[str, Any]]] = []

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append(("switch_to_mc", {"params": params, **kwargs}))
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = 4321
            _mod.mc_params_dict[4321] = mc_params_obj
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            import traceback

            traceback.print_stack()
            calls.append(("switch_to_msp", {"params": params, **kwargs}))
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = None

    _install_msp_module(monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp)
    provider = _provider(monkeypatch, saved_msp_params)

    received: list[object] = []

    def fn(mc_params: object) -> str:
        received.append(mc_params)
        return "ok"

    result = provider._with_mc_context("acme-corp", fn)

    assert result == "ok"
    assert received == [mc_params_obj]
    assert [c[0] for c in calls] == ["switch_to_mc", "switch_to_msp"]
    assert calls[0][1]["mc"] == "acme-corp"
    assert calls[0][1]["params"] is saved_msp_params


def test_with_mc_context_restores_on_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    """fn raises - switch-to-msp must still be called from finally."""
    saved_msp_params = object()
    mc_params_obj = object()
    calls: list[str] = []

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append("switch_to_mc")
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = 7777
            _mod.mc_params_dict[7777] = mc_params_obj
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append("switch_to_msp")
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = None

    _install_msp_module(monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp)
    provider = _provider(monkeypatch, saved_msp_params)

    boom = RuntimeError("boom-from-fn")

    def fn(_mc_params: object) -> None:
        raise boom

    with pytest.raises(RuntimeError, match="boom-from-fn"):
        provider._with_mc_context("acme-corp", fn)

    assert calls == ["switch_to_mc", "switch_to_msp"]


def test_with_mc_context_passes_mc_params_to_fn(monkeypatch: pytest.MonkeyPatch) -> None:
    """fn must receive the MC-scoped params, NOT the MSP params."""
    saved_msp_params = object()
    mc_params_obj = object()

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = 99
            _mod.mc_params_dict[99] = mc_params_obj
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = None

    _install_msp_module(monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp)
    provider = _provider(monkeypatch, saved_msp_params)

    captured: list[object] = []

    def fn(mc_params: object) -> None:
        captured.append(mc_params)

    provider._with_mc_context(99, fn)

    assert captured and captured[0] is mc_params_obj
    assert captured[0] is not saved_msp_params


def test_with_mc_context_already_in_mc_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nested switch attempts must raise CapabilityError (Commander rejects them)."""
    saved_msp_params = object()
    mc_params_obj = object()

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = 12345
            _mod.mc_params_dict[12345] = mc_params_obj
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = None

    _install_msp_module(
        monkeypatch,
        switch_to_mc=FakeSwitchToMc,
        switch_to_msp=FakeSwitchToMsp,
    )
    provider = _provider(monkeypatch, saved_msp_params)

    with pytest.raises(CapabilityError) as excinfo:
        provider._with_mc_context(
            "mc1", lambda _p1: provider._with_mc_context("mc2", lambda _p2: None)
        )

    assert "current_mc_id" in str(excinfo.value) or "already switched" in str(excinfo.value).lower()


@pytest.mark.parametrize("sentinel", ["msp", "MSP", "Msp", " msp ", "mSp"])
def test_with_mc_context_msp_sentinel_skips_switch(
    monkeypatch: pytest.MonkeyPatch, sentinel: str
) -> None:
    """``target_mc='msp'`` must short-circuit: no SwitchToMcCommand, fn receives MSP params.

    ``msp-target-admin-bootstrap.v1`` and ``keeper-enterprise.v1`` both document
    the ``msp`` (case-insensitive) sentinel as the way to target the MSP-parent
    enterprise itself instead of any managed company. Before this contract was
    pinned, every call site forwarded the literal ``"msp"`` string to
    ``SwitchToMcCommand``, which raises ``CommandError: Managed Company 'msp'
    not found`` because the parent enterprise is not an MC by definition. Live
    plan against the parent - the entire point of the MSP-parent lab verification tier -
    crashed at discover-time before any CREATE row was generated.

    The contract this test pins: when ``mc`` is the case-insensitive literal
    ``msp`` (after stripping whitespace), ``_with_mc_context`` MUST bypass the
    Commander switch entirely and pass ``self._get_keeper_params()`` straight
    to ``fn``. The switch-back also MUST NOT run, since no switch happened.
    """

    class _NeverCalled:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            raise AssertionError(
                "MSP-parent sentinel must not trigger SwitchToMcCommand/SwitchToMspCommand"
            )

    _install_msp_module(
        monkeypatch,
        switch_to_mc=_NeverCalled,
        switch_to_msp=_NeverCalled,
    )
    saved_msp_params = object()
    provider = _provider(monkeypatch, saved_msp_params)

    received: list[object] = []

    def fn(mc_params: object) -> str:
        received.append(mc_params)
        return "ok-msp-parent"

    result = provider._with_mc_context(sentinel, fn)

    assert result == "ok-msp-parent"
    assert received == [saved_msp_params]


def test_with_mc_context_accepts_integer_mc_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """An integer mc id must be coerced to str before passing to SwitchToMcCommand."""
    seen_kwargs: list[dict[str, Any]] = []

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            seen_kwargs.append(dict(kwargs))
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = 329108
            _mod.mc_params_dict[329108] = object()
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = None

    _install_msp_module(monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp)
    provider = _provider(monkeypatch, object())

    provider._with_mc_context(329108, lambda _p: None)

    assert seen_kwargs and seen_kwargs[0].get("mc") == "329108"


def test_invalidate_keeper_params_clears_msp_globals_and_pam_config_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    msp_mod = _install_msp_module(monkeypatch, seed_mc_id=999, seed_mc_params={"scoped": True})
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._pam_config_rows_cache = {"mc=999|target=acme|ctx=": [{"config_uid": "CFG1"}]}

    provider._invalidate_keeper_params()

    assert msp_mod.current_mc_id is None
    assert msp_mod.mc_params_dict == {}
    assert provider._pam_config_rows_cache == {}


def test_with_mc_context_prefers_mc_enterprise_name(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    seen_aliases: list[str] = []

    class FakeSwitchToMc:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = 777
            _mod.mc_params_dict[777] = {"mc": 777}
            _mod.msp_params = params

    class FakeSwitchToMsp:
        def execute(self, params: object, **kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = None

    msp_mod = _install_msp_module(
        monkeypatch, switch_to_mc=FakeSwitchToMc, switch_to_msp=FakeSwitchToMsp
    )
    msp_params = types.SimpleNamespace(
        enterprise={
            "managed_companies": [
                {"mc_enterprise_id": 777, "mc_enterprise_name": "Acme Corp", "name": "Legacy"}
            ]
        },
        server="keepersecurity.com",
    )
    provider = _provider(monkeypatch, msp_params)
    provider._manifest_source = {"target_mc": "Acme Corp"}

    def _run_cmd(args: list[str]) -> str:
        seen_aliases.append(str(msp_mod.current_mc_id))
        return json.dumps({"configurations": [{"uid": f"CFG-{msp_mod.current_mc_id}"}]})

    monkeypatch.setattr(provider, "_run_cmd", _run_cmd)

    def _inside(_mc_params: object) -> list[dict[str, str]]:
        return provider._pam_config_rows()

    rows_777 = provider._with_mc_context("acme corp", _inside)
    assert rows_777[0]["config_uid"] == "CFG-777"
    # Different MC context must miss cache
    msp_mod.current_mc_id = 888
    rows_888 = provider._pam_config_rows()
    assert rows_888[0]["config_uid"] == "CFG-888"
    assert seen_aliases == ["777", "888"]


def test_c311_two_parent_sessions_never_reuse_cached_mc_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two parent sessions targeting the same MC ID must each re-login and never share mc_params."""
    import keepercommander.api as kc_api
    import keepercommander.commands.msp as kc_msp

    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)

    parent_a = types.SimpleNamespace(
        user="admin-a@example.com",
        session_token="session-token-a",
        server="keepersecurity.com",
        enterprise_id=1000,
        enterprise={
            "managed_companies": [{"mc_enterprise_id": 101, "mc_enterprise_name": "SharedMC"}]
        },
    )
    parent_b = types.SimpleNamespace(
        user="admin-b@example.com",
        session_token="session-token-b",
        server="keepersecurity.com",
        enterprise_id=2000,
        enterprise={
            "managed_companies": [{"mc_enterprise_id": 101, "mc_enterprise_name": "SharedMC"}]
        },
    )
    mc_a = types.SimpleNamespace(
        user="admin-a@example.com",
        session_token="mc-session-from-a",
        server="keepersecurity.com",
        enterprise_id=101,
    )
    mc_b = types.SimpleNamespace(
        user="admin-b@example.com",
        session_token="mc-session-from-b",
        server="keepersecurity.com",
        enterprise_id=101,
    )

    login_calls: list[tuple[object, int]] = []

    def fake_login_mc(params: object, mc_id: int) -> object:
        login_calls.append((params, mc_id))
        if params is parent_a:
            return mc_a
        if params is parent_b:
            return mc_b
        raise AssertionError(f"unexpected parent params: {params!r}")

    monkeypatch.setattr(kc_api, "login_and_get_mc_params_login_v3", fake_login_mc)
    monkeypatch.setattr(kc_api, "query_enterprise", lambda _params: None)
    kc_msp.current_mc_id = None
    kc_msp.mc_params_dict.clear()
    kc_msp.msp_params = None

    provider_a = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(provider_a, "_get_keeper_params", lambda: parent_a)
    provider_b = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(provider_b, "_get_keeper_params", lambda: parent_b)

    seen_a: list[object] = []
    seen_b: list[object] = []
    provider_a._with_mc_context(101, seen_a.append)
    assert kc_msp.current_mc_id is None
    assert kc_msp.mc_params_dict == {}

    # Even if mc_params_dict is externally poisoned with A's credentials before B runs,
    # B must still clear the stale entry and authenticate fresh for B.
    kc_msp.mc_params_dict[101] = mc_a
    provider_b._with_mc_context(101, seen_b.append)

    assert login_calls == [(parent_a, 101), (parent_b, 101)]
    assert seen_a == [mc_a]
    assert seen_b == [mc_b]
    assert seen_b[0] is not mc_a
    assert kc_msp.current_mc_id is None
    assert kc_msp.mc_params_dict == {}
    assert kc_msp.msp_params is None


def test_c311_refuses_mismatched_active_mc_id_and_unbound_preexisting_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fail closed on target MC mismatch, mc_params mismatch, or unbound pre-existing cache."""

    class Restore:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = None

    class NeverSwitch:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            raise AssertionError("must not call SwitchToMcCommand on unbound pre-existing context")

    # (a) Active current_mc_id left set outside with_mc_context must never be reused.
    _install_msp_module(
        monkeypatch,
        switch_to_mc=NeverSwitch,
        switch_to_msp=Restore,
        seed_mc_id=101,
        seed_mc_params=types.SimpleNamespace(),
    )
    provider = _provider(
        monkeypatch,
        types.SimpleNamespace(
            user="admin-b@example.com",
            session_token="tok-b",
            enterprise={"managed_companies": [{"mc_enterprise_id": 101}]},
        ),
    )
    with pytest.raises(CapabilityError, match="not bound to the current parent session"):
        provider._with_mc_context(101, lambda _p: pytest.fail("must not reuse unbound context"))

    # (b) SwitchToMcCommand landing on a different current_mc_id than resolved target fails closed.
    class WrongIdSwitch:
        def execute(self, params: object, **_kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = 999
            _mod.mc_params_dict[999] = types.SimpleNamespace(enterprise_id=999)
            _mod.msp_params = params

    _install_msp_module(monkeypatch, switch_to_mc=WrongIdSwitch, switch_to_msp=Restore)
    with pytest.raises(CapabilityError, match="unexpected current_mc_id"):
        provider._with_mc_context(101, lambda _p: pytest.fail("must not run on wrong MC ID"))

    # (c) mc_params exposing a mismatched enterprise_id fails closed before callback.
    class MismatchedMcParamsSwitch:
        def execute(self, params: object, **_kwargs: Any) -> None:
            import keepercommander.commands.msp as _mod  # noqa: PLC0415

            _mod.current_mc_id = 101
            _mod.mc_params_dict[101] = types.SimpleNamespace(enterprise_id=999)
            _mod.msp_params = params

    _install_msp_module(monkeypatch, switch_to_mc=MismatchedMcParamsSwitch, switch_to_msp=Restore)
    with pytest.raises(CapabilityError, match="enterprise_id"):
        provider._with_mc_context(101, lambda _p: pytest.fail("must not run on mismatched params"))
