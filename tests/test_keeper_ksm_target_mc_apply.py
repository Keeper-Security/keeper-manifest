"""Y₁.3 TDD: _with_mc_context is called when manifest.target_mc is set.

Tests verify that apply_ksm_plan:
1. Calls self._with_mc_context(target_mc, fn) when manifest.target_mc is set.
2. Uses self._get_keeper_params() (not MC context) when manifest.target_mc is None.
3. Skips the MSP-parent duplicate check when target_mc is set.
4. Raises CapabilityError (not _with_mc_context) on dry_run.
5. Returns correct ApplyOutcome on success.
"""
from __future__ import annotations

import sys
import types
from collections.abc import Callable
from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_mixins.ksm import _KsmMixin


class _FakeMcParams:
    """MC-scoped params stand-in."""
    sync_calls: int = 0
    enterprise: dict = {}


class _FakeMspParams:
    """MSP-parent params stand-in."""
    sync_calls: int = 0
    enterprise: dict = {}


class _Provider(_KsmMixin):
    """Test stand-in for _KsmMixin; replaces cross-mixin dependencies with stubs."""

    def __init__(self, mc_params: Any | None = None) -> None:
        self._mc_params = mc_params or _FakeMcParams()
        self._msp_params = _FakeMspParams()
        self._ksm_app_rows_cache: list[dict[str, str]] | None = None
        self.mc_context_calls: list[str | int] = []
        self.get_params_calls: int = 0
        self.run_cmd_calls: list[list[str]] = []

    def _get_keeper_params(self) -> Any:
        self.get_params_calls += 1
        return self._msp_params

    def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any:
        return fn()

    def _with_mc_context(self, mc: str | int, fn: Callable[[Any], Any]) -> Any:
        """Record the mc arg and call fn directly with MC params (no real switch)."""
        self.mc_context_calls.append(mc)
        return fn(self._mc_params)

    def _run_cmd(self, args: list[str]) -> str:
        self.run_cmd_calls.append(args)
        if args == ["secrets-manager", "app", "list", "--format", "json"]:
            return '{"applications": []}'
        return ""

    def _write_marker(self, uid: str, marker: Any) -> None:
        pass

    def _vault_record_ref_for_uid(self, uid: str) -> Any:
        return None


def _make_ksm_command(fake_app_uid: str = "APP-UID-123") -> type:
    """Create a fake KSMCommand class that records add_new_v5_app calls."""

    class FakeKsmCommand:
        add_calls: list[dict[str, Any]] = []

        @classmethod
        def reset(cls) -> None:
            cls.add_calls = []

        @classmethod
        def add_new_v5_app(cls, params: Any, name: str) -> dict[str, Any]:
            cls.add_calls.append({"params_id": id(params), "name": name})
            return {"app_uid": fake_app_uid, "uid": fake_app_uid}

    return FakeKsmCommand


def _install_fake_ksm(monkeypatch: Any, ksm_command: type) -> None:
    """Install a fake keepercommander.commands.ksm module."""
    keepercommander_mod = types.ModuleType("keepercommander")
    api_mod = types.ModuleType("keepercommander.api")
    commands_mod = types.ModuleType("keepercommander.commands")
    ksm_mod = types.ModuleType("keepercommander.commands.ksm")
    setattr(keepercommander_mod, "__path__", [])
    setattr(commands_mod, "__path__", [])
    api_mod.sync_down = lambda params: None
    setattr(keepercommander_mod, "api", api_mod)
    setattr(keepercommander_mod, "commands", commands_mod)
    setattr(commands_mod, "ksm", ksm_mod)
    ksm_mod.KSMCommand = ksm_command
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", ksm_mod)


def _ensure_version(monkeypatch: Any) -> None:
    """Stub Commander version check to always pass."""
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)


def _ksm_app_create_change(name: str = "My KSM App") -> Change:
    uid_ref = f"keeper-ksm:apps:{name.lower().replace(' ', '-')}"
    return Change(
        uid_ref=uid_ref,
        resource_type="ksm_app",
        kind=ChangeKind.CREATE,
        title=name,
        after={"name": name, "uid_ref": uid_ref, "scopes": [], "allowed_ips": []},
    )


def _manifest(target_mc: str | int | None = None) -> KsmManifestV1:
    return KsmManifestV1.model_validate({
        "schema": KSM_FAMILY,
        **({"target_mc": target_mc} if target_mc is not None else {}),
    })


# -----------------------------------------------------------------------
# Tests: target_mc triggers _with_mc_context
# -----------------------------------------------------------------------


def test_apply_ksm_with_target_mc_integer_calls_mc_context(monkeypatch: Any) -> None:
    """When manifest.target_mc is an integer, _with_mc_context is called with that value."""
    FakeKsmCommand = _make_ksm_command()
    FakeKsmCommand.reset()
    _install_fake_ksm(monkeypatch, FakeKsmCommand)
    _ensure_version(monkeypatch)

    provider = _Provider()
    change = _ksm_app_create_change("MC Scoped App")
    plan = Plan("ksm-test", [change], [])
    manifest = _manifest(target_mc=329108)

    outcomes = provider.apply_ksm_plan(plan, manifest=manifest)

    assert provider.mc_context_calls == [329108]
    assert provider.get_params_calls == 0  # MSP params NOT used directly
    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == "APP-UID-123"


def test_apply_ksm_with_target_mc_string_calls_mc_context(monkeypatch: Any) -> None:
    """When manifest.target_mc is a string, _with_mc_context is called with that string."""
    FakeKsmCommand = _make_ksm_command()
    FakeKsmCommand.reset()
    _install_fake_ksm(monkeypatch, FakeKsmCommand)
    _ensure_version(monkeypatch)

    provider = _Provider()
    change = _ksm_app_create_change("String MC App")
    plan = Plan("ksm-test", [change], [])
    manifest = _manifest(target_mc="acme-corp")

    outcomes = provider.apply_ksm_plan(plan, manifest=manifest)

    assert provider.mc_context_calls == ["acme-corp"]
    assert provider.get_params_calls == 0


def test_apply_ksm_without_target_mc_uses_msp_params(monkeypatch: Any) -> None:
    """When manifest has no target_mc (None), MSP params are used directly."""
    FakeKsmCommand = _make_ksm_command()
    FakeKsmCommand.reset()
    _install_fake_ksm(monkeypatch, FakeKsmCommand)
    _ensure_version(monkeypatch)

    provider = _Provider()
    change = _ksm_app_create_change("MSP App")
    plan = Plan("ksm-test", [change], [])
    manifest = _manifest(target_mc=None)

    outcomes = provider.apply_ksm_plan(plan, manifest=manifest)

    assert provider.mc_context_calls == []  # _with_mc_context NOT called
    assert provider.get_params_calls >= 1  # _get_keeper_params called for MSP path
    assert outcomes[0].action == "create"


def test_apply_ksm_without_manifest_uses_msp_params(monkeypatch: Any) -> None:
    """When manifest kwarg is None (default), MSP path is used — backward compat."""
    FakeKsmCommand = _make_ksm_command()
    FakeKsmCommand.reset()
    _install_fake_ksm(monkeypatch, FakeKsmCommand)
    _ensure_version(monkeypatch)

    provider = _Provider()
    change = _ksm_app_create_change("Legacy App")
    plan = Plan("ksm-test", [change], [])

    outcomes = provider.apply_ksm_plan(plan)  # no manifest kwarg

    assert provider.mc_context_calls == []
    assert outcomes[0].action == "create"


def test_apply_ksm_mc_context_mc_params_passed_to_ksm_command(monkeypatch: Any) -> None:
    """KSMCommand.add_new_v5_app receives MC params (not MSP params) when target_mc set."""
    mc_params = _FakeMcParams()
    provider = _Provider(mc_params=mc_params)
    FakeKsmCommand = _make_ksm_command()
    FakeKsmCommand.reset()
    _install_fake_ksm(monkeypatch, FakeKsmCommand)
    _ensure_version(monkeypatch)

    change = _ksm_app_create_change("Owned App")
    plan = Plan("ksm-test", [change], [])
    manifest = _manifest(target_mc=329108)

    provider.apply_ksm_plan(plan, manifest=manifest)

    assert len(FakeKsmCommand.add_calls) == 1
    assert FakeKsmCommand.add_calls[0]["params_id"] == id(mc_params)


def test_apply_ksm_dry_run_with_target_mc_skips_mc_context(monkeypatch: Any) -> None:
    """dry_run=True exits before any Commander call, even with target_mc set."""
    FakeKsmCommand = _make_ksm_command()
    FakeKsmCommand.reset()
    _install_fake_ksm(monkeypatch, FakeKsmCommand)
    _ensure_version(monkeypatch)

    provider = _Provider()
    change = _ksm_app_create_change("Dry Run App")
    plan = Plan("ksm-test", [change], [])
    manifest = _manifest(target_mc=329108)

    outcomes = provider.apply_ksm_plan(plan, dry_run=True, manifest=manifest)

    assert provider.mc_context_calls == []  # no MC switch for dry run
    assert len(FakeKsmCommand.add_calls) == 0  # no actual create
    assert outcomes[0].action == "create"
    assert outcomes[0].details.get("dry_run") is True


def test_apply_ksm_mc_context_skips_msp_parent_duplicate_check(monkeypatch: Any) -> None:
    """When target_mc is set, _ksm_app_rows() is NOT called (list is MSP-parent scoped)."""
    FakeKsmCommand = _make_ksm_command()
    FakeKsmCommand.reset()
    _install_fake_ksm(monkeypatch, FakeKsmCommand)
    _ensure_version(monkeypatch)

    provider = _Provider()
    change = _ksm_app_create_change("MC App No Dup Check")
    plan = Plan("ksm-test", [change], [])
    manifest = _manifest(target_mc=329108)

    provider.apply_ksm_plan(plan, manifest=manifest)

    # _run_cmd for secrets-manager app list should NOT have been called
    assert not any(
        "app" in str(call) and "list" in str(call)
        for call in provider.run_cmd_calls
    )
