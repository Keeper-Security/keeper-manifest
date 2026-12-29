"""Y₁.3 TDD: _with_mc_context is called when manifest.target_mc is set.

Tests verify that apply_ksm_plan:
1. Calls self._with_mc_context(target_mc, fn) when manifest.target_mc is set.
2. Uses self._get_keeper_params() (not MC context) when manifest.target_mc is None.
3. Skips the MSP-parent duplicate check when target_mc is set.
4. Raises CapabilityError (not _with_mc_context) on dry_run.
5. Returns correct ApplyOutcome on success.
"""

from __future__ import annotations

import json
import sys
import types
from collections.abc import Callable
from typing import Any

import pytest
from keepercommander.params import RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_mixins.ksm import _KsmMixin

APP_UID = "AAAAAAAAAAAAAAAAAAAAAA"


class _FakeMcParams:
    """MC-scoped params stand-in."""

    sync_calls: int = 0
    enterprise: dict = {}

    def __init__(self) -> None:
        self.record_cache: dict[str, dict[str, Any]] = {}
        self.record_owner_cache: dict[str, RecordOwner] = {}


class _FakeMspParams:
    """MSP-parent params stand-in."""

    sync_calls: int = 0
    enterprise: dict = {}

    def __init__(self) -> None:
        self.record_cache: dict[str, dict[str, Any]] = {}
        self.record_owner_cache: dict[str, RecordOwner] = {}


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

    def _write_marker(self, uid: str, marker: Any) -> bool:
        return True

    def _vault_record_ref_for_uid(self, uid: str) -> Any:
        return None


def _make_ksm_command(fake_app_uid: str = APP_UID) -> type:
    """Create a fake KSMCommand class that records add_new_v5_app calls."""

    class FakeKsmCommand:
        add_calls: list[dict[str, Any]] = []
        native_calls: list[Any] = []

        def execute_args(self, params, args, **kwargs):
            self.native_calls.append((params, args))
            return '{"applications": []}'

        @classmethod
        def reset(cls) -> None:
            cls.add_calls = []

        @classmethod
        def add_new_v5_app(
            cls, params: Any, name: str, *, format_type: str = "table"
        ) -> dict[str, Any]:
            assert format_type == "json"
            cls.add_calls.append({"params_id": id(params), "name": name})
            params.record_cache[fake_app_uid] = {
                "record_uid": fake_app_uid,
                "version": 5,
                "data_unencrypted": json.dumps({"type": "app", "title": name}).encode(),
                "record_key_unencrypted": b"native-app-key",
            }
            params.record_owner_cache[fake_app_uid] = RecordOwner(True, b"current-account")
            return {"app_uid": fake_app_uid, "uid": fake_app_uid}

        @staticmethod
        def get_app_record(params: Any, app_uid: str) -> dict[str, Any] | None:
            return params.record_cache.get(app_uid)

    return FakeKsmCommand


def _install_fake_ksm(monkeypatch: Any, ksm_command: type) -> None:
    """Install a fake keepercommander.commands.ksm module."""
    keepercommander_mod = types.ModuleType("keepercommander")
    api_mod = types.ModuleType("keepercommander.api")
    commands_mod = types.ModuleType("keepercommander.commands")
    ksm_mod = types.ModuleType("keepercommander.commands.ksm")
    setattr(keepercommander_mod, "__path__", [])
    setattr(commands_mod, "__path__", [])
    api_mod.sync_down = lambda params: setattr(params, "sync_calls", params.sync_calls + 1)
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


def test_target_mc_marker_write_uses_same_mc_session_as_app_create(monkeypatch: Any) -> None:
    _ensure_version(monkeypatch)
    command = _make_ksm_command()
    _install_fake_ksm(monkeypatch, command)
    provider = _Provider()
    marker_params = []
    provider._write_marker = lambda uid, marker: (
        marker_params.append(provider._get_keeper_params()) or True
    )
    manifest = KsmManifestV1.model_validate(
        {
            "schema": KSM_FAMILY,
            "target_mc": "customer",
            "apps": [{"uid_ref": "app", "name": "My KSM App"}],
        }
    )
    change = _ksm_app_create_change()
    provider.apply_ksm_plan(Plan("scope", [change], [change.uid_ref]), manifest=manifest)
    assert marker_params == [provider._mc_params]
    assert provider._get_keeper_params() is provider._msp_params
    assert provider.mc_context_calls == ["customer"]


def _manifest(target_mc: str | int | None = None) -> KsmManifestV1:
    return KsmManifestV1.model_validate(
        {
            "schema": KSM_FAMILY,
            **({"target_mc": target_mc} if target_mc is not None else {}),
        }
    )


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
    assert outcomes[0].keeper_uid == APP_UID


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
    assert len(outcomes) == 1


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
    """When manifest kwarg is None (default), MSP path is used - backward compat."""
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


def test_apply_ksm_mc_context_duplicate_check_uses_only_target_session(monkeypatch: Any) -> None:
    """Fresh native inventory is checked inside MC, never through parent CLI."""
    FakeKsmCommand = _make_ksm_command()
    FakeKsmCommand.reset()
    _install_fake_ksm(monkeypatch, FakeKsmCommand)
    _ensure_version(monkeypatch)

    provider = _Provider()
    queried_params = []
    original_run = provider._run_cmd

    def run(args):
        queried_params.append(provider._get_keeper_params())
        return original_run(args)

    provider._run_cmd = run
    change = _ksm_app_create_change("MC App No Dup Check")
    plan = Plan("ksm-test", [change], [])
    manifest = _manifest(target_mc=329108)

    provider.apply_ksm_plan(plan, manifest=manifest)

    assert provider._mc_params.sync_calls == 2
    assert provider._msp_params.sync_calls == 0
    assert FakeKsmCommand.add_calls[0]["params_id"] == id(provider._mc_params)
    assert not queried_params


@pytest.mark.parametrize("service_mode", [False, True])
def test_target_mc_token_uses_params_bound_native_command_never_parent_transport(
    monkeypatch, service_mode
):
    """No token write runs through either target-MC or parent CLI transport."""
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._service_mode = service_mode
    provider._ksm_app_rows_cache = None
    parent = types.SimpleNamespace(tenant="parent")
    target = types.SimpleNamespace(tenant="target")
    provider._get_keeper_params = lambda: parent
    provider._with_mc_context = lambda mc, fn: fn(target)
    provider._with_keeper_session_refresh = lambda fn: fn()
    provider._run_cmd = lambda args: pytest.fail("parent subprocess/service transport reached")
    calls = []

    class Command:
        def execute_args(self, params, args, **kwargs):
            calls.append((params, args))
            return "https://keepersecurity.com/vault/#/access-token/TOKEN"

    _install_fake_ksm(monkeypatch, Command)
    _ensure_version(monkeypatch)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.ksm._throttle_otat_request_rate", lambda: None
    )
    change = Change(
        ChangeKind.CREATE,
        "token",
        "ksm_token",
        "Token",
        after={"app_uid_ref": "keeper-ksm:apps:AAAAAAAAAAAAAAAAAAAAAA"},
    )
    with pytest.raises(CapabilityError, match="no verified UID-bound native mutation route"):
        provider.apply_ksm_plan(Plan("mine", [change]), manifest=_manifest(target_mc="customer"))
    assert calls == []
    assert provider._get_keeper_params() is parent


def test_target_mc_unsupported_client_edit_refuses_entire_mixed_plan_before_writes(monkeypatch):
    provider = _Provider()
    writes = []
    provider._with_mc_context = lambda mc, fn: writes.append("switch")
    update = Change(ChangeKind.UPDATE, "client", "ksm_client", "Client", after={"name": "New"})
    with pytest.raises(CapabilityError, match="client.*update|client.*edit"):
        provider.apply_ksm_plan(
            Plan("mine", [_ksm_app_create_change("New App"), update]),
            manifest=_manifest(target_mc="customer"),
        )
    assert writes == []


def test_mc_ksm_valid_payload_error_word_is_not_failure(monkeypatch):
    class Command:
        def execute_args(self, p, args, **kwargs):
            return '{"applications":[{"uid":"UID","name":"Error Handler"}]}'

    _install_fake_ksm(monkeypatch, Command)
    provider = _Provider()
    assert "Error Handler" in provider._run_ksm_mc_command(
        ["secrets-manager", "app", "list", "--format", "json"], provider._mc_params
    )


def test_mc_marker_get_uses_read_transport_not_mutation_factory():
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    calls = []
    provider._run_record_get_in_process = lambda args: calls.append(args) or '{"uid":"UID"}'
    provider._run_vault_command_in_process = lambda args: pytest.fail(
        "get routed to mutation factory"
    )
    assert (
        provider._run_ksm_mc_command(["get", "UID", "--format", "json"], object())
        == '{"uid":"UID"}'
    )
    assert calls


def test_unknown_ksm_failure_is_never_authoritative_empty_inventory():
    from keeper_manifest.providers._commander_handlers._ksm_helpers import (
        _ksm_app_list_error_is_empty_inventory,
    )

    assert not _ksm_app_list_error_is_empty_inventory(
        CapabilityError(reason="native API request failed", context={"error": "backend failed"})
    )
