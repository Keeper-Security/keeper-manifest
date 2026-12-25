"""keeper-secrets-sync.v1 (Universal Secrets Sync) model, diff, and provider tests."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm_uss as uss_mixin
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.models_secrets_sync import (
    SecretsSyncManifestV1,
    load_secrets_sync_manifest,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.secrets_sync_diff import compute_secrets_sync_diff
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider


def _manifest() -> SecretsSyncManifestV1:
    return load_secrets_sync_manifest(
        {
            "schema": "keeper-secrets-sync.v1",
            "sync_configs": [
                {
                    "uid_ref": "aws-prod",
                    "network_uid_ref": "pam.aws.prod",
                    "enabled": True,
                    "dry_run": False,
                    "folders": ["F1", "F2"],
                    "vault_name": "acme-prod",
                }
            ],
        }
    )


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="uss-test",
        changes=list(changes),
        order=[c.uid_ref or "" for c in changes],
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> tuple[CommanderCliProvider, object]:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = types.SimpleNamespace(enterprise={"nodes": []})
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider, params


def _install_uss_module(monkeypatch: pytest.MonkeyPatch, **commands: type[Any]) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    uss_module = types.ModuleType("keepercommander.commands.universalsecretsync")
    keepercommander_module.__path__ = []  # type: ignore[attr-defined]
    commands_module.__path__ = []  # type: ignore[attr-defined]
    keepercommander_module.commands = commands_module  # type: ignore[attr-defined]
    commands_module.universalsecretsync = uss_module  # type: ignore[attr-defined]
    for name, cls in commands.items():
        setattr(uss_module, name, cls)
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.universalsecretsync", uss_module)
    monkeypatch.setattr(uss_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)


# ── model ────────────────────────────────────────────────────────────────────
def test_model_requires_network() -> None:
    with pytest.raises(SchemaError):
        load_secrets_sync_manifest(
            {"schema": "keeper-secrets-sync.v1", "sync_configs": [{"uid_ref": "x"}]}
        )


def test_model_rejects_duplicate_uid_refs() -> None:
    with pytest.raises(SchemaError):
        load_secrets_sync_manifest(
            {
                "schema": "keeper-secrets-sync.v1",
                "sync_configs": [
                    {"uid_ref": "a", "network_uid": "N1"},
                    {"uid_ref": "a", "network_uid": "N2"},
                ],
            }
        )


# ── diff ─────────────────────────────────────────────────────────────────────
def test_diff_create_when_no_live() -> None:
    changes = compute_secrets_sync_diff(_manifest(), None)
    assert [c.kind for c in changes] == [ChangeKind.CREATE]
    assert changes[0].title == "pam.aws.prod"


def test_diff_noop_when_observable_fields_match() -> None:
    live = {
        "pam.aws.prod": {
            "record_uid": "pam.aws.prod",
            "enabled": True,
            "dry_run_enabled": False,
            "vault_name": "acme-prod",
            "folder_count": 2,
        }
    }
    changes = compute_secrets_sync_diff(_manifest(), live)
    assert [c.kind for c in changes] == [ChangeKind.NOOP]


def test_diff_update_on_dry_run_drift() -> None:
    live = {
        "pam.aws.prod": {
            "record_uid": "pam.aws.prod",
            "enabled": True,
            "dry_run_enabled": True,  # drift vs manifest dry_run=False
            "vault_name": "acme-prod",
        }
    }
    changes = compute_secrets_sync_diff(_manifest(), live)
    assert [c.kind for c in changes] == [ChangeKind.UPDATE]


# ── mock provider ─────────────────────────────────────────────────────────────
def test_mock_apply_simulates_create() -> None:
    plan = _plan(*compute_secrets_sync_diff(_manifest(), None))
    outcomes = MockProvider().apply_secrets_sync_plan(plan)
    assert [o.action for o in outcomes] == ["create"]


def test_mock_discover_returns_empty() -> None:
    assert MockProvider().discover_secrets_sync(_manifest()) == {}


# ── commander provider ────────────────────────────────────────────────────────
def test_commander_apply_add_kwargs(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, params = _provider(monkeypatch)
    net_uid = "PAM_AWS_PROD_AAAAAAAAA"
    params.record_cache = {net_uid: {"record_uid": net_uid}}  # type: ignore[attr-defined]
    params.record_owner_cache = {net_uid: types.SimpleNamespace(owner=True)}  # type: ignore[attr-defined]
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakeAdd:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_uss_module(monkeypatch, PAMUniversalSyncConfigAddCommand=FakeAdd)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="aws-prod",
        resource_type="secrets_sync_config",
        title="pam.aws.prod",
        after={
            "network_uid_ref": net_uid,
            "enabled": True,
            "dry_run": False,
            "folders": ["F1", "F2"],
            "vault_name": "acme-prod",
        },
    )

    outcomes = provider.apply_secrets_sync_plan(_plan(change))

    assert [o.action for o in outcomes] == ["create"]
    assert calls == [
        (
            params,
            {
                "network": net_uid,
                "enabled": "true",
                "dry_run": "false",
                "folder": ["F1", "F2"],
                "vault_name": "acme-prod",
            },
        )
    ]


def test_commander_apply_dry_run_skips_execute(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="aws-prod",
        resource_type="secrets_sync_config",
        title="pam.aws.prod",
        after={"network_uid_ref": "pam.aws.prod", "enabled": True},
    )
    outcomes = provider.apply_secrets_sync_plan(_plan(change), dry_run=True)
    assert len(outcomes) == 1
    assert outcomes[0].details["dry_run"] is True


def test_commander_apply_fails_closed_without_uss_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _provider(monkeypatch)
    # Remove the USS module so the capability guard trips.
    monkeypatch.setitem(sys.modules, "keepercommander.commands.universalsecretsync", None)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="aws-prod",
        resource_type="secrets_sync_config",
        title="pam.aws.prod",
        after={"network_uid_ref": "pam.aws.prod"},
    )
    with pytest.raises(CapabilityError, match="Universal Secrets Sync is unavailable"):
        provider.apply_secrets_sync_plan(_plan(change))


def test_commander_discover_parses_list_json(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)

    class FakeList:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            import json

            print(
                json.dumps(
                    [
                        {
                            "record_uid": "pam.aws.prod",
                            "enabled": True,
                            "dry_run_enabled": False,
                            "vault_name": "acme-prod",
                            "folder_count": 2,
                        }
                    ]
                )
            )

    _install_uss_module(monkeypatch, PAMUniversalSyncConfigListCommand=FakeList)
    live = provider.discover_secrets_sync(_manifest())
    assert set(live) == {"pam.aws.prod"}
    assert live["pam.aws.prod"]["vault_name"] == "acme-prod"


def test_discover_secrets_sync_empty_human_message(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)

    class FakeList:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            print("\x1b[33mNo Universal Sync configurations found\x1b[0m")

    _install_uss_module(monkeypatch, PAMUniversalSyncConfigListCommand=FakeList)
    assert provider.discover_secrets_sync(_manifest()) == {}


def test_discover_secrets_sync_uses_execute_return_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _provider(monkeypatch)

    class FakeList:
        def execute(self, params_arg: object, **kwargs: Any) -> list[dict[str, Any]]:
            return [
                {
                    "record_uid": "pam.aws.prod",
                    "enabled": True,
                    "vault_name": "acme-prod",
                }
            ]

    _install_uss_module(monkeypatch, PAMUniversalSyncConfigListCommand=FakeList)
    live = provider.discover_secrets_sync(_manifest())
    assert live["pam.aws.prod"]["vault_name"] == "acme-prod"


def test_diff_missing_observable_desired_value_is_drift_not_noop():
    live = {
        "pam.aws.prod": {
            "record_uid": "pam.aws.prod",
            "enabled": True,
            "dry_run": False,
            "vault_name": "N/A",
        }
    }
    assert compute_secrets_sync_diff(_manifest(), live)[0].kind is ChangeKind.UPDATE


def test_a2_08_secrets_sync_diff_normalizes_omitted_dry_run_and_empty_desired_subset() -> None:
    # Default SecretsSyncConfig has dry_run=False; live row omitting dry_run must plan NOOP.
    live_omitting_dry_run = {
        "pam.aws.prod": {
            "record_uid": "pam.aws.prod",
            "enabled": True,
            "folder_count": 2,
            "vault_name": "acme-prod",
        }
    }
    changes = compute_secrets_sync_diff(_manifest(), live_omitting_dry_run)
    assert [c.kind for c in changes] == [ChangeKind.NOOP]

    # Minimal config with default enabled=True/dry_run=False and omitted live dry_run plans NOOP.
    minimal_manifest = load_secrets_sync_manifest(
        {
            "schema": "keeper-secrets-sync.v1",
            "sync_configs": [
                {
                    "uid_ref": "aws-minimal",
                    "network_uid_ref": "pam.aws.min",
                }
            ],
        }
    )
    minimal_changes = compute_secrets_sync_diff(
        minimal_manifest,
        {"pam.aws.min": {"record_uid": "pam.aws.min", "enabled": True}},
    )
    assert [c.kind for c in minimal_changes] == [ChangeKind.NOOP]

    # Empty desired_subset ({}) == empty live_subset ({}) also plans NOOP rather than false UPDATE.
    empty_subset_manifest = types.SimpleNamespace(
        sync_configs=[
            types.SimpleNamespace(
                uid_ref="aws-empty-subset",
                network_uid="pam.aws.empty",
                network_uid_ref=None,
                model_dump=lambda **_k: {
                    "uid_ref": "aws-empty-subset",
                    "network_uid": "pam.aws.empty",
                },
            )
        ]
    )
    empty_subset_changes = compute_secrets_sync_diff(
        empty_subset_manifest,  # type: ignore[arg-type]
        {"pam.aws.empty": {"record_uid": "pam.aws.empty"}},
    )
    assert [c.kind for c in empty_subset_changes] == [ChangeKind.NOOP]


def test_a2_05_uss_cold_discover_hydrates_vault_once_and_wraps_command_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.error import CommandError
    from keepercommander.params import KeeperParams

    cold_params = KeeperParams()
    cold_params.session_token = "uss-cold-session-tok"  # pragma: allowlist secret
    assert cold_params.record_cache == {}

    sync_calls: list[object] = []

    def fake_sync_down(p: KeeperParams) -> None:
        sync_calls.append(p)
        p.record_cache["pam.aws.prod"] = {"record_uid": "pam.aws.prod"}

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: cold_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())

    class CheckingList:
        def execute(self, params_arg: KeeperParams, **kwargs: Any) -> list[dict[str, Any]]:
            assert "pam.aws.prod" in params_arg.record_cache
            return [{"record_uid": "pam.aws.prod", "enabled": True, "vault_name": "acme-prod"}]

    uss_mod = types.ModuleType("keepercommander.commands.universalsecretsync")
    uss_mod.PAMUniversalSyncConfigListCommand = CheckingList  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.universalsecretsync", uss_mod)

    live = provider.discover_secrets_sync(_manifest())
    assert len(sync_calls) == 1
    assert "pam.aws.prod" in live

    # Second call with populated record_cache must not re-sync.
    sync_calls.clear()
    warm_params = KeeperParams()
    warm_params.session_token = "uss-warm-session-tok"  # pragma: allowlist secret
    warm_params.record_cache["pam.aws.prod"] = {"record_uid": "pam.aws.prod"}
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: warm_params)
    provider.discover_secrets_sync(_manifest())
    assert sync_calls == []

    # CommandError wraps into redacted CapabilityError preserving __cause__.
    canary = "b" * 32  # pragma: allowlist secret

    class FailingList:
        def execute(self, _params_arg: object, **_kwargs: Any) -> None:
            raise CommandError("pam-uss", f"sync token password={canary} rejected")

    uss_mod.PAMUniversalSyncConfigListCommand = FailingList  # type: ignore[attr-defined]
    with pytest.raises(CapabilityError) as exc_info:
        provider.discover_secrets_sync(_manifest())
    assert isinstance(exc_info.value.__cause__, CommandError)
    assert canary not in str(exc_info.value)
