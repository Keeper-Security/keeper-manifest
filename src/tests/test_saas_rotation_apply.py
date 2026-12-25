"""CommanderCliProvider keeper-saas-rotation.v1 apply tests."""

from __future__ import annotations

import importlib
import json
import sys
import types
from pathlib import Path
from typing import Any

import click
import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_saas_rotation import SaaSRotationManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider

cli_main = importlib.import_module("keeper_manifest.cli.main")


def _build_cli_plan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    manifest_text: str,
    provider: object,
) -> Plan:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(manifest_text)
    monkeypatch.setattr(cli_main, "_make_provider", lambda *args, **kwargs: provider)
    with click.Context(cli_main.main) as ctx:
        cli_main.dispatch_main(ctx, "commander", None)
        return cli_main._build_plan(ctx, manifest_path, allow_delete=False)


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="saas-apply-test",
        changes=list(changes),
        order=[change.uid_ref or "" for change in changes],
    )


def _provider(
    monkeypatch: pytest.MonkeyPatch, *, owned_uids: tuple[str, ...] = ()
) -> tuple[CommanderCliProvider, Any]:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = types.SimpleNamespace(
        record_cache={u: {"record_uid": u} for u in owned_uids},
        record_owner_cache={u: types.SimpleNamespace(owner=True) for u in owned_uids},
        record_rotation_cache={},
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider, params


def _install_saas_modules(
    monkeypatch: pytest.MonkeyPatch,
    *,
    config_command: type[Any] | None = None,
    remove_command: type[Any] | None = None,
    update_command: type[Any] | None = None,
) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    pam_saas_module = types.ModuleType("keepercommander.commands.pam_saas")
    config_module = types.ModuleType("keepercommander.commands.pam_saas.config")
    remove_module = types.ModuleType("keepercommander.commands.pam_saas.remove")
    update_module = types.ModuleType("keepercommander.commands.pam_saas.update")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])
    setattr(pam_saas_module, "__path__", [])
    setattr(keepercommander_module, "commands", commands_module)
    setattr(commands_module, "pam_saas", pam_saas_module)
    setattr(pam_saas_module, "config", config_module)
    setattr(pam_saas_module, "remove", remove_module)
    setattr(pam_saas_module, "update", update_module)
    if config_command is not None:
        config_module.PAMActionSaasConfigCommand = config_command
    if remove_command is not None:
        remove_module.PAMActionSaasRemoveCommand = remove_command
    if update_command is not None:
        update_module.PAMActionSaasUpdateCommand = update_command
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_saas", pam_saas_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_saas.config", config_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_saas.remove", remove_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_saas.update", update_module)


def test_saas_apply_config_called_on_create(monkeypatch: pytest.MonkeyPatch) -> None:
    pam_cfg = "PAMCFG123_AAAAAAAAAAAA"
    sf_uid = "SF123_AAAAAAAAAAAAAAAA"
    provider, params = _provider(monkeypatch, owned_uids=(pam_cfg,))
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePAMActionSaasConfigCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_saas_modules(monkeypatch, config_command=FakePAMActionSaasConfigCommand)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="rotation.salesforce-admin",
        resource_type="saas_rotation_config",
        title="Salesforce Admin Rotation",
        after={
            "gateway": "lab-gateway",
            "configuration_uid": pam_cfg,
            "shared_folder_uid": sf_uid,
            "provider": "salesforce",
        },
    )

    outcomes = provider.apply_saas_rotation_plan(_plan(change))

    assert [outcome.action for outcome in outcomes] == ["create"]
    assert calls == [
        (
            params,
            {
                "gateway": "lab-gateway",
                "plugin": "salesforce",
                "do_create": True,
                "configuration_uid": pam_cfg,
                "shared_folder_uid": sf_uid,
            },
        )
    ]


def test_mock_provider_discover_saas_rotation_returns_empty_dict() -> None:
    provider = MockProvider()

    assert (
        provider.discover_saas_rotation(
            SaaSRotationManifestV1.model_validate(
                {
                    "schema": "keeper-saas-rotation.v1",
                    "rotations": [
                        {
                            "uid_ref": "okta",
                            "name": "Okta",
                            "provider": "okta",
                            "gateway_uid_ref": "GW-LAB-01",
                        }
                    ],
                }
            )
        )
        == {}
    )


def test_discover_saas_rotation_parses_config_list_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, params = _provider(monkeypatch)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePAMActionSaasConfigCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> str:
            calls.append((params_arg, kwargs))
            return json.dumps(
                {
                    "configs": [
                        {
                            "config_uid": "CFGREC1",
                            "name": "Okta",
                            "provider": "okta",
                            "user_uids": ["USER1"],
                        }
                    ]
                }
            )

    _install_saas_modules(monkeypatch, config_command=FakePAMActionSaasConfigCommand)
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)

    live = provider.discover_saas_rotation(
        SaaSRotationManifestV1.model_validate(
            {
                "schema": "keeper-saas-rotation.v1",
                "rotations": [
                    {
                        "uid_ref": "okta",
                        "name": "Okta",
                        "provider": "okta",
                        "gateway_uid": "GW_UID",
                    }
                ],
            }
        )
    )

    assert calls == [(params, {"gateway": "GW_UID", "do_list": True, "format": "json"})]
    assert live == {
        "CFGREC1": {
            "config_uid": "CFGREC1",
            "name": "Okta",
            "provider": "okta",
            "user_uids": ["USER1"],
        }
    }


def test_plan_uses_saas_rotation_discover_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_saas_rotation(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, SaaSRotationManifestV1)
            return {
                "CFGREC1": {
                    "config_uid": "CFGREC1",
                    "name": "Okta",
                    "provider": "okta",
                    "enabled": True,
                    "user_uids": ["USER1"],
                }
            }

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: keeper-saas-rotation.v1
rotations:
  - uid_ref: okta
    name: Okta
    provider: okta
    gateway_uid_ref: GW-LAB-01
bindings:
  - uid_ref: bind-okta
    rotation_uid_ref: keeper-saas-rotation:rotations:okta
    record_uid_ref: keeper-vault:records:USER1
""",
        Provider(),
    )

    assert [change.kind for change in plan.changes] == [ChangeKind.NOOP, ChangeKind.NOOP]
    assert plan.changes[0].keeper_uid == "CFGREC1"


def test_saas_rotation_manifest_gateway_reaches_commander_kwargs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class PlanningProvider:
        def discover_saas_rotation(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, SaaSRotationManifestV1)
            return {}

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: keeper-saas-rotation.v1
rotations:
  - uid_ref: okta
    name: Okta
    provider: okta
    gateway_uid_ref: GW-LAB-01
bindings: []
""",
        PlanningProvider(),
    )
    assert plan.changes[0].after["gateway_uid_ref"] == "GW-LAB-01"

    provider, params = _provider(monkeypatch)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePAMActionSaasConfigCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_saas_modules(monkeypatch, config_command=FakePAMActionSaasConfigCommand)

    outcomes = provider.apply_saas_rotation_plan(plan)

    assert [outcome.action for outcome in outcomes] == ["create"]
    assert calls == [
        (
            params,
            {
                "gateway": "GW-LAB-01",
                "plugin": "okta",
                "do_create": True,
            },
        )
    ]


def test_saas_apply_config_without_gateway_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _provider(monkeypatch)
    _install_saas_modules(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="rotation.okta",
        resource_type="saas_rotation_config",
        title="Okta",
        after={"provider": "okta"},
    )

    with pytest.raises(CapabilityError, match="requires a gateway"):
        provider.apply_saas_rotation_plan(_plan(change))


def test_saas_apply_remove_called_on_delete(monkeypatch: pytest.MonkeyPatch) -> None:
    user_uid = "PAMUSER12_AAAAAAAAAAAA"
    res_uid = "PAMRES123_AAAAAAAAAAAA"
    provider, params = _provider(monkeypatch, owned_uids=(user_uid, res_uid))
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePAMActionSaasRemoveCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_saas_modules(monkeypatch, remove_command=FakePAMActionSaasRemoveCommand)
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="binding.salesforce-admin",
        resource_type="saas_rotation_binding",
        title="binding.salesforce-admin",
        before={
            "record_uid_ref": f"keeper-vault:records:{user_uid}",
            "resource_uid_ref": f"keeper-vault:records:{res_uid}",
        },
    )

    outcomes = provider.apply_saas_rotation_plan(_plan(change))

    assert [outcome.action for outcome in outcomes] == ["delete"]
    assert calls == [(params, {"user_uid": user_uid, "resource_uid": res_uid})]


def test_saas_apply_dry_run_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="rotation.salesforce-admin",
        resource_type="saas_rotation_config",
        title="Salesforce Admin Rotation",
        after={"gateway": "lab-gateway", "provider": "salesforce"},
    )

    outcomes = provider.apply_saas_rotation_plan(_plan(change), dry_run=True)

    assert len(outcomes) == 1
    assert outcomes[0].status == "would_apply"
    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].details["would"] == "create"


def test_saas_apply_update_changes_config(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_rec = "CFGRECUID_AAAAAAAAAAAA"
    pam_cfg_old = "PAMCFG123_AAAAAAAAAAAA"
    pam_cfg_new = "PAMCFG456_AAAAAAAAAAAA"
    sf_uid = "SF123_AAAAAAAAAAAAAAAA"
    provider, params = _provider(monkeypatch, owned_uids=(cfg_rec, pam_cfg_new))
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePAMActionSaasUpdateCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_saas_modules(monkeypatch, update_command=FakePAMActionSaasUpdateCommand)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="rotation.salesforce-admin",
        resource_type="saas_rotation_config",
        title="Salesforce Admin Rotation",
        keeper_uid=cfg_rec,
        before={
            "gateway": "lab-gateway",
            "configuration_uid": pam_cfg_old,
            "shared_folder_uid": sf_uid,
            "provider": "salesforce",
        },
        after={
            "gateway": "lab-gateway",
            "configuration_uid": pam_cfg_new,
            "shared_folder_uid": sf_uid,
            "provider": "salesforce",
        },
    )

    outcomes = provider.apply_saas_rotation_plan(_plan(change))

    assert [outcome.action for outcome in outcomes] == ["update"]
    assert calls == [
        (
            params,
            {
                "gateway": "lab-gateway",
                "config_uid": cfg_rec,
                "configuration_uid": pam_cfg_new,
            },
        )
    ]


def test_saas_apply_noop_returns_empty_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePAMActionSaasConfigCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_saas_modules(monkeypatch, config_command=FakePAMActionSaasConfigCommand)

    outcomes = provider.apply_saas_rotation_plan(
        Plan(manifest_name="saas-apply-test", changes=[], order=[]),
    )

    assert outcomes == []
    assert calls == []


def test_saas_apply_multiple_creates_calls_once_per_record(monkeypatch: pytest.MonkeyPatch) -> None:
    pam_cfg_1 = "PAMCFG123_AAAAAAAAAAAA"
    pam_cfg_2 = "PAMCFG456_AAAAAAAAAAAA"
    sf_1 = "SF1_AAAAAAAAAAAAAAAAAA"
    sf_2 = "SF2_AAAAAAAAAAAAAAAAAA"
    provider, params = _provider(monkeypatch, owned_uids=(pam_cfg_1, pam_cfg_2))
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePAMActionSaasConfigCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_saas_modules(monkeypatch, config_command=FakePAMActionSaasConfigCommand)
    change_a = Change(
        kind=ChangeKind.CREATE,
        uid_ref="rotation.salesforce-admin",
        resource_type="saas_rotation_config",
        title="Salesforce Admin Rotation",
        after={
            "gateway": "lab-gateway",
            "configuration_uid": pam_cfg_1,
            "shared_folder_uid": sf_1,
            "provider": "salesforce",
        },
    )
    change_b = Change(
        kind=ChangeKind.CREATE,
        uid_ref="rotation.snow-admin",
        resource_type="saas_rotation_config",
        title="Snowflake Admin Rotation",
        after={
            "gateway": "lab-gateway",
            "configuration_uid": pam_cfg_2,
            "shared_folder_uid": sf_2,
            "provider": "snowflake",
        },
    )

    outcomes = provider.apply_saas_rotation_plan(
        _plan(change_a, change_b),
    )

    assert len(calls) == 2
    assert [outcome.action for outcome in outcomes] == ["create", "create"]
    assert calls[0][0] is params and calls[1][0] is params


def test_a2_05_saas_cold_discover_hydrates_vault_and_wraps_command_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.error import CommandError
    from keepercommander.params import KeeperParams

    cold_params = KeeperParams()
    cold_params.session_token = "saas-cold-session-tok"  # pragma: allowlist secret
    assert cold_params.record_cache == {}

    sync_calls: list[object] = []

    def fake_sync_down(p: KeeperParams) -> None:
        sync_calls.append(p)
        p.record_cache["PAMCFG1"] = {"record_uid": "PAMCFG1"}

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_version.supports_saas_config_format_json",
        lambda: True,
    )

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: cold_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())

    class CheckingSaasConfig:
        def execute(self, params_arg: KeeperParams, **kwargs: Any) -> str:
            assert "PAMCFG1" in params_arg.record_cache
            return json.dumps(
                {
                    "configs": [
                        {
                            "config_uid": "REC_SAAS_1",
                            "name": "Salesforce Admin",
                            "provider": "salesforce",
                        }
                    ]
                }
            )

    cfg_mod = types.ModuleType("keepercommander.commands.pam_saas.config")
    cfg_mod.PAMActionSaasConfigCommand = CheckingSaasConfig  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_saas.config", cfg_mod)

    manifest = SaaSRotationManifestV1.model_validate(
        {
            "schema": "keeper-saas-rotation.v1",
            "rotations": [
                {
                    "uid_ref": "rot.sf",
                    "name": "Salesforce Admin",
                    "gateway_uid": "GW_UID",
                    "provider": "salesforce",
                }
            ],
        }
    )
    rows = provider.discover_saas_rotation(manifest)
    assert len(sync_calls) == 1
    assert "REC_SAAS_1" in rows

    # Warm populated record_cache skips redundant sync_down.
    sync_calls.clear()
    warm_params = KeeperParams()
    warm_params.session_token = "saas-warm-session-tok"  # pragma: allowlist secret
    warm_params.record_cache["PAMCFG1"] = {"record_uid": "PAMCFG1"}
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: warm_params)
    provider.discover_saas_rotation(manifest)
    assert sync_calls == []

    # CommandError escapes no more: wrapped in redacted CapabilityError from exc.
    canary = "c" * 32  # pragma: allowlist secret

    class FailingSaasConfig:
        def execute(self, _params_arg: object, **_kwargs: Any) -> str:
            raise CommandError("pam-action-saas-config", f"api_key={canary} invalid")

    cfg_mod.PAMActionSaasConfigCommand = FailingSaasConfig  # type: ignore[attr-defined]
    with pytest.raises(CapabilityError) as exc_info:
        provider.discover_saas_rotation(manifest)
    assert isinstance(exc_info.value.__cause__, CommandError)
    assert canary not in str(exc_info.value)
