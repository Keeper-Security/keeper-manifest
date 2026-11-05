"""CommanderCliProvider EPM policy apply tests."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import click
import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.models_epm import EpmManifestV1, EpmPolicyManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider

cli_main = __import__("keeper_manifest.cli.main", fromlist=["main"])


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="epm-apply-test",
        changes=list(changes),
        order=[change.uid_ref or "" for change in changes],
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> tuple[CommanderCliProvider, object]:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = types.SimpleNamespace(enterprise={"nodes": []})
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider, params


def _install_pedm_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    add_command: type[Any] | None = None,
    delete_command: type[Any] | None = None,
    edit_command: type[Any] | None = None,
    list_command: type[Any] | None = None,
) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    pedm_module = types.ModuleType("keepercommander.commands.pedm")
    pedm_admin_module = types.ModuleType("keepercommander.commands.pedm.pedm_admin")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])
    setattr(pedm_module, "__path__", [])
    setattr(keepercommander_module, "commands", commands_module)
    setattr(commands_module, "pedm", pedm_module)
    setattr(pedm_module, "pedm_admin", pedm_admin_module)
    if add_command is not None:
        pedm_admin_module.PedmPolicyAddCommand = add_command
    if delete_command is not None:
        pedm_admin_module.PedmPolicyDeleteCommand = delete_command
    if edit_command is not None:
        pedm_admin_module.PedmPolicyEditCommand = edit_command
    if list_command is not None:
        pedm_admin_module.PedmPolicyListCommand = list_command
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pedm", pedm_module)
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pedm.pedm_admin",
        pedm_admin_module,
    )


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


def test_epm_policy_add_called_on_create(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, params = _provider(monkeypatch)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePedmPolicyAddCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_pedm_module(monkeypatch, add_command=FakePedmPolicyAddCommand)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="allow-tools",
        resource_type="epm_policy_rule",
        title="Allow Tools",
        after={
            "name": "Allow Tools",
            "policy_type": "elevation",
            "control": ["allow"],
            "status": "enforce",
        },
    )

    outcomes = provider.apply_epm_policy_plan(_plan(change))

    assert [outcome.action for outcome in outcomes] == ["create"]
    assert calls == [
        (
            params,
            {
                "policy_name": "Allow Tools",
                "policy_type": "elevation",
                "control": ["allow"],
                "status": "enforce",
            },
        )
    ]


def test_epm_policy_delete_called_on_delete(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, params = _provider(monkeypatch)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePedmPolicyDeleteCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_pedm_module(monkeypatch, delete_command=FakePedmPolicyDeleteCommand)
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="old-tools",
        resource_type="epm_policy_rule",
        title="Old Tools",
        keeper_uid="POLICY123",
        before={"name": "Old Tools"},
    )

    outcomes = provider.apply_epm_policy_plan(_plan(change))

    assert [outcome.action for outcome in outcomes] == ["delete"]
    assert calls == [(params, {"policy": ["POLICY123"], "force": True})]


def test_epm_dry_run_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="allow-tools",
        resource_type="epm_policy_rule",
        title="Allow Tools",
        after={"name": "Allow Tools", "control": ["allow"]},
    )

    outcomes = provider.apply_epm_policy_plan(_plan(change), dry_run=True)

    assert len(outcomes) == 1
    assert outcomes[0].status == "would_apply"
    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].details["would"] == "create"


def test_epm_policy_update_dry_run_does_not_call_commander(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)
    executed: list[str] = []

    class FakePedmPolicyEditCommand:
        def execute(self, _params_arg: object, **kwargs: Any) -> None:
            executed.append(kwargs.get("policy_name", ""))

    _install_pedm_module(monkeypatch, edit_command=FakePedmPolicyEditCommand)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="policy-row",
        resource_type="epm_policy_rule",
        title="Update Tools",
        keeper_uid="POLICY999",
        after={"name": "Update Tools", "control": ["deny"]},
    )

    outcomes = provider.apply_epm_policy_plan(_plan(change), dry_run=True)

    assert executed == []
    assert len(outcomes) == 1
    assert outcomes[0].action == "would_apply"
    assert outcomes[0].details["would"] == "update"
    assert outcomes[0].details["kwargs"]["policy"] == "POLICY999"


def test_epm_policy_edit_called_on_update(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, params = _provider(monkeypatch)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePedmPolicyEditCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_pedm_module(monkeypatch, edit_command=FakePedmPolicyEditCommand)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="allow-tools",
        resource_type="epm_policy_rule",
        title="Allow Tools",
        keeper_uid="POLICY123",
        after={
            "name": "Allow Tools",
            "policy_type": "elevation",
            "control": ["allow"],
            "status": "enforce",
        },
    )

    outcomes = provider.apply_epm_policy_plan(_plan(change))

    assert [outcome.action for outcome in outcomes] == ["update"]
    assert calls == [
        (
            params,
            {
                "policy": "POLICY123",
                "policy_name": "Allow Tools",
                "policy_type": "elevation",
                "control": ["allow"],
                "status": "enforce",
            },
        )
    ]


def test_epm_policy_empty_plan_returns_no_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)
    outcomes = provider.apply_epm_policy_plan(_plan())
    assert outcomes == []


def test_discover_epm_policies_returns_compute_epm_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, params = _provider(monkeypatch)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePedmPolicyListCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> str:
            calls.append((params_arg, kwargs))
            return (
                '[{"policy_uid": "POLICY123", "policy_name": "Allow Tools", '
                '"policy_type": "elevation", "status": "enforce", '
                '"controls": "allow", "users": "", "machines": "", '
                '"applications": ""}]'
            )

    _install_pedm_module(monkeypatch, list_command=FakePedmPolicyListCommand)

    live = provider.discover_epm_policies(
        EpmManifestV1.model_validate(
            {
                "schema": "keeper-epm.v1",
                "policies": [
                    {
                        "uid_ref": "allow-tools",
                        "name": "Allow Tools",
                        "elevation_type": "auto",
                    }
                ],
            }
        )
    )

    assert calls == [(params, {"format": "json"})]
    assert live == {
        "policies": [
            {
                "uid_ref": "allow-tools",
                "keeper_uid": "POLICY123",
                "name": "Allow Tools",
                "elevation_type": "auto",
                "target_users": [],
                "target_groups": [],
                "application_patterns": [],
            }
        ]
    }


def test_discover_epm_policies_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)

    class FakePedmPolicyListCommand:
        def execute(self, _params_arg: object, **_kwargs: Any) -> str:
            return "[]"

    _install_pedm_module(monkeypatch, list_command=FakePedmPolicyListCommand)

    live = provider.discover_epm_policies(EpmManifestV1.model_validate({"schema": "keeper-epm.v1"}))

    assert live == {"policies": []}


def test_discover_epm_policies_hydrates_enterprise_before_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, params = _provider(monkeypatch)
    hydrated: list[object] = []

    class FakeParams:
        enterprise = None

    fake_params = FakeParams()
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: fake_params)

    class FakePedmPolicyListCommand:
        def execute(self, params_arg: object, **_kwargs: Any) -> str:
            assert params_arg is fake_params
            assert getattr(params_arg, "enterprise", None) is not None
            return "[]"

    _install_pedm_module(monkeypatch, list_command=FakePedmPolicyListCommand)

    api_module = types.ModuleType("keepercommander.api")

    def _query_enterprise(params_arg: object) -> None:
        hydrated.append(params_arg)
        setattr(params_arg, "enterprise", {"nodes": []})

    api_module.query_enterprise = _query_enterprise  # type: ignore[attr-defined]
    keepercommander_module = sys.modules.get("keepercommander")
    if keepercommander_module is None:
        keepercommander_module = types.ModuleType("keepercommander")
        setattr(keepercommander_module, "__path__", [])
        monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    setattr(keepercommander_module, "api", api_module)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_module)

    live = provider.discover_epm_policies(EpmManifestV1.model_validate({"schema": "keeper-epm.v1"}))

    assert live == {"policies": []}
    assert hydrated == [fake_params]


def test_epm_policy_add_hydrates_enterprise_before_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _provider(monkeypatch)
    hydrated: list[object] = []

    class FakeParams:
        enterprise = None

    fake_params = FakeParams()
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: fake_params)

    class FakePedmPolicyAddCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            assert params_arg is fake_params
            assert getattr(params_arg, "enterprise", None) is not None
            assert kwargs["policy_name"] == "allow-tools"

    _install_pedm_module(monkeypatch, add_command=FakePedmPolicyAddCommand)

    api_module = types.ModuleType("keepercommander.api")

    def _query_enterprise(params_arg: object) -> None:
        hydrated.append(params_arg)
        setattr(params_arg, "enterprise", {"nodes": []})

    api_module.query_enterprise = _query_enterprise  # type: ignore[attr-defined]
    keepercommander_module = sys.modules.get("keepercommander")
    if keepercommander_module is None:
        keepercommander_module = types.ModuleType("keepercommander")
        setattr(keepercommander_module, "__path__", [])
        monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    setattr(keepercommander_module, "api", api_module)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_module)

    create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="allow-tools",
        resource_type="epm_policy_rule",
        title="Allow Tools",
        after={
            "name": "allow-tools",
            "policy_type": "elevation",
            "control": ["audit"],
            "status": "monitor",
            "enable": False,
            "user_filter": ["*"],
            "machine_filter": ["*"],
            "app_filter": ["*"],
        },
    )
    outcomes = provider.apply_epm_policy_plan(_plan(create))
    assert [outcome.action for outcome in outcomes] == ["create"]
    assert hydrated == [fake_params]


def test_discover_epm_policies_malformed_json_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _provider(monkeypatch)

    class FakePedmPolicyListCommand:
        def execute(self, _params_arg: object, **_kwargs: Any) -> str:
            return "not json"

    _install_pedm_module(monkeypatch, list_command=FakePedmPolicyListCommand)

    with pytest.raises(Exception) as excinfo:
        provider.discover_epm_policies(EpmManifestV1.model_validate({"schema": "keeper-epm.v1"}))

    assert "non-JSON" in str(excinfo.value)


def test_plan_uses_epm_discover_snapshot_noop(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_epm_policies(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, EpmManifestV1)
            return {
                "policies": [
                    {
                        "uid_ref": "allow-tools",
                        "keeper_uid": "POLICY123",
                        "name": "Allow Tools",
                        "elevation_type": "auto",
                        "target_users": [],
                        "target_groups": [],
                        "application_patterns": [],
                    }
                ]
            }

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: keeper-epm.v1
policies:
  - uid_ref: allow-tools
    name: Allow Tools
    elevation_type: auto
""",
        Provider(),
    )

    assert len(plan.changes) == 1
    assert plan.changes[0].kind is ChangeKind.NOOP


def test_plan_uses_epm_discover_snapshot_duplicate_conflict(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_epm_policies(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, EpmManifestV1)
            return {
                "policies": [
                    {
                        "uid_ref": "allow-tools",
                        "keeper_uid": "POLICY123",
                        "name": "Allow Tools",
                        "elevation_type": "auto",
                    },
                    {
                        "uid_ref": "allow-tools",
                        "keeper_uid": "POLICY456",
                        "name": "Allow Tools",
                        "elevation_type": "auto",
                    },
                ]
            }

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: keeper-epm.v1
policies:
  - uid_ref: allow-tools
    name: Allow Tools
    elevation_type: auto
""",
        Provider(),
    )

    assert len(plan.conflicts) == 1
    assert plan.conflicts[0].reason == "duplicate live EPM object key: policies:allow-tools"


def test_plan_uses_epm_policy_discover_snapshot_noop(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_epm_policies(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, EpmPolicyManifestV1)
            return {
                "policies": [
                    {
                        "uid_ref": "Allow Tools",
                        "keeper_uid": "POLICY123",
                        "name": "Allow Tools",
                        "policy_type": "elevation",
                        "control": ["allow"],
                        "status": "enforce",
                    }
                ]
            }

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: epm-policy.v1
name: epm-policy
policies:
  - name: Allow Tools
    policy_type: elevation
    control: [allow]
    status: enforce
""",
        Provider(),
    )

    assert len(plan.changes) == 1
    assert plan.changes[0].kind is ChangeKind.NOOP
