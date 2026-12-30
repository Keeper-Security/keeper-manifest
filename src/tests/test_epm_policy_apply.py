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


def _install_owned_pedm_plugin(
    monkeypatch: pytest.MonkeyPatch,
    *,
    policy_uid: str,
    uid_ref: str,
    manifest_name: str = "epm-apply-test",
    removed_out: list[list[str]] | None = None,
) -> None:
    entity = types.SimpleNamespace(
        policy_uid=policy_uid,
        admin_data={
            "keeper_manifest_marker": {
                "manager": "keeper-manifest",
                "manifest": manifest_name,
                "uid_ref": uid_ref,
            }
        },
        data={},
    )

    class _FakePlugin:
        policies = types.SimpleNamespace(
            get_entity=lambda uid: entity if uid == policy_uid else None,
            get_all_entities=lambda: [entity],
        )

        def sync_down(self) -> None:
            return None

        def modify_policies(self, *, remove_policies: list[str] | None = None, **_kw: Any) -> Any:
            if remove_policies and removed_out is not None:
                removed_out.append(list(remove_policies))
            return types.SimpleNamespace(
                add=[],
                update=[],
                remove=[
                    types.SimpleNamespace(entity_uid=u, success=True, message="")
                    for u in (remove_policies or [])
                ],
            )

    pedm_pkg = types.ModuleType("keepercommander.pedm")
    admin_plugin_mod = types.ModuleType("keepercommander.pedm.admin_plugin")
    admin_plugin_mod.get_pedm_plugin = lambda _p: _FakePlugin()  # type: ignore[attr-defined]
    pedm_pkg.admin_plugin = admin_plugin_mod  # type: ignore[attr-defined]
    if "keepercommander" in sys.modules:
        setattr(sys.modules["keepercommander"], "pedm", pedm_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm", pedm_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm.admin_plugin", admin_plugin_mod)


def test_epm_policy_delete_called_on_delete(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _provider(monkeypatch)
    pol_uid = "POLICY123_AAAAAAAAAAAA"
    removed: list[list[str]] = []
    _install_pedm_module(monkeypatch)
    _install_owned_pedm_plugin(
        monkeypatch, policy_uid=pol_uid, uid_ref="old-tools", removed_out=removed
    )
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="old-tools",
        resource_type="epm_policy_rule",
        title="Old Tools",
        keeper_uid=pol_uid,
        before={"name": "Old Tools"},
    )
    plan = Plan(
        manifest_name="epm-apply-test",
        changes=[change],
        order=["old-tools"],
        allow_delete=True,
    )

    outcomes = provider.apply_epm_policy_plan(plan)

    assert [outcome.action for outcome in outcomes] == ["delete"]
    assert removed == [[pol_uid]]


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
    pol_uid = "POLICY123_AAAAAAAAAAAA"
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakePedmPolicyEditCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))

    _install_pedm_module(monkeypatch, edit_command=FakePedmPolicyEditCommand)
    _install_owned_pedm_plugin(monkeypatch, policy_uid=pol_uid, uid_ref="allow-tools")
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="allow-tools",
        resource_type="epm_policy_rule",
        title="Allow Tools",
        keeper_uid=pol_uid,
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
                "policy": pol_uid,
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
                '"applications": "", "marker": {"manager": "keeper-manifest", '
                '"manifest": "epm-test", "uid_ref": "allow-tools"}}]'
            )

    _install_pedm_module(monkeypatch, list_command=FakePedmPolicyListCommand)

    live = provider.discover_epm_policies(
        EpmManifestV1.model_validate(
            {
                "schema": "keeper-epm.v1",
                "name": "epm-test",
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
                "marker": {
                    "manager": "keeper-manifest",
                    "manifest": "epm-test",
                    "uid_ref": "allow-tools",
                },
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


def test_c1d_01_epm_policy_passive_fields_and_elevate_refused_across_schema_model_and_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pydantic import ValidationError

    from keeper_manifest.core.domains.pam.epm_diff import compute_epm_policy_diff
    from keeper_manifest.core.errors import CapabilityError, SchemaError
    from keeper_manifest.core.schema import validate_manifest

    base_doc: dict[str, Any] = {
        "schema": "epm-policy.v1",
        "name": "synthetic",
        "policies": [{"uid_ref": "p.one", "name": "BlockSensitiveApp", "default_effect": "allow"}],
    }
    validate_manifest(base_doc)
    EpmPolicyManifestV1.model_validate(base_doc)

    unsupported_docs: list[dict[str, Any]] = [
        {
            **base_doc,
            "policies": [
                {
                    **base_doc["policies"][0],
                    "rules": [
                        {"name": "DenySensitive", "effect": "deny", "match_path": "/sensitive/*"}
                    ],
                }
            ],
        },
        {**base_doc, "default_policies": ["allow_listed_applications"]},
        {
            **base_doc,
            "policies": [{**base_doc["policies"][0], "applies_to_groups": ["developers"]}],
        },
        {
            **base_doc,
            "policies": [
                {
                    **base_doc["policies"][0],
                    "default_policy_category": "allow_listed_applications",
                }
            ],
        },
        {
            **base_doc,
            "policies": [{**base_doc["policies"][0], "audit_log": True}],
        },
        {
            **base_doc,
            "policies": [{**base_doc["policies"][0], "default_effect": "elevate"}],
        },
        {
            **base_doc,
            "policies": [{"uid_ref": "p.one", "name": "BadControl", "control": ["elevate"]}],
        },
    ]
    for bad_doc in unsupported_docs:
        with pytest.raises(SchemaError):
            validate_manifest(bad_doc)
        with pytest.raises(ValidationError):
            EpmPolicyManifestV1.model_validate(bad_doc)

    with pytest.raises(ValidationError):
        EpmPolicyManifestV1.model_validate(
            {
                "schema": "epm-policy.v1",
                "name": "conflict",
                "policies": [
                    {
                        "uid_ref": "p.one",
                        "name": "ConflictingEffects",
                        "control": ["allow"],
                        "default_effect": "deny",
                    }
                ],
            }
        )

    provider, _params = _provider(monkeypatch)
    for bad_after in (
        {
            "name": "BlockSensitiveApp",
            "default_effect": "allow",
            "rules": [{"name": "DenySensitive", "effect": "deny", "match_path": "/sensitive/*"}],
        },
        {"name": "GroupScoped", "applies_to_groups": ["developers"]},
        {"name": "CategoryScoped", "default_policy_category": "allow_listed_applications"},
        {"name": "AuditLogFlag", "audit_log": True},
        {"name": "ElevateDefault", "default_effect": "elevate"},
        {"name": "ElevateControl", "control": ["elevate"]},
        {"name": "ConflictingControl", "control": ["allow"], "default_effect": "deny"},
    ):
        bad_change = Change(
            kind=ChangeKind.CREATE,
            uid_ref="p.one",
            resource_type="epm_policy_rule",
            title="p.one",
            after=bad_after,
        )
        with pytest.raises(CapabilityError):
            provider.apply_epm_policy_plan(_plan(bad_change), dry_run=True)

    default_pol_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="default_policy.allow_listed_applications",
        resource_type="epm_default_policy",
        title="allow_listed_applications",
        after={"category": "allow_listed_applications"},
    )
    with pytest.raises(CapabilityError):
        provider.apply_epm_policy_plan(_plan(default_pol_change), dry_run=True)

    # Verify keeper-epm.v1 elevation_type compatibility remains intact.
    for elevation_type, expected_control in (
        ("auto", ["allow"]),
        ("approval", ["approval"]),
        ("denied", ["deny"]),
    ):
        epm_change = Change(
            kind=ChangeKind.CREATE,
            uid_ref=f"epm.{elevation_type}",
            resource_type="epm_policy",
            title=f"epm-{elevation_type}",
            after={"name": f"epm-{elevation_type}", "elevation_type": elevation_type},
        )
        outcomes = provider.apply_epm_policy_plan(_plan(epm_change), dry_run=True)
        assert outcomes[0].details["kwargs"]["control"] == expected_control

    model = EpmPolicyManifestV1.model_validate(base_doc)
    assert model.default_policies == ()
    changes = compute_epm_policy_diff(model, None)
    assert len(changes) == 1
    assert changes[0].after == {
        "uid_ref": "p.one",
        "name": "BlockSensitiveApp",
        "default_effect": "allow",
    }


def test_c1d_02_epm_policy_omitted_audit_default_preserved_across_create_update_and_cli_plan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from keeper_manifest.core.domains.pam.epm_diff import compute_epm_policy_diff
    from keeper_manifest.core.schema import validate_manifest

    minimal_doc = {
        "schema": "epm-policy.v1",
        "name": "synthetic",
        "policies": [{"uid_ref": "p.one", "name": "DefaultPolicy"}],
    }
    validate_manifest(minimal_doc)
    model = EpmPolicyManifestV1.model_validate(minimal_doc)
    assert model.policies[0].default_effect == "audit"

    # 1. CREATE preserves default_effect='audit' -> adapter emits control=['audit'].
    create_changes = compute_epm_policy_diff(model, None)
    assert len(create_changes) == 1
    assert create_changes[0].kind is ChangeKind.CREATE
    assert create_changes[0].after is not None
    assert create_changes[0].after.get("default_effect") == "audit"

    provider, params = _provider(monkeypatch)
    dry_create = provider.apply_epm_policy_plan(_plan(*create_changes), dry_run=True)
    assert dry_create[0].details["kwargs"]["control"] == ["audit"]

    add_calls: list[dict[str, Any]] = []

    class FakeAdd:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            assert params_arg is params
            add_calls.append(kwargs)

    _install_pedm_module(monkeypatch, add_command=FakeAdd)
    provider.apply_epm_policy_plan(_plan(*create_changes), dry_run=False)
    assert add_calls[0]["control"] == ["audit"]

    # 2. UPDATE when live control is ['allow'] vs omitted default_effect='audit'.
    pol_live_uid = "POLICY_LIVE_1_AAAAAAAA"
    update_changes = compute_epm_policy_diff(
        model,
        {"p.one": {"keeper_uid": pol_live_uid, "name": "DefaultPolicy", "control": ["allow"]}},
    )
    assert len(update_changes) == 1
    assert update_changes[0].kind is ChangeKind.UPDATE
    assert update_changes[0].keeper_uid == pol_live_uid
    assert update_changes[0].after is not None
    assert update_changes[0].after.get("default_effect") == "audit"

    edit_calls: list[dict[str, Any]] = []

    class FakeEdit:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            assert params_arg is params
            edit_calls.append(kwargs)

    _install_pedm_module(monkeypatch, edit_command=FakeEdit)
    _install_owned_pedm_plugin(monkeypatch, policy_uid=pol_live_uid, uid_ref="p.one")
    provider.apply_epm_policy_plan(_plan(*update_changes), dry_run=False)
    assert edit_calls[0]["policy"] == pol_live_uid
    assert edit_calls[0]["control"] == ["audit"]

    # 3. NOOP when live PedmPolicyListCommand returns controls='audit' via full CLI _build_plan.
    class FakeListAudit:
        def execute(self, _params_arg: object, **_kwargs: Any) -> str:
            return (
                f'[{{"policy_uid": "{pol_live_uid}", "policy_name": "DefaultPolicy", '
                '"policy_type": "elevation", "status": "enforce", "controls": "audit", '
                '"marker": {"manager": "keeper-manifest", "manifest": "synthetic", "uid_ref": "p.one"}}]'
            )

    _install_pedm_module(monkeypatch, list_command=FakeListAudit)
    monkeypatch.setattr(provider, "unsupported_capabilities", lambda _m: [], raising=False)
    manifest_yaml = """\
schema: epm-policy.v1
name: synthetic
policies:
  - uid_ref: p.one
    name: DefaultPolicy
"""
    noop_plan = _build_cli_plan(monkeypatch, tmp_path, manifest_yaml, provider)
    assert [c.kind for c in noop_plan.changes] == [ChangeKind.NOOP]

    # 4. UPDATE when live PedmPolicyListCommand returns controls='allow' via full CLI _build_plan.
    class FakeListAllow:
        def execute(self, _params_arg: object, **_kwargs: Any) -> str:
            return (
                f'[{{"policy_uid": "{pol_live_uid}", "policy_name": "DefaultPolicy", '
                '"policy_type": "elevation", "status": "enforce", "controls": "allow", '
                '"marker": {"manager": "keeper-manifest", "manifest": "synthetic", "uid_ref": "p.one"}}]'
            )

    _install_pedm_module(monkeypatch, list_command=FakeListAllow)
    drift_plan = _build_cli_plan(monkeypatch, tmp_path, manifest_yaml, provider)
    assert [c.kind for c in drift_plan.changes] == [ChangeKind.UPDATE]
    assert drift_plan.changes[0].after is not None
    assert drift_plan.changes[0].after.get("default_effect") == "audit"


def test_epm_collection_create_refuses_preexisting_or_ambiguous_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
        _epm_collection_uid_maps,
        _resolve_policy_collections,
    )

    provider, params = _provider(monkeypatch)
    setattr(params, "session_token", "tok-coll-create")  # pragma: allowlist secret
    pre_uid_1 = "COLL_PRE_1_AAAAAAAAAAA"
    pre_uid_2 = "COLL_PRE_2_AAAAAAAAAAA"
    collections_store = [
        types.SimpleNamespace(
            collection_uid=pre_uid_1,
            collection_type=102,
            collection_data={"Name": "dup-wl"},
        ),
        types.SimpleNamespace(
            collection_uid=pre_uid_2,
            collection_type=102,
            collection_data={"Name": "dup-wl"},
        ),
    ]
    add_calls: list[dict[str, Any]] = []
    modify_calls: list[Any] = []

    class FakeCollAdd:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            add_calls.append(kwargs)

    class FakePlugin:
        collections = types.SimpleNamespace(get_all_entities=lambda: list(collections_store))
        policies = types.SimpleNamespace(get_all_entities=lambda: [])

        def sync_down(self) -> None:
            return None

        def modify_collections(self, **kwargs: Any) -> Any:
            modify_calls.append(kwargs)
            return types.SimpleNamespace(add=[], update=[], remove=[])

    _install_pedm_module(monkeypatch)
    sys.modules["keepercommander.commands.pedm.pedm_admin"].PedmCollectionAddCommand = FakeCollAdd  # type: ignore[attr-defined]
    pedm_pkg = types.ModuleType("keepercommander.pedm")
    admin_plugin_mod = types.ModuleType("keepercommander.pedm.admin_plugin")
    admin_plugin_mod.get_pedm_plugin = lambda _p: FakePlugin()  # type: ignore[attr-defined]
    pedm_pkg.admin_plugin = admin_plugin_mod  # type: ignore[attr-defined]
    sys.modules["keepercommander"].pedm = pedm_pkg  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.pedm", pedm_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm.admin_plugin", admin_plugin_mod)

    # 1. _epm_collection_uid_maps tracks list[str], and _resolve_policy_collections refuses >1 match.
    name_map, _ = _epm_collection_uid_maps(params, sync=False)
    assert name_map["dup-wl"] == [pre_uid_1, pre_uid_2]
    change_ref = Change(
        kind=ChangeKind.CREATE,
        uid_ref="pol.1",
        resource_type="epm_policy",
        title="pol.1",
        after={"name": "pol.1"},
    )
    with pytest.raises(CapabilityError, match="ambiguous"):
        _resolve_policy_collections(
            ["dup-wl"],
            params=params,
            batch_collection_uids={},
            manifest_source={},
            change=change_ref,
        )

    # 2. Collection CREATE refuses pre-existing collection name before mutating or stamping marker.
    wl_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="wl.dup",
        resource_type="epm_watchlist",
        title="dup-wl",
        after={"name": "dup-wl", "policy_type": "allowlist", "entries": ["/usr/bin/id"]},
    )
    with pytest.raises(CapabilityError, match="already exists"):
        provider.apply_epm_policy_plan(_plan(wl_change))
    assert add_calls == []
    assert modify_calls == []

    # 3. Collection CREATE whose PedmCollectionAddCommand yields 0 new UIDs after sync fails closed.
    no_new_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="wl.ghost",
        resource_type="epm_watchlist",
        title="ghost-wl",
        after={"name": "ghost-wl", "policy_type": "allowlist", "entries": ["/usr/bin/id"]},
    )
    with pytest.raises(CapabilityError, match="expected exactly 1 new collection UID"):
        provider.apply_epm_policy_plan(_plan(no_new_change))
    assert modify_calls == []


def test_epm_policy_create_refuses_name_fallback_on_dup_preexisting_assign_and_foreign_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
        _lookup_policy_uid_by_name,
        _write_epm_policy_marker,
    )

    provider, params = _provider(monkeypatch)
    setattr(params, "session_token", "tok-pol-create")  # pragma: allowlist secret
    pre_pol_uid = "POL_PRE_EXIST_AAAAAAAA"
    dup_pol_uid = "POL_DUP_EXIST_AAAAAAAA"
    assign_calls: list[dict[str, Any]] = []

    class FakeAddNoStdout:
        def execute(self, _p: Any, **_kw: Any) -> None:
            return None

    class FakeAssign:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            assign_calls.append(kwargs)

    rows_holder: list[list[dict[str, Any]]] = [
        [{"policy_uid": pre_pol_uid, "policy_name": "SharedPol"}]
    ]

    class FakeList:
        def execute(self, _p: Any, **_kw: Any) -> str:
            return __import__("json").dumps(rows_holder[0])

    _install_pedm_module(monkeypatch, add_command=FakeAddNoStdout, list_command=FakeList)
    sys.modules["keepercommander.commands.pedm.pedm_admin"].PedmPolicyAssignCommand = FakeAssign  # type: ignore[attr-defined]

    # 1. Pre-existing policy with same name cannot be adopted by fallback after PedmPolicyAddCommand.
    pol_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="pol.shared",
        resource_type="epm_policy_rule",
        title="SharedPol",
        after={"name": "SharedPol", "policy_type": "command", "control": ["justify"]},
    )
    with pytest.raises(CapabilityError, match="pre-existing policy UID"):
        provider.apply_epm_policy_plan(_plan(pol_change))

    # 2. Duplicate display names in _lookup_policy_uid_by_name fail closed.
    rows_holder[0] = [
        {"policy_uid": pre_pol_uid, "policy_name": "SharedPol"},
        {"policy_uid": dup_pol_uid, "policy_name": "SharedPol"},
    ]
    with pytest.raises(CapabilityError, match="ambiguous"):
        _lookup_policy_uid_by_name(params, "SharedPol")

    # 3. No created UID + explicit collections refuses display-name assign fallback.
    rows_holder[0] = []
    assign_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="pol.no-uid",
        resource_type="epm_policy_rule",
        title="NoUidPol",
        after={
            "name": "NoUidPol",
            "policy_type": "command",
            "control": ["justify"],
            "collections": ["*"],
        },
    )
    with pytest.raises(CapabilityError, match="refusing display-name fallback"):
        provider.apply_epm_policy_plan(_plan(assign_change))
    assert assign_calls == []

    # 4. _write_epm_policy_marker refuses overwriting a foreign manifest's marker.
    foreign_entity = types.SimpleNamespace(
        policy_uid=pre_pol_uid,
        admin_data={
            "keeper_manifest_marker": {
                "manager": "keeper-manifest",
                "manifest": "other-manifest",
                "uid_ref": "other.pol",
            }
        },
        data={},
        policy_key=b"k" * 32,
    )

    class FakePluginForeign:
        policies = types.SimpleNamespace(
            get_entity=lambda uid: foreign_entity if uid == pre_pol_uid else None,
            get_all_entities=lambda: [foreign_entity],
        )

        def sync_down(self) -> None:
            return None

    kc_api = types.ModuleType("keepercommander.api")
    kc_crypto = types.ModuleType("keepercommander.crypto")
    kc_utils = types.ModuleType("keepercommander.utils")
    kc_pedm = types.ModuleType("keepercommander.pedm")
    kc_admin_plugin = types.ModuleType("keepercommander.pedm.admin_plugin")
    kc_proto = types.ModuleType("keepercommander.proto")
    kc_pb2 = types.ModuleType("keepercommander.proto.pedm_pb2")
    kc_admin_plugin.get_pedm_plugin = lambda _p: FakePluginForeign()  # type: ignore[attr-defined]
    kc_pedm.admin_plugin = kc_admin_plugin  # type: ignore[attr-defined]
    kc_proto.pedm_pb2 = kc_pb2  # type: ignore[attr-defined]
    for name, mod in {
        "keepercommander.api": kc_api,
        "keepercommander.crypto": kc_crypto,
        "keepercommander.utils": kc_utils,
        "keepercommander.pedm": kc_pedm,
        "keepercommander.pedm.admin_plugin": kc_admin_plugin,
        "keepercommander.proto": kc_proto,
        "keepercommander.proto.pedm_pb2": kc_pb2,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)

    with pytest.raises(CapabilityError, match="different manager or manifest"):
        _write_epm_policy_marker(
            params,
            pre_pol_uid,
            {"manager": "keeper-manifest", "manifest": "mine", "uid_ref": "pol.mine"},
        )


@pytest.mark.parametrize(
    ("admin_data", "data"),
    [
        ('{"keeper_manifest_marker":{"manager":"terraform","manifest":"tf-prod"}}', {}),
        ({}, '{"keeper_manifest_marker":{"manager":"terraform","manifest":"tf-prod"}}'),
        ("not-valid-json", {}),
        ({}, "not-valid-json"),
        ({"keeper_manifest_marker": {"manager": "keeper-manifest"}}, {}),
        ({"keeper_manifest_marker": {"manager": "keeper-manifest", "manifest": ""}}, {}),
        ({}, {"PolicyName": "P1", "keeper_manifest_marker": {"manager": "keeper-manifest"}}),
        (
            {"keeper_manifest_marker": {"manager": "keeper-manifest", "manifest": "mine"}},
            {
                "PolicyName": "P1",
                "keeper_manifest_marker": {"manager": "terraform", "manifest": "tf-prod"},
            },
        ),
        (
            {"keeper_manifest_marker": {"manager": "keeper-manifest", "manifest": "mine"}},
            {
                "PolicyName": "P1",
                "keeper_manifest_marker": {"manager": "keeper-manifest", "manifest": "other"},
            },
        ),
    ],
)
def test_write_epm_policy_marker_refuses_foreign_corrupt_or_empty_manifest_in_either_field(
    monkeypatch: pytest.MonkeyPatch,
    admin_data: Any,
    data: Any,
) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
        _write_epm_policy_marker,
    )

    provider, params = _provider(monkeypatch)
    _ = provider
    setattr(params, "session_token", "tok-marker-check")  # pragma: allowlist secret
    pol_uid = "POL_MARKER_CHECK_AAAAA"
    entity = types.SimpleNamespace(
        policy_uid=pol_uid,
        admin_data=admin_data,
        data=data,
        policy_key=b"k" * 32,
    )
    router_calls: list[Any] = []

    class FakePlugin:
        policies = types.SimpleNamespace(
            get_entity=lambda uid: entity if uid == pol_uid else None,
            get_all_entities=lambda: [entity],
        )

        def sync_down(self) -> None:
            return None

    kc_api = types.ModuleType("keepercommander.api")
    kc_api.execute_router = lambda *a, **kw: router_calls.append((a, kw))  # type: ignore[attr-defined]
    kc_crypto = types.ModuleType("keepercommander.crypto")
    kc_crypto.encrypt_aes_v2 = lambda raw, _key: raw  # type: ignore[attr-defined]
    kc_utils = types.ModuleType("keepercommander.utils")
    kc_utils.base64_url_decode = lambda val: val.encode("utf-8")  # type: ignore[attr-defined]
    kc_pedm = types.ModuleType("keepercommander.pedm")
    kc_admin_plugin = types.ModuleType("keepercommander.pedm.admin_plugin")
    kc_admin_plugin.get_pedm_plugin = lambda _p: FakePlugin()  # type: ignore[attr-defined]
    kc_pedm.admin_plugin = kc_admin_plugin  # type: ignore[attr-defined]
    kc_proto = types.ModuleType("keepercommander.proto")
    kc_pb2 = types.ModuleType("keepercommander.proto.pedm_pb2")
    kc_pb2.PolicyRequest = lambda: types.SimpleNamespace(updatePolicy=[])  # type: ignore[attr-defined]
    kc_pb2.PolicyUpdate = lambda: types.SimpleNamespace()  # type: ignore[attr-defined]
    kc_pb2.PedmStatusResponse = object  # type: ignore[attr-defined]
    kc_proto.pedm_pb2 = kc_pb2  # type: ignore[attr-defined]
    for name, mod in {
        "keepercommander.api": kc_api,
        "keepercommander.crypto": kc_crypto,
        "keepercommander.utils": kc_utils,
        "keepercommander.pedm": kc_pedm,
        "keepercommander.pedm.admin_plugin": kc_admin_plugin,
        "keepercommander.proto": kc_proto,
        "keepercommander.proto.pedm_pb2": kc_pb2,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)

    with pytest.raises(CapabilityError):
        _write_epm_policy_marker(
            params,
            pol_uid,
            {"manager": "keeper-manifest", "manifest": "mine", "uid_ref": "pol.mine"},
        )
    assert router_calls == []


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: __import__(
            "keeper_manifest.core.errors", fromlist=["CapabilityError"]
        ).CapabilityError(reason="plugin denied", resource_type="epm_collection"),
        lambda: ImportError("no plugin"),
        lambda: AttributeError("missing collections"),
        lambda: TypeError("bad type"),
        lambda: ValueError("bad json"),
    ],
)
def test_epm_create_pre_snapshots_fail_closed_with_capability_error(
    monkeypatch: pytest.MonkeyPatch,
    exc_factory: Any,
) -> None:
    from keeper_manifest.core.errors import CapabilityError

    provider, params = _provider(monkeypatch)
    setattr(params, "session_token", "tok-fail-closed")  # pragma: allowlist secret

    add_calls: list[dict[str, Any]] = []

    class FakeCollAdd:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            add_calls.append(kwargs)

    class FakeCollListFail:
        def execute(self, _p: Any, **_kw: Any) -> str:
            raise exc_factory()

    class FakePolAdd:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            add_calls.append(kwargs)

    class FakePolListFail:
        def execute(self, _p: Any, **_kw: Any) -> str:
            raise exc_factory()

    class FailingPlugin:
        def sync_down(self) -> None:
            raise exc_factory()

        collections = types.SimpleNamespace(
            get_all_entities=lambda: (_ for _ in ()).throw(exc_factory())
        )
        policies = types.SimpleNamespace(
            get_all_entities=lambda: (_ for _ in ()).throw(exc_factory())
        )

    _install_pedm_module(monkeypatch, add_command=FakePolAdd, list_command=FakePolListFail)
    sys.modules["keepercommander.commands.pedm.pedm_admin"].PedmCollectionAddCommand = FakeCollAdd  # type: ignore[attr-defined]
    sys.modules[
        "keepercommander.commands.pedm.pedm_admin"
    ].PedmCollectionListCommand = FakeCollListFail  # type: ignore[attr-defined]

    kc_pedm = types.ModuleType("keepercommander.pedm")
    kc_admin_plugin = types.ModuleType("keepercommander.pedm.admin_plugin")
    kc_admin_plugin.get_pedm_plugin = lambda _p: FailingPlugin()  # type: ignore[attr-defined]
    kc_pedm.admin_plugin = kc_admin_plugin  # type: ignore[attr-defined]
    sys.modules["keepercommander"].pedm = kc_pedm  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.pedm", kc_pedm)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm.admin_plugin", kc_admin_plugin)

    wl_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="wl.fail",
        resource_type="epm_watchlist",
        title="wl-fail",
        after={"name": "wl-fail", "policy_type": "allowlist", "entries": ["/usr/bin/id"]},
    )
    with pytest.raises(CapabilityError):
        provider.apply_epm_policy_plan(_plan(wl_change))

    pol_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="pol.fail",
        resource_type="epm_policy_rule",
        title="pol-fail",
        after={"name": "pol-fail", "policy_type": "command", "control": ["justify"]},
    )
    with pytest.raises(CapabilityError):
        provider.apply_epm_policy_plan(_plan(pol_change))

    assert add_calls == []


def test_epm_manifest_watchlist_name_maps_rejects_duplicate_names_and_uid_refs() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
        _epm_manifest_watchlist_name_maps,
        _normalize_discovered_collection_refs,
    )

    with pytest.raises(CapabilityError, match="ambiguous duplicate EPM watchlist name"):
        _epm_manifest_watchlist_name_maps(
            {
                "watchlists": [
                    {"uid_ref": "wl.1", "name": "dup-wl"},
                    {"uid_ref": "wl.2", "name": "dup-wl"},
                ]
            }
        )

    with pytest.raises(CapabilityError, match="ambiguous duplicate EPM watchlist name"):
        _epm_manifest_watchlist_name_maps(
            {
                "watchlists": [
                    {"uid_ref": "wl.1", "name": "Prod"},
                    {"uid_ref": "wl.2", "name": " prod "},
                ]
            }
        )

    with pytest.raises(CapabilityError, match="duplicate EPM watchlist uid_ref"):
        _epm_manifest_watchlist_name_maps(
            {
                "watchlists": [
                    {"uid_ref": "wl.1", "name": "wl-one"},
                    {"uid_ref": "wl.1", "name": "wl-two"},
                ]
            }
        )

    uid_ref_to_name, name_to_uid_ref = _epm_manifest_watchlist_name_maps(
        {"watchlists": [{"uid_ref": "wl.prod", "name": "Prod"}]}
    )
    assert uid_ref_to_name == {"wl.prod": "Prod"}
    assert _normalize_discovered_collection_refs(
        ["COLL_UID_1"],
        uid_to_name={"COLL_UID_1": "Prod"},
        name_to_uid_ref=name_to_uid_ref,
        desired_refs={"wl.prod"},
    ) == ["wl.prod"]


def test_rotation_ref_resolver_rejects_duplicate_plan_title_on_fallback_only() -> None:
    from keeper_manifest.providers._commander_cli_builders import _RotationRefResolver

    c1 = Change(ChangeKind.NOOP, "u1", "pamUser", "svc", keeper_uid="UID1")
    c2 = Change(ChangeKind.CREATE, "u2", "pamUser", "svc")
    resolver = _RotationRefResolver(plan=Plan("m", [c1, c2], ["u1", "u2"]), live_records=[])

    # Exact uid_ref lookup still succeeds when two nested pamUsers share a title.
    assert resolver.plan_change(uid_ref="u1", title="svc", resource_type="pamUser") is c1
    assert resolver.plan_change(uid_ref="u2", title="svc", resource_type="pamUser") is c2

    # Title-only fallback refuses ambiguous collision instead of LWW overwrite.
    with pytest.raises(ValueError, match="duplicate plan match"):
        resolver.plan_change(uid_ref=None, title="svc", resource_type="pamUser")
