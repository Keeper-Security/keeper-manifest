"""Commander readback tests for ``keeper-policy.v1`` role enforcements."""

from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_policy import (
    IP_ALLOWLIST_POLICY,
    PASSWORD_POLICY,
    SHARING_POLICY,
    PasswordPolicy,
    PolicyManifestV1,
    compute_policy_diff,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider

cli_main = importlib.import_module("keeper_manifest.cli.main")


def _build_cli_plan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    manifest_text: str,
    provider: object,
):
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text(manifest_text)
    monkeypatch.setattr(cli_main, "_make_provider", lambda *args, **kwargs: provider)
    with click.Context(cli_main.main) as ctx:
        cli_main.dispatch_main(ctx, "commander", None)
        return cli_main._build_plan(ctx, manifest_path, allow_delete=False)


def test_mock_provider_discover_policies_returns_empty_dict() -> None:
    provider = MockProvider()

    assert (
        provider.discover_policies(
            PolicyManifestV1(
                name="policy",
                password_policies=(
                    PasswordPolicy(
                        uid_ref="pw.admin",
                        name="admin password",
                        role_uid_ref="keeper-enterprise:roles:admin",
                        min_length=20,
                    ),
                ),
            )
        )
        == {}
    )


def test_discover_policies_reads_role_enforcements_from_enterprise_params() -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = SimpleNamespace(
        enterprise={
            "role_enforcements": [
                {
                    "role_id": 123,
                    "enforcements": {
                        "master_password_minimum_length": 20,
                        "master_password_minimum_digits": 4,
                    },
                }
            ]
        }
    )
    provider._get_keeper_params = lambda: params  # type: ignore[method-assign]
    provider._with_keeper_session_refresh = lambda operation: operation()  # type: ignore[method-assign]

    live = provider.discover_policies(PolicyManifestV1(name="policy"))

    assert live == {
        "123": {
            "master_password_minimum_length": 20,
            "master_password_minimum_digits": 4,
        }
    }


def test_discover_policies_hydrates_enterprise_before_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    hydrated: list[object] = []
    params = SimpleNamespace(enterprise=None)
    provider._get_keeper_params = lambda: params  # type: ignore[method-assign]
    provider._with_keeper_session_refresh = lambda operation: operation()  # type: ignore[method-assign]

    api_mod = types.ModuleType("keepercommander.api")

    def query_enterprise(command_params: object) -> None:
        hydrated.append(command_params)
        setattr(
            command_params,
            "enterprise",
            {
                "role_enforcements": [
                    {
                        "role_id": 55,
                        "enforcements": {"require_two_factor": True},
                    }
                ]
            },
        )

    api_mod.query_enterprise = query_enterprise
    keepercommander_mod = types.ModuleType("keepercommander")
    setattr(keepercommander_mod, "__path__", [])
    keepercommander_mod.api = api_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)

    live = provider.discover_policies(PolicyManifestV1(name="policy"))

    assert hydrated == [params]
    assert live == {"55": {"require_two_factor": True}}


def test_policy_diff_noops_against_role_enforcement_readback() -> None:
    manifest = PolicyManifestV1(
        name="policy",
        password_policies=(
            PasswordPolicy(
                uid_ref="pw.admin",
                name="admin password",
                role_uid_ref="keeper-enterprise:roles:123",
                min_length=20,
                min_digits=4,
            ),
        ),
    )

    changes = compute_policy_diff(
        manifest,
        {
            "123": {
                "master_password_minimum_length": 20,
                "master_password_minimum_digits": 4,
            }
        },
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP
    assert changes[0].before["min_length"] == 20
    assert changes[0].before["min_digits"] == 4


def test_plan_uses_policy_discover_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_policies(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, PolicyManifestV1)
            return {
                "123": {
                    "master_password_minimum_length": 20,
                    "master_password_minimum_digits": 4,
                }
            }

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: keeper-policy.v1
name: policy
password_policies:
  - uid_ref: pw.admin
    name: admin password
    role_uid_ref: keeper-enterprise:roles:123
    min_length: 20
    min_digits: 4
""",
        Provider(),
    )

    assert len(plan.changes) == 1
    assert plan.changes[0].kind is ChangeKind.NOOP


def test_policy_role_enforcement_apply_warms_enterprise_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """EnterpriseRoleCommand assumes params.enterprise is hydrated."""

    calls: list[str] = []
    executed: list[dict[str, Any]] = []
    params = SimpleNamespace(enterprise=None)

    class EnterpriseRoleCommand:
        def execute(self, command_params: object, **kwargs: Any) -> None:
            calls.append("enterprise-role")
            if getattr(command_params, "enterprise", None) is None:
                raise TypeError("argument of type 'NoneType' is not a container or iterable")
            executed.append(dict(kwargs))

    enterprise_mod = types.ModuleType("keepercommander.commands.enterprise")
    enterprise_mod.EnterpriseRoleCommand = EnterpriseRoleCommand
    commands_mod = types.ModuleType("keepercommander.commands")
    setattr(commands_mod, "__path__", [])
    commands_mod.enterprise = enterprise_mod  # type: ignore[attr-defined]

    api_mod = types.ModuleType("keepercommander.api")

    def query_enterprise(command_params: object) -> None:
        calls.append("query_enterprise")
        setattr(
            command_params,
            "enterprise",
            {
                "roles": [
                    {"role_id": 7, "data": {"displayname": "Admins"}},
                ],
                "role_enforcements": [],
            },
        )

    api_mod.query_enterprise = query_enterprise

    keepercommander_mod = types.ModuleType("keepercommander")
    setattr(keepercommander_mod, "__path__", [])
    keepercommander_mod.commands = commands_mod  # type: ignore[attr-defined]
    keepercommander_mod.api = api_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._get_keeper_params = lambda: params  # type: ignore[method-assign]
    provider._with_keeper_session_refresh = lambda fn, *a, **kw: fn(*a, **kw)  # type: ignore[method-assign]

    provider._apply_role_enforcements("Admins", ["master_password_minimum_length:20"])

    assert calls == ["query_enterprise", "enterprise-role"]
    assert executed == [
        {
            "role": ["Admins"],
            "enforcements": ["master_password_minimum_length:20"],
            "force": True,
        }
    ]


def test_policy_role_enforcement_apply_fails_closed_without_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    params = SimpleNamespace(enterprise=None)

    class EnterpriseRoleCommand:
        def execute(self, _command_params: object, **_kwargs: Any) -> None:
            calls.append("enterprise-role")

    enterprise_mod = types.ModuleType("keepercommander.commands.enterprise")
    enterprise_mod.EnterpriseRoleCommand = EnterpriseRoleCommand
    commands_mod = types.ModuleType("keepercommander.commands")
    setattr(commands_mod, "__path__", [])
    commands_mod.enterprise = enterprise_mod  # type: ignore[attr-defined]

    api_mod = types.ModuleType("keepercommander.api")

    def query_enterprise(_command_params: object) -> None:
        calls.append("query_enterprise")

    api_mod.query_enterprise = query_enterprise

    keepercommander_mod = types.ModuleType("keepercommander")
    setattr(keepercommander_mod, "__path__", [])
    keepercommander_mod.commands = commands_mod  # type: ignore[attr-defined]
    keepercommander_mod.api = api_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._get_keeper_params = lambda: params  # type: ignore[method-assign]
    provider._with_keeper_session_refresh = lambda fn, *a, **kw: fn(*a, **kw)  # type: ignore[method-assign]

    with pytest.raises(CapabilityError, match="params.enterprise unset"):
        provider._apply_role_enforcements("Admins", ["master_password_minimum_length:20"])

    assert calls == ["query_enterprise"]


def test_policy_apply_non_audit_create_update_delete_enforcement_flags() -> None:
    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = SimpleNamespace(
        enterprise={
            "enterprise_id": 999,
            "roles": [{"role_id": 7, "data": {"displayname": "Admins"}}],
        },
        record_cache={},
        record_owner_cache={},
    )
    title = ent_mod._enterprise_sidecar_title(params, "policy")
    params.record_cache["SC_1"] = {
        "data_unencrypted": json.dumps(
            {
                "type": "general",
                "title": title,
                "notes": json.dumps(
                    {
                        "kind": "km_sidecar_index",
                        "family": "keeper-enterprise.v1",
                        "enterprise_id": "999",
                        "manifest": "policy",
                        "managed": {
                            "nodes": {},
                            "roles": {
                                "7": {
                                    "uid_ref": "Admins",
                                    "keeper_uid": "7",
                                    "name": "Admins",
                                    "marker": encode_marker(
                                        uid_ref="Admins",
                                        manifest="policy",
                                        resource_type="enterprise_role",
                                        last_applied_at="",
                                    ),
                                }
                            },
                            "teams": {},
                            "users": {},
                        },
                    }
                ),
            }
        )
    }
    params.record_owner_cache["SC_1"] = SimpleNamespace(owner=True, account="self")
    provider._get_keeper_params = lambda: params  # type: ignore[method-assign]
    calls: list[tuple[str, list[str]]] = []
    provider._apply_role_enforcements = (  # type: ignore[method-assign]
        lambda role, flags: calls.append((role, list(flags)))
    )
    plan = Plan(
        "policy",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="pw.create",
                resource_type=PASSWORD_POLICY,
                title="Password Create",
                after={
                    "role_name": "Admins",
                    "min_length": 20,
                    "allow_alternate_passwords": False,
                },
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="sharing.update",
                resource_type=SHARING_POLICY,
                title="Sharing Update",
                after={"role_id": "7", "restrict_all": True},
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="ip.delete",
                resource_type=IP_ALLOWLIST_POLICY,
                title="IP Delete",
                before={"role_uid_ref": "keeper-enterprise:roles:Admins"},
            ),
        ],
        ["pw.create", "sharing.update", "ip.delete"],
    )

    outcomes = provider.apply_policy_plan(plan, dry_run=False)

    assert [outcome.action for outcome in outcomes] == ["create", "update", "delete"]
    assert calls == [
        (
            "7",
            [
                "master_password_minimum_length:20",
                "allow_alternate_passwords:false",
            ],
        ),
        ("7", ["restrict_sharing_all:true"]),
        (
            "7",
            [
                "restrict_ip_addresses:",
                "restrict_vault_ip_addresses:",
                "tip_zone_restrict_allowed_ip_ranges:",
                "restrict_ip_autoapproval:",
                "ip_gold_list:",
                "country_list:",
            ],
        ),
    ]
