"""CommanderCliProvider keeper-scim.v1 apply (ScimPushCommand) tests."""

from __future__ import annotations

import importlib
import json
import sys
import types
from pathlib import Path
from typing import Any

import click
import pytest

import keeper_manifest.providers._commander_mixins.enterprise as enterprise_mixin
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_scim import ScimManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.scim_diff import compute_scim_diff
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
        manifest_name="scim-apply-test",
        changes=list(changes),
        order=[c.uid_ref or "" for c in changes],
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = types.SimpleNamespace(
        enterprise={"scims": [{"scim_id": 777, "node_id": 55, "status": "ACTIVE"}]}
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider


def _install_scim_command_module(
    monkeypatch: pytest.MonkeyPatch,
    command_cls: type[Any],
    *,
    list_command_cls: type[Any] | None = None,
) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    scim_module = types.ModuleType("keepercommander.commands.scim")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])
    setattr(keepercommander_module, "commands", commands_module)
    scim_module.ScimPushCommand = command_cls
    if list_command_cls is not None:
        scim_module.ScimListCommand = list_command_cls
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.scim", scim_module)


def test_mock_provider_discover_scim_endpoints_returns_empty_dict() -> None:
    provider = MockProvider()

    assert (
        provider.discover_scim_endpoints(
            ScimManifestV1.model_validate(
                {
                    "schema": "keeper-scim.v1",
                    "name": "scim",
                    "endpoints": [{"node_id": "55"}],
                }
            )
        )
        == {}
    )


def test_discover_scim_endpoints_parses_list_json(monkeypatch: pytest.MonkeyPatch) -> None:
    params = object()
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakeScimListCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> str:
            calls.append((params_arg, kwargs))
            return json.dumps(
                [
                    {
                        "scim_id": 123,
                        "node_name": "Root",
                        "node_id": 55,
                        "prefix": "acme-",
                        "status": "active",
                    }
                ]
            )

    class FakeScimPushCommand:
        def execute(self, _params: object, **_kwargs: Any) -> None:
            raise AssertionError("push command must not run during discover")

    _install_scim_command_module(
        monkeypatch,
        FakeScimPushCommand,
        list_command_cls=FakeScimListCommand,
    )
    monkeypatch.setattr(enterprise_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    live = provider.discover_scim_endpoints(
        ScimManifestV1.model_validate(
            {
                "schema": "keeper-scim.v1",
                "name": "scim",
                "endpoints": [{"node_id": "55"}],
            }
        )
    )

    assert calls == [(params, {"format": "json"})]
    assert live == {
        "123": {
            "scim_id": 123,
            "node_name": "Root",
            "node_id": 55,
            "prefix": "acme-",
            "status": "active",
        }
    }


def test_scim_diff_noops_when_endpoint_readback_matches() -> None:
    manifest = ScimManifestV1.model_validate(
        {
            "schema": "keeper-scim.v1",
            "name": "scim",
            "endpoints": [{"uid_ref": "ep.root", "node_id": "55", "prefix": "acme-"}],
        }
    )

    changes = compute_scim_diff(
        manifest,
        {"123": {"scim_id": 123, "node_id": "55", "prefix": "acme-"}},
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.NOOP
    assert changes[0].keeper_uid == "123"


def test_scim_diff_updates_when_endpoint_readback_inactive() -> None:
    manifest = ScimManifestV1.model_validate(
        {
            "schema": "keeper-scim.v1",
            "name": "scim",
            "endpoints": [{"uid_ref": "ep.root", "node_id": "55", "prefix": "acme-"}],
        }
    )

    changes = compute_scim_diff(
        manifest,
        {
            "123": {
                "scim_id": 123,
                "node_id": "55",
                "prefix": "acme-",
                "active": False,
            }
        },
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].before["active"] is False


def test_plan_uses_scim_discover_snapshot(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class Provider:
        def discover_scim_endpoints(self, manifest_source: object) -> dict[str, object]:
            assert isinstance(manifest_source, ScimManifestV1)
            return {"123": {"scim_id": 123, "node_id": "55", "prefix": "acme-"}}

        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

    plan = _build_cli_plan(
        monkeypatch,
        tmp_path,
        """
schema: keeper-scim.v1
name: scim
endpoints:
  - uid_ref: ep.root
    node_id: "55"
    prefix: acme-
""",
        Provider(),
    )

    assert len(plan.changes) == 1
    assert plan.changes[0].kind is ChangeKind.NOOP
    assert plan.changes[0].keeper_uid == "123"


def test_apply_scim_plan_push_dry_run_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="scim.push:n1",
            resource_type="scim_push",
            title="scim push n1",
            before={},
            after={
                "node_id": "node-123",
                "push_type": "all",
                "source": "record",
            },
            manifest_name="scim-apply-test",
        )
    )
    out = provider.apply_scim_plan(plan, dry_run=True)
    assert len(out) == 1
    assert out[0].action == "update"
    assert out[0].details.get("dry_run") is True
    assert out[0].details.get("push_type") == "all"


def test_apply_scim_plan_push_missing_node_id_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="scim.push",
            resource_type="scim_push",
            title="scim push",
            before={},
            after={"source": "record"},
            manifest_name="scim-apply-test",
        )
    )
    with pytest.raises(CapabilityError, match="node_id"):
        provider.apply_scim_plan(plan, dry_run=False)


def test_apply_scim_plan_push_invokes_commander_scim_push(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[object, dict[str, Any]]] = []

    class FakeScimPushCommand:
        def execute(self, params: object, **kwargs: Any) -> None:
            calls.append((params, kwargs))

    _install_scim_command_module(monkeypatch, FakeScimPushCommand)
    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="ep1",
            resource_type="scim_push",
            title="push",
            keeper_uid="777",
            before={},
            after={
                "node_id": "55",
                "push_type": "users",
                "source": "ad",
                "creds_record_uid": "AD-CREDS-1",
            },
            manifest_name="m",
        )
    )
    provider.apply_scim_plan(plan, dry_run=False)
    assert len(calls) == 1
    assert calls[0][1]["target"] == "777"
    assert calls[0][1]["source"] == "ad"
    assert calls[0][1]["record"] == "AD-CREDS-1"
    assert calls[0][1]["auto_approve"] == "off"
    assert calls[0][1]["dry_run"] is False


def test_apply_scim_plan_structural_rows_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """Structural rows (node/role/team/user) must produce create/update outcomes in dry_run."""
    provider = _provider(monkeypatch)
    changes = [
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="n1",
            resource_type="scim_node",
            title="Eng",
            before={},
            after={"name": "Eng"},
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="r1",
            resource_type="scim_role",
            title="Admin",
            before={},
            after={"name": "Admin"},
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="t1",
            resource_type="scim_team",
            title="Core",
            before={},
            after={"name": "Core"},
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="u1",
            resource_type="scim_user",
            title="alice@acme.com",
            before={},
            after={"email": "alice@acme.com"},
            manifest_name="m",
        ),
    ]
    plan = _plan(*changes)
    out = provider.apply_scim_plan(plan, dry_run=True)
    assert len(out) == 4
    assert all(o.action == "create" for o in out)
    assert all(o.details.get("dry_run") is True for o in out)
    resource_types = {o.uid_ref for o in out}
    assert resource_types == {"n1", "r1", "t1", "u1"}


def test_apply_scim_plan_unsupported_resource_type_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown plan rows must still fail closed with an explicit resource_type message."""
    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="z1",
            resource_type="scim_custom_placeholder",
            title="?",
            before={},
            after={},
            manifest_name="m",
        ),
    )
    with pytest.raises(CapabilityError, match="unsupported resource_type"):
        provider.apply_scim_plan(plan, dry_run=False)


def test_apply_scim_plan_mixed_push_and_structural_dry_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mixed manifest (structural + push) should produce all EXIT_CHANGES in dry_run."""
    provider = _provider(monkeypatch)
    changes = [
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="n1",
            resource_type="scim_node",
            title="Eng",
            before={},
            after={"name": "Eng"},
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="ep1",
            resource_type="scim_push",
            title="push",
            before={},
            after={"node_id": "55", "push_type": "all"},
            manifest_name="m",
        ),
    ]
    plan = _plan(*changes)
    out = provider.apply_scim_plan(plan, dry_run=True)
    assert len(out) == 2
    actions = {o.uid_ref: o.action for o in out}
    assert actions["n1"] == "create"
    assert actions["ep1"] == "update"
