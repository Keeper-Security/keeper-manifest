"""Coverage for gateway-ha.v1 diff and mock apply paths."""

from __future__ import annotations

import importlib
import json
import sys
import types
from pathlib import Path
from typing import Any

import click
import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.gateway_ha_diff import compute_gateway_ha_diff
from keeper_manifest.core.models_gateway_ha import GATEWAY_HA_FAMILY, GatewayHaManifestV1
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_handlers.gateway_ha import GatewayHaHandler
from keeper_manifest.providers._commander_mixins import gateway_ha as gateway_ha_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider

cli_main = importlib.import_module("keeper_manifest.cli.main")


class _Renderer:
    def render_plan(self, _plan: object) -> str:
        return "PLAN"

    def render_diff(self, _plan: object) -> str:
        return "DIFF"


class _RawPlan(Plan):
    """Expose non-actionable rows to branch-focused provider tests."""

    def ordered(self) -> list[Change]:
        return list(self.changes)


def _manifest(**overrides: Any) -> GatewayHaManifestV1:
    data: dict[str, Any] = {"schema": GATEWAY_HA_FAMILY, "name": "edge-ha"}
    data.update(overrides)
    return GatewayHaManifestV1.model_validate(data)


def _commander_provider(monkeypatch: pytest.MonkeyPatch) -> tuple[CommanderCliProvider, object]:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = object()
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(gateway_ha_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider, params


def _install_discoveryrotation_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    command_cls: type[Any] | None = None,
) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    discovery_module = types.ModuleType("keepercommander.commands.discoveryrotation")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])
    setattr(keepercommander_module, "commands", commands_module)
    setattr(commands_module, "discoveryrotation", discovery_module)
    if command_cls is not None:
        discovery_module.PAMSetMaxInstancesCommand = command_cls
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.discoveryrotation",
        discovery_module,
    )


def _install_pam_gateway_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    command_cls: type[Any],
) -> None:
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    pam_module = types.ModuleType("keepercommander.commands.pam")
    pam_cmd_module = types.ModuleType("keepercommander.commands.pam.pam_cmd")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])
    setattr(pam_module, "__path__", [])
    setattr(keepercommander_module, "commands", commands_module)
    setattr(commands_module, "pam", pam_module)
    setattr(pam_module, "pam_cmd", pam_cmd_module)
    pam_cmd_module.PAMGatewayListCommand = command_cls
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam", pam_module)
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pam.pam_cmd",
        pam_cmd_module,
    )


def test_gateway_ha_empty_manifest_has_no_changes_and_mock_apply_empty() -> None:
    manifest = _manifest()
    changes = compute_gateway_ha_diff(manifest)
    plan = build_plan(manifest.name, changes, [])

    assert changes == []
    assert MockProvider().apply_gateway_ha_plan(plan, dry_run=True) == []


def test_gateway_ha_diff_emits_create_for_cluster_with_members() -> None:
    manifest = _manifest(
        clusters=[
            {
                "name": "primary-edge",
                "strategy": "weighted",
                "members": [
                    {"uid_ref": "gw.primary", "priority": 200, "weight": 3},
                    {"uid_ref": "gw.secondary", "priority": 100, "weight": 1},
                ],
                "health_check": {"interval_seconds": 15, "timeout_seconds": 3},
                "session_persistence": True,
            }
        ]
    )

    changes = compute_gateway_ha_diff(manifest, manifest_name="edge-ha-live")

    assert len(changes) == 1
    change = changes[0]
    assert change.kind is ChangeKind.CREATE
    assert change.uid_ref == "edge-ha-live.clusters.0"
    assert change.resource_type == "gateway_ha_cluster"
    assert change.after["strategy"] == "weighted"
    assert change.after["members"][0]["uid_ref"] == "gw.primary"
    assert change.after["health_check"]["interval_seconds"] == 15


def test_gateway_ha_diff_emits_max_instances_only_payload() -> None:
    manifest = _manifest(clusters=[{"name": "edge-gateway", "max_instances": 3}])

    changes = compute_gateway_ha_diff(manifest)

    assert len(changes) == 1
    assert changes[0].after == {"name": "edge-gateway", "max_instances": 3}


def test_gateway_ha_diff_live_snapshot_not_supported() -> None:
    with pytest.raises(NotImplementedError, match="live readback requires Commander gateway HA"):
        compute_gateway_ha_diff(_manifest(), live={"clusters": []})


def test_gateway_ha_discover_reads_gateway_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, params = _commander_provider(monkeypatch)

    class ListCommand:
        def execute(self, call_params: object, *, output: str) -> dict[str, object]:
            assert call_params is params
            assert output == "json"
            return {
                "gateways": [
                    {"uid": "GW1", "name": "edge-primary"},
                    {"name": "edge-secondary"},
                    "not-a-row",
                ]
            }

    _install_pam_gateway_module(monkeypatch, command_cls=ListCommand)

    live = provider.discover_gateway_ha(
        _manifest(clusters=[{"name": "edge-gateway", "max_instances": 3}])
    )

    assert live == {
        "GW1": {"uid": "GW1", "name": "edge-primary"},
        "edge-secondary": {"name": "edge-secondary"},
    }


def test_gateway_ha_handler_discovers_gateway_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = object()

    class ListCommand:
        def execute(self, call_params: object, *, output: str) -> dict[str, object]:
            assert call_params is params
            assert output == "json"
            return {"gateways": [{"uid": "GW1", "name": "edge-primary"}]}

    _install_pam_gateway_module(monkeypatch, command_cls=ListCommand)
    handler = GatewayHaHandler(get_keeper_params=lambda: params)

    assert handler.discover_gateway_ha(_manifest()) == {
        "GW1": {"uid": "GW1", "name": "edge-primary"}
    }


def test_gateway_ha_commander_plan_uses_explicit_discover_shim(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest_path = tmp_path / "gateway-ha.yaml"
    manifest_path.write_text(
        "\n".join(
            [
                "schema: gateway-ha.v1",
                "name: edge-ha",
                "clusters:",
                "  - name: edge-gateway",
                "    max_instances: 3",
            ]
        )
    )

    class Provider:
        def discover(self) -> list[object]:
            pytest.fail("gateway-ha.v1 must not fall through to generic discover()")

        def discover_gateway_ha(self, manifest: object) -> dict[str, object]:
            assert isinstance(manifest, GatewayHaManifestV1)
            raise CapabilityError(
                reason="gateway-ha.v1 max_instances readback is unsupported by Commander",
                resource_type="gateway_ha_cluster",
                next_action="inspect `keeper pam gateway list --format json` output",
            )

    monkeypatch.setattr(cli_main, "_make_provider", lambda *_args, **_kwargs: Provider())
    ctx = click.Context(cli_main.main)
    ctx.obj = {"renderer": _Renderer(), "provider": "commander"}

    with pytest.raises(SystemExit) as exc_info:
        cli_main.build_plan(ctx, manifest_path, allow_delete=False)

    assert exc_info.value.code == cli_main.EXIT_CAPABILITY
    assert "max_instances readback is unsupported" in capsys.readouterr().err


def test_gateway_ha_schema_documents_max_instances_only_commander_path() -> None:
    schema_path = (
        Path(__file__).resolve().parents[2]
        / "src/keeper_manifest/core/schemas/gateway-ha/gateway-ha.v1.schema.json"
    )
    schema = json.loads(schema_path.read_text())

    assert schema["x-keeper-live-proof"]["status"] == "supported"
    notes = schema["x-keeper-live-proof"]["notes"]
    assert "set-max-instances" in notes
    assert "insufficient for declarative HA cluster config" in notes


def test_gateway_ha_max_instances_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _params = _commander_provider(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gateway",
        after={"name": "edge-gateway", "max_instances": 3},
    )

    outcomes = provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [change], []), dry_run=True)

    assert len(outcomes) == 1
    assert outcomes[0].uid_ref == "edge-ha.clusters.0"
    assert outcomes[0].action == "create"
    assert outcomes[0].details == {
        "dry_run": True,
        "command": "pam gateway set-max-instances",
        "commander_argv": [
            "pam",
            "gateway",
            "set-max-instances",
            "--gateway",
            "edge-gateway",
            "--max-instances",
            "3",
        ],
    }


def test_gateway_ha_max_instances_dry_run_prefers_explicit_gateway_selector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _commander_provider(monkeypatch)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="fallback-title",
        keeper_uid="fallback-uid",
        after={
            "gateway": "explicit-gateway",
            "gateway_uid": "secondary-uid",
            "gateway_uid_ref": "tertiary-ref",
            "max_instances": "4",
        },
    )

    outcomes = provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [change], []), dry_run=True)

    assert outcomes[0].details["commander_argv"] == [
        "pam",
        "gateway",
        "set-max-instances",
        "--gateway",
        "explicit-gateway",
        "--max-instances",
        "4",
    ]


def test_gateway_ha_unsupported_field_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _commander_provider(monkeypatch)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gateway",
        after={"name": "edge-gateway", "max_instances": 3, "health_policy": {"mode": "strict"}},
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [change], []), dry_run=True)

    assert "health_policy" in exc_info.value.reason
    assert exc_info.value.next_action == "monitor Keeper Gateway HA API - no release date confirmed"


def test_gateway_ha_commander_unavailable_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _commander_provider(monkeypatch)
    _install_discoveryrotation_module(monkeypatch)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gateway",
        after={"name": "edge-gateway", "max_instances": 3},
    )

    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [change], []), dry_run=False)

    assert "PAMSetMaxInstancesCommand is unavailable" in exc_info.value.reason
    assert exc_info.value.next_action == "upgrade keepercommander to a build with gateway HA verbs"


def test_gateway_ha_max_instances_live_apply_calls_commander(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, params = _commander_provider(monkeypatch)
    calls: list[dict[str, Any]] = []

    class FakeSetMaxInstances:
        def execute(self, keeper_params: object, **kwargs: Any) -> None:
            calls.append({"params": keeper_params, **kwargs})

    _install_discoveryrotation_module(monkeypatch, command_cls=FakeSetMaxInstances)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gateway",
        after={"gateway_uid": "GW_UID", "max_instances": "2"},
    )

    outcomes = provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [change], []), dry_run=False)

    assert calls == [{"params": params, "gateway": "GW_UID", "max_instances": 2}]
    assert outcomes[0].action == "update"
    assert outcomes[0].details == {
        "dry_run": False,
        "command": "pam gateway set-max-instances",
        "kwargs": {"gateway": "GW_UID", "max_instances": 2},
    }


def test_gateway_ha_rejects_non_positive_max_instances(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _commander_provider(monkeypatch)
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gateway",
        after={"name": "edge-gateway", "max_instances": 0},
    )

    with pytest.raises(CapabilityError, match="integer >= 1"):
        provider.apply_gateway_ha_plan(_RawPlan("edge-ha", [change], []), dry_run=True)


def test_mock_apply_gateway_ha_dry_run_create_and_conflict_paths() -> None:
    plan = _RawPlan(
        manifest_name="edge-ha",
        changes=[
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="edge-ha.clusters.0",
                resource_type="gateway_ha_cluster",
                title="primary-edge",
                after={"name": "primary-edge"},
            ),
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="edge-ha.clusters.conflict",
                resource_type="gateway_ha_cluster",
                title="conflict",
                reason="duplicate gateway HA cluster",
            ),
        ],
        order=["edge-ha.clusters.0"],
    )

    outcomes = MockProvider().apply_gateway_ha_plan(plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == ["create", "conflict"]
    assert outcomes[0].details == {
        "dry_run": True,
        "mock": True,
        "family": "gateway-ha.v1",
    }
    assert outcomes[1].details == {"reason": "duplicate gateway HA cluster"}


def test_gateway_ha_commander_conflict_noop_and_empty_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _commander_provider(monkeypatch)
    plan = _RawPlan(
        manifest_name="edge-ha",
        changes=[
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="edge-ha.conflict",
                resource_type="gateway_ha_cluster",
                title="conflict",
                reason="duplicate gateway HA cluster",
            ),
            Change(
                kind=ChangeKind.NOOP,
                uid_ref="edge-ha.noop",
                resource_type="gateway_ha_cluster",
                title="noop",
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="edge-ha.empty-defaults",
                resource_type="gateway_ha_cluster",
                title="edge-gateway",
                after={
                    "name": "edge-gateway",
                    "max_instances": 1,
                    "members": [],
                    "session_persistence": False,
                    "ignored_empty": [],
                },
            ),
        ],
        order=["edge-ha.conflict", "edge-ha.noop", "edge-ha.empty-defaults"],
    )

    outcomes = provider.apply_gateway_ha_plan(plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == ["conflict", "noop", "update"]
    assert outcomes[0].details == {"reason": "duplicate gateway HA cluster"}
    assert outcomes[1].details == {"dry_run": True, "skipped": "noop"}
    assert outcomes[2].details["commander_argv"] == [
        "pam",
        "gateway",
        "set-max-instances",
        "--gateway",
        "edge-gateway",
        "--max-instances",
        "1",
    ]


def test_gateway_ha_delete_missing_gateway_and_bad_max_instances_raise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _commander_provider(monkeypatch)

    with pytest.raises(CapabilityError, match="DELETE has no Commander verb"):
        provider.apply_gateway_ha_plan(
            _RawPlan(
                "edge-ha",
                [
                    Change(
                        kind=ChangeKind.DELETE,
                        uid_ref="edge-ha.delete",
                        resource_type="gateway_ha_cluster",
                        title="edge-gateway",
                        before={"name": "edge-gateway", "max_instances": 1},
                    )
                ],
                [],
            ),
            dry_run=True,
        )

    with pytest.raises(CapabilityError, match="requires a gateway name or UID"):
        provider.apply_gateway_ha_plan(
            _RawPlan(
                "edge-ha",
                [
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref="",
                        resource_type="gateway_ha_cluster",
                        title="",
                        after={"max_instances": 1},
                    )
                ],
                [],
            ),
            dry_run=True,
        )

    with pytest.raises(CapabilityError, match="must be an integer"):
        provider.apply_gateway_ha_plan(
            _RawPlan(
                "edge-ha",
                [
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref="edge-ha.bad",
                        resource_type="gateway_ha_cluster",
                        title="edge-gateway",
                        after={"name": "edge-gateway", "max_instances": "not-int"},
                    )
                ],
                [],
            ),
            dry_run=True,
        )


def test_gateway_ha_live_apply_without_refresh_hook_and_capability_passthrough(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class ProviderWithoutRefresh(gateway_ha_mixin._GatewayHaMixin):
        def _get_keeper_params(self) -> object:
            return "PARAMS"

    class FakeSetMaxInstances:
        def execute(self, keeper_params: object, **kwargs: Any) -> None:
            calls.append({"params": keeper_params, **kwargs})

    _install_discoveryrotation_module(monkeypatch, command_cls=FakeSetMaxInstances)
    monkeypatch.setattr(gateway_ha_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)

    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.live",
        resource_type="gateway_ha_cluster",
        title="edge-gateway",
        after={"name": "edge-gateway", "max_instances": 2},
    )
    outcomes = ProviderWithoutRefresh().apply_gateway_ha_plan(
        _RawPlan("edge-ha", [change], []),
        dry_run=False,
    )

    assert calls == [{"params": "PARAMS", "gateway": "edge-gateway", "max_instances": 2}]
    assert outcomes[0].action == "update"

    class RaisingSetMaxInstances:
        def execute(self, _keeper_params: object, **_kwargs: Any) -> None:
            raise CapabilityError(reason="already wrapped")

    _install_discoveryrotation_module(monkeypatch, command_cls=RaisingSetMaxInstances)
    with pytest.raises(CapabilityError, match="already wrapped"):
        ProviderWithoutRefresh().apply_gateway_ha_plan(
            _RawPlan("edge-ha", [change], []),
            dry_run=False,
        )


def test_gateway_ha_max_instances_example_plans_to_commander_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The max_instances quick-win example plans to a `pam gateway set-max-instances` call."""
    import yaml

    example = Path("examples/gateway-ha/acme-gw-max-instances.yaml")
    manifest = GatewayHaManifestV1.model_validate(yaml.safe_load(example.read_text()))

    changes = compute_gateway_ha_diff(manifest)
    assert len(changes) == 1
    assert changes[0].after == {"name": "edge-prod-gateway", "max_instances": 3}

    provider, _params = _commander_provider(monkeypatch)
    outcomes = provider.apply_gateway_ha_plan(_RawPlan("edge", changes, []), dry_run=True)

    assert outcomes[0].details["commander_argv"] == [
        "pam",
        "gateway",
        "set-max-instances",
        "--gateway",
        "edge-prod-gateway",
        "--max-instances",
        "3",
    ]
