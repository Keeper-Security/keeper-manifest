"""Coverage for gateway-ha.v1 diff and mock apply paths."""

from __future__ import annotations

import base64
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


def test_km15_gateway_live_apply_requires_observation_before_first_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    writes = []

    class SetMax:
        def execute(self, params, **kwargs):
            writes.append(kwargs)

    _install_discoveryrotation_module(monkeypatch, command_cls=SetMax)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam", None)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.gateway_helper", None)
    provider, _ = _commander_provider(monkeypatch)
    origin = Plan(
        "edge-ha",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.one",
                "gateway_ha_cluster",
                "edge-one",
                after={"gateway": "edge-one", "max_instances": 3},
            )
        ],
        ["ha.one"],
    )

    with pytest.raises(CapabilityError):
        provider.apply_gateway_ha_plan(origin, dry_run=False)
    assert writes == []


def test_km15_gateway_whole_plan_preflight_rejects_missing_second_controller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    writes = []

    class ListGateways:
        def execute(self, params, **kwargs):
            return [{"uid": "EREREREREREREREREREREEQ", "name": "edge-one", "max_instances": 1}]

    class SetMax:
        def execute(self, params, **kwargs):
            writes.append(kwargs)

    _install_pam_gateway_module(monkeypatch, command_cls=ListGateways)
    monkeypatch.setattr(
        sys.modules["keepercommander.commands.discoveryrotation"],
        "PAMSetMaxInstancesCommand",
        SetMax,
        raising=False,
    )
    provider, _ = _commander_provider(monkeypatch)
    observed = provider.discover_gateway_ha(None)
    assert {row["name"] for row in observed.values()} == {"edge-one"}
    assert next(iter(observed.values()))["max_instances"] == 1
    changes = [
        Change(
            ChangeKind.UPDATE,
            f"ha.{index}",
            "gateway_ha_cluster",
            name,
            after={"gateway": name, "max_instances": 3},
        )
        for index, name in enumerate(("edge-one", "edge-missing"), 1)
    ]

    with pytest.raises(CapabilityError):
        provider.apply_gateway_ha_plan(
            Plan("edge-ha", changes, [c.uid_ref for c in changes]), dry_run=False
        )
    assert writes == []


@pytest.mark.parametrize("reflect_write", [False, True], ids=["mismatch", "verified"])
def test_km15_gateway_invalidates_native_cache_before_post_write_readback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, reflect_write: bool
) -> None:
    from keepercommander import api
    from keepercommander.commands import discoveryrotation
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.providers._commander_handlers import gateway_ha as handler_module

    events = []
    # The warm SDK cache claims the target is already present; live state will disagree.
    capacity = [3]
    params = types.SimpleNamespace(
        user="km15-offline", session_token="synthetic", enterprise_id="t1"
    )
    ctx = ContextIdentity(provider="commander", folder_uid="F1")
    monkeypatch.setattr(gateway_helper, "_gateway_cache_result", None)
    monkeypatch.setattr(gateway_helper, "_gateway_cache_time", 0)
    monkeypatch.setattr(handler_module, "_GATEWAY_HELPER_CACHE_OWNER", ctx)
    invalidate = gateway_helper.invalidate_gateway_cache

    def invalidation():
        events.append("invalidate")
        invalidate()

    def read(_params, _request, endpoint, *, rs_type):
        assert endpoint == "pam/get_controllers"
        events.append(("read", capacity[0]))
        response = rs_type()
        response.controllers.append(
            pam_pb2.PAMController(
                controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=capacity[0]
            )
        )
        return response

    def write(_self, _params, **kwargs):
        events.append("write")
        assert kwargs["max_instances"] == 3
        if reflect_write:
            capacity[0] = 3

    monkeypatch.setattr(gateway_helper, "invalidate_gateway_cache", invalidation)
    monkeypatch.setattr(api, "communicate_rest", read)
    monkeypatch.setattr(discoveryrotation.PAMSetMaxInstancesCommand, "execute", write)
    warm_rows = gateway_helper.get_all_gateways(params)
    assert warm_rows[0].maxInstanceCount == 3
    assert events == [("read", 3)]
    capacity[0] = 1
    assert gateway_helper.get_all_gateways(params)[0].maxInstanceCount == 3
    assert events == [("read", 3)], "the adversarial cache must actually be warm"
    handler = GatewayHaHandler(
        get_keeper_params=lambda: params,
        ensure_keepercommander_version_for_apply=lambda: None,
        resolve_context=lambda _params: ctx,
    )
    origin = Plan(
        "edge-ha",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.one",
                "gateway_ha_cluster",
                "edge-one",
                before={"max_instances": 1},
                after={"gateway": "edge-one", "max_instances": 3},
            )
        ],
        ["ha.one"],
    )
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "km15")
    checkpoint.mark_applied("prior", "update")
    before = checkpoint._path.read_bytes()

    if reflect_write:
        results = handler.apply_gateway_ha_plan(origin, dry_run=False, checkpoint=checkpoint)
        from keeper_manifest.core.interfaces import VerifiedOutcome

        assert len(results) == 1 and isinstance(results[0], VerifiedOutcome)
        assert results[0].accepted is True and results[0].observed is True
        assert results[0].verification_state == "verified"
        assert capacity[0] == 3
        assert checkpoint.is_applied("ha.one") and checkpoint.is_applied("prior")
    else:
        with pytest.raises(CapabilityError):
            handler.apply_gateway_ha_plan(origin, dry_run=False, checkpoint=checkpoint)
        assert checkpoint._path.read_bytes() == before
        assert [e.uid_ref for e in checkpoint.entries] == ["prior"]
        assert not checkpoint.is_applied("ha.one")
    write_index = events.index("write")
    post_write = events[write_index + 1 :]
    assert "invalidate" in post_write
    reads = [i for i, event in enumerate(post_write) if isinstance(event, tuple)]
    assert reads and post_write.index("invalidate") < reads[0]
    assert post_write[reads[0]] == ("read", 3 if reflect_write else 1)


@pytest.fixture
def _km15_r3_native_gateway(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    from keepercommander import api
    from keepercommander.commands import discoveryrotation
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import ContextIdentity, VerifiedOutcome
    from keeper_manifest.providers._commander_handlers import gateway_ha as handler_module

    # Keep the real pinned command and helper; only the network boundary is synthetic.
    assert discoveryrotation.PAMSetMaxInstancesCommand.__module__ == discoveryrotation.__name__
    state = {"uid": b"\x15" * 16, "max_instances": 1, "replace_uid": False}
    writes = []
    reads = []
    monkeypatch.setattr(gateway_helper, "_gateway_cache_result", None)
    monkeypatch.setattr(gateway_helper, "_gateway_cache_time", 0)
    monkeypatch.setattr(handler_module, "_GATEWAY_HELPER_CACHE_OWNER", None)

    app_bytes = b"\x22" * 16
    app_uid = base64.urlsafe_b64encode(app_bytes).decode("ascii").rstrip("=")
    app_cache = {
        app_uid: {
            "version": 5,
            "data_unencrypted": b'{"type":"app","title":"edge-app"}',
        }
    }

    def rest(_params, request, endpoint, **kwargs):
        if endpoint == "pam/get_controllers":
            assert kwargs["rs_type"] is pam_pb2.PAMControllersResponse
            reads.append((state["uid"], state["max_instances"]))
            response = pam_pb2.PAMControllersResponse()
            response.controllers.append(
                pam_pb2.PAMController(
                    controllerUid=state["uid"],
                    controllerName="edge-one",
                    maxInstanceCount=state["max_instances"],
                    applicationUid=app_bytes,
                )
            )
            return response
        assert endpoint == "pam/set_controller_max_instance_count"
        assert isinstance(request, pam_pb2.PAMSetMaxInstanceCountRequest)
        assert request.controllerUid == b"\x15" * 16
        assert request.maxInstanceCount == 3
        writes.append((request.controllerUid, request.maxInstanceCount))
        state["max_instances"] = request.maxInstanceCount
        if state["replace_uid"]:
            state["uid"] = b"\x17" * 16
        return None

    monkeypatch.setattr(api, "communicate_rest", rest)
    params = types.SimpleNamespace(
        user="offline",
        session_token="synthetic",
        enterprise_id="T1",
        record_cache=dict(app_cache),
    )
    ctx = ContextIdentity(
        principal="offline", provider="commander", tenant_id="T1", folder_uid="F1"
    )
    handler = GatewayHaHandler(
        get_keeper_params=lambda: params,
        ensure_keepercommander_version_for_apply=lambda: None,
        resolve_context=lambda _params: ctx,
    )
    plan = Plan(
        "edge-ha",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.one",
                "gateway_ha_cluster",
                "edge-one",
                after={"gateway": "edge-one", "max_instances": 3},
            )
        ],
        ["ha.one"],
    )
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "km15-r3")
    assert checkpoint.record_outcome(VerifiedOutcome("prior", "P", "update"))
    return handler, plan, checkpoint, state, writes, reads


def test_km15_r3_gateway_ha_refuses_replacement_controller_uid_on_readback(
    _km15_r3_native_gateway,
) -> None:
    handler, plan, checkpoint, state, writes, reads = _km15_r3_native_gateway
    old_bytes = checkpoint._path.read_bytes()
    state["replace_uid"] = True

    try:
        with pytest.raises(CapabilityError):
            handler.apply_gateway_ha_plan(plan, dry_run=False, checkpoint=checkpoint)
    finally:
        assert writes == [(b"\x15" * 16, 3)]
        assert reads[0] == (b"\x15" * 16, 1)
        assert reads[-1] == (b"\x17" * 16, 3)
        assert not checkpoint.is_applied("ha.one"), "replacement UID must never be checkpointed"
        assert checkpoint._path.exists()
        assert checkpoint._path.read_bytes() == old_bytes


def test_km15_r3_gateway_ha_refuses_contextless_prepared_plan_when_live_context_known(
    _km15_r3_native_gateway,
) -> None:
    from keeper_manifest.core.planner import PreparedPlan

    handler, plan, checkpoint, _state, writes, _reads = _km15_r3_native_gateway
    old_bytes = checkpoint._path.read_bytes()
    unbound = PreparedPlan.from_plan(plan)
    assert unbound.context is None

    try:
        with pytest.raises(CapabilityError):
            handler.apply_gateway_ha_plan(unbound, dry_run=False, checkpoint=checkpoint)
    finally:
        assert len(writes) == 0, "missing context binding must refuse before the setter"
        assert not checkpoint.is_applied("ha.one")
        assert checkpoint._path.exists()
        assert checkpoint._path.read_bytes() == old_bytes


def test_km15_r3_gateway_ha_same_uid_bound_context_control(_km15_r3_native_gateway) -> None:
    from keeper_manifest.core.interfaces import VerifiedOutcome

    handler, plan, checkpoint, _state, writes, reads = _km15_r3_native_gateway
    prepared = handler.prepare_gateway_ha_plan(plan, dry_run=False)
    assert prepared.context is not None

    results = handler.apply_gateway_ha_plan(prepared, dry_run=False, checkpoint=checkpoint)

    assert writes == [(b"\x15" * 16, 3)]
    assert reads[-1] == (b"\x15" * 16, 3)
    assert len(results) == 1 and isinstance(results[0], VerifiedOutcome)
    assert results[0].keeper_uid == "FRUVFRUVFRUVFRUVFRUVFQ"
    assert checkpoint.is_applied("ha.one") and checkpoint.is_applied("prior")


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
    discovery_module = types.ModuleType("keepercommander.commands.discoveryrotation")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])
    setattr(pam_module, "__path__", [])
    setattr(keepercommander_module, "commands", commands_module)
    setattr(commands_module, "pam", pam_module)
    setattr(commands_module, "discoveryrotation", discovery_module)
    discovery_module.PAMGatewayListCommand = command_cls
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam", pam_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.gateway_helper", None)
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.discoveryrotation",
        discovery_module,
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
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    provider, params = _commander_provider(monkeypatch)

    class ListCommand:
        def execute(self, call_params: object, *, format: str) -> str:
            assert call_params is params
            assert format == "json"
            return json.dumps(
                [
                    {"gateway_uid": "GW1", "gateway_name": "edge-primary", "max_instances": 3},
                    {"gateway_name": "edge-secondary"},
                ]
            )

    _install_pam_gateway_module(monkeypatch, command_cls=ListCommand)

    live = provider.discover_gateway_ha(
        _manifest(clusters=[{"name": "edge-gateway", "max_instances": 3}])
    )

    assert not (tmp_path / "json").exists()
    assert live == {
        "GW1": {
            "uid": "GW1",
            "gateway_uid": "GW1",
            "name": "edge-primary",
            "max_instances": 3,
        },
        "edge-secondary": {
            "uid": "",
            "gateway_uid": "",
            "name": "edge-secondary",
        },
    }


def test_gateway_ha_handler_discovers_gateway_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = object()

    class ListCommand:
        def execute(self, call_params: object, *, format: str) -> dict[str, object]:
            assert call_params is params
            assert format == "json"
            return {
                "controllers": [
                    {
                        "controllerUid": "GW1",
                        "controllerName": "edge-primary",
                        "maxInstanceCount": 2,
                    }
                ]
            }

    _install_pam_gateway_module(monkeypatch, command_cls=ListCommand)
    handler = GatewayHaHandler(get_keeper_params=lambda: params)

    assert handler.discover_gateway_ha(_manifest()) == {
        "GW1": {
            "uid": "GW1",
            "gateway_uid": "GW1",
            "name": "edge-primary",
            "max_instances": 2,
        }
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

    capacity = [1]

    class FakeListGateways:
        def execute(self, _keeper_params: object, **_kwargs: Any) -> list[dict[str, Any]]:
            return [{"uid": "GW_UID", "name": "edge-gateway", "max_instances": capacity[0]}]

    class FakeSetMaxInstances:
        def execute(self, keeper_params: object, **kwargs: Any) -> None:
            calls.append({"params": keeper_params, **kwargs})
            capacity[0] = kwargs["max_instances"]

    _install_discoveryrotation_module(monkeypatch, command_cls=FakeSetMaxInstances)
    monkeypatch.setattr(
        sys.modules["keepercommander.commands.discoveryrotation"],
        "PAMGatewayListCommand",
        FakeListGateways,
        raising=False,
    )
    from keepercommander.commands import pam

    monkeypatch.setattr(pam, "gateway_helper", None)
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

    capacity = [1]

    class FakeListGateways:
        def execute(self, _keeper_params: object, **_kwargs: Any) -> list[dict[str, Any]]:
            return [{"uid": "GW_UID", "name": "edge-gateway", "max_instances": capacity[0]}]

    class FakeSetMaxInstances:
        def execute(self, keeper_params: object, **kwargs: Any) -> None:
            calls.append({"params": keeper_params, **kwargs})
            capacity[0] = kwargs["max_instances"]

    _install_discoveryrotation_module(monkeypatch, command_cls=FakeSetMaxInstances)
    monkeypatch.setattr(
        sys.modules["keepercommander.commands.discoveryrotation"],
        "PAMGatewayListCommand",
        FakeListGateways,
        raising=False,
    )
    from keepercommander.commands import pam

    monkeypatch.setattr(pam, "gateway_helper", None)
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

    assert calls == [{"params": "PARAMS", "gateway": "GW_UID", "max_instances": 2}]
    assert outcomes[0].action == "update"

    class RaisingSetMaxInstances:
        def execute(self, _keeper_params: object, **_kwargs: Any) -> None:
            raise CapabilityError(reason="already wrapped")

    _install_discoveryrotation_module(monkeypatch, command_cls=RaisingSetMaxInstances)
    monkeypatch.setattr(
        sys.modules["keepercommander.commands.discoveryrotation"],
        "PAMGatewayListCommand",
        FakeListGateways,
        raising=False,
    )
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


def test_gateway_ha_real_list_command_parser_accepts_format_json() -> None:
    from keepercommander.commands.discoveryrotation import PAMGatewayListCommand

    parser = PAMGatewayListCommand().get_parser()
    parsed = parser.parse_args(["--format", "json"])
    assert parsed.format == "json"


def test_gateway_ha_preflight_blocks_all_mutations_when_later_row_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _params = _commander_provider(monkeypatch)
    calls: list[dict[str, Any]] = []

    class FakeSetMaxInstances:
        def execute(self, keeper_params: object, **kwargs: Any) -> None:
            calls.append({"params": keeper_params, **kwargs})

    _install_discoveryrotation_module(monkeypatch, command_cls=FakeSetMaxInstances)

    valid_first = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gw-1",
        after={"name": "edge-gw-1", "max_instances": 2},
    )
    invalid_strategy = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="edge-ha.clusters.1",
        resource_type="gateway_ha_cluster",
        title="edge-gw-2",
        after={"name": "edge-gw-2", "max_instances": 2, "strategy": "active_active"},
    )
    invalid_delete = Change(
        kind=ChangeKind.DELETE,
        uid_ref="edge-ha.clusters.1",
        resource_type="gateway_ha_cluster",
        title="edge-gw-2",
        before={"name": "edge-gw-2", "max_instances": 2},
    )

    with pytest.raises(CapabilityError, match="strategy"):
        provider.apply_gateway_ha_plan(
            _RawPlan("edge-ha", [valid_first, invalid_strategy], []),
            dry_run=False,
        )
    assert calls == []

    with pytest.raises(CapabilityError, match="DELETE has no Commander verb"):
        provider.apply_gateway_ha_plan(
            _RawPlan("edge-ha", [valid_first, invalid_delete], []),
            dry_run=False,
        )
    assert calls == []


def test_gateway_ha_live_diff_and_noop_apply_reject_unsupported_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    live = {
        "edge-gateway": {
            "uid": "GW1",
            "gateway_uid": "GW1",
            "name": "edge-gateway",
            "max_instances": 2,
        }
    }
    manifest_unsupported = _manifest(
        clusters=[
            {
                "name": "edge-gateway",
                "max_instances": 2,
                "strategy": "active_active",
            }
        ]
    )
    with pytest.raises(CapabilityError) as exc_info:
        compute_gateway_ha_diff(manifest_unsupported, live=live)
    assert "strategy" in exc_info.value.reason
    assert exc_info.value.context is not None
    assert exc_info.value.context["family"] == "gateway-ha.v1"

    manifest_no_max = _manifest(clusters=[{"name": "edge-gateway"}])
    with pytest.raises(CapabilityError, match="supports only max_instances"):
        compute_gateway_ha_diff(manifest_no_max, live=live)
    with pytest.raises(CapabilityError, match="supports only max_instances"):
        compute_gateway_ha_diff(manifest_no_max, live={})

    with pytest.raises(CapabilityError, match="strategy"):
        compute_gateway_ha_diff(manifest_unsupported, live={})

    manifest_desc = _manifest(
        clusters=[{"name": "edge-gateway", "description": "topology-only", "max_instances": 2}]
    )
    with pytest.raises(CapabilityError, match="description"):
        compute_gateway_ha_diff(manifest_desc, live={})

    offline_changes = compute_gateway_ha_diff(manifest_unsupported, live=None)
    assert len(offline_changes) == 1
    assert offline_changes[0].kind is ChangeKind.CREATE

    live_handler = GatewayHaHandler(get_keeper_params=lambda: object())
    with pytest.raises(CapabilityError, match="strategy"):
        live_handler.discover_gateway_ha(manifest_unsupported)
    with pytest.raises(CapabilityError, match="supports only max_instances"):
        live_handler.discover_gateway_ha(manifest_no_max)

    manifest_clean = _manifest(clusters=[{"name": "edge-gateway", "max_instances": 2}])
    empty_live_changes = compute_gateway_ha_diff(manifest_clean, live={})
    assert len(empty_live_changes) == 1
    assert empty_live_changes[0].kind is ChangeKind.CREATE

    clean_changes = compute_gateway_ha_diff(manifest_clean, live=live)
    assert len(clean_changes) == 1
    assert clean_changes[0].kind is ChangeKind.NOOP

    provider, _params = _commander_provider(monkeypatch)
    noop_with_unsupported = Change(
        kind=ChangeKind.NOOP,
        uid_ref="edge-ha.clusters.0",
        resource_type="gateway_ha_cluster",
        title="edge-gateway",
        after={"name": "edge-gateway", "max_instances": 2, "strategy": "active_active"},
    )
    with pytest.raises(CapabilityError, match="strategy"):
        provider.apply_gateway_ha_plan(
            _RawPlan("edge-ha", [noop_with_unsupported], []),
            dry_run=False,
        )


def test_gateway_ha_discover_propagates_errors_and_does_not_fallthrough_on_empty(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    manifest_path = tmp_path / "gateway-ha.yaml"
    manifest_path.write_text(
        "\n".join(
            [
                "schema: gateway-ha.v1",
                "name: edge-ha",
                "clusters:",
                "  - name: edge-gateway",
                "    max_instances: 2",
            ]
        ),
        encoding="utf-8",
    )

    broken_params_handler = GatewayHaHandler(
        get_keeper_params=lambda: (_ for _ in ()).throw(RuntimeError("session handshake failed"))
    )
    with pytest.raises(CapabilityError, match="session handshake failed"):
        broken_params_handler.discover_gateway_ha(_manifest())

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(
        provider,
        "_get_keeper_params",
        lambda: (_ for _ in ()).throw(RuntimeError("session handshake failed")),
    )
    monkeypatch.setattr(cli_main, "_make_provider", lambda *_args, **_kwargs: provider)
    ctx = click.Context(cli_main.main)
    ctx.obj = {"renderer": _Renderer(), "provider": "commander"}
    with pytest.raises(SystemExit) as sys_exc:
        cli_main.build_plan(ctx, manifest_path, allow_delete=False)
    assert sys_exc.value.code == cli_main.EXIT_CAPABILITY

    fallback_called = False

    class ForbiddenFallback:
        def execute(self, *_args: object, **_kwargs: object) -> object:
            nonlocal fallback_called
            fallback_called = True
            return {"gateways": []}

    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    pam_module = types.ModuleType("keepercommander.commands.pam")
    gw_helper_module = types.ModuleType("keepercommander.commands.pam.gateway_helper")
    discovery_module = types.ModuleType("keepercommander.commands.discoveryrotation")
    setattr(keepercommander_module, "__path__", [])
    setattr(commands_module, "__path__", [])
    setattr(pam_module, "__path__", [])
    setattr(keepercommander_module, "commands", commands_module)
    setattr(commands_module, "pam", pam_module)
    setattr(pam_module, "gateway_helper", gw_helper_module)
    setattr(commands_module, "discoveryrotation", discovery_module)
    discovery_module.PAMGatewayListCommand = ForbiddenFallback
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam", pam_module)
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.pam.gateway_helper", gw_helper_module
    )
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discoveryrotation", discovery_module)

    gw_helper_module.get_all_gateways = lambda _p: (_ for _ in ()).throw(
        RuntimeError("403 forbidden")
    )
    handler = GatewayHaHandler(get_keeper_params=lambda: object())
    with pytest.raises(CapabilityError, match="403 forbidden"):
        handler.discover_gateway_ha(_manifest())
    assert fallback_called is False

    gw_helper_module.get_all_gateways = lambda _p: []
    assert handler.discover_gateway_ha(_manifest()) == {}
    assert fallback_called is False


def test_gateway_ha_mock_plan_passes_live_none_for_topology_example(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli.plan_context import _load_plan_context

    example_path = Path("examples/gateway-ha/acme-gw-cluster.yaml")
    ctx = click.Context(cli_main.main)
    ctx.obj = {"renderer": _Renderer(), "provider": "mock"}
    bundle = _load_plan_context(ctx, example_path, make_provider=cli_main._make_provider)
    assert bundle.live_gateway_ha is None

    res = CliRunner().invoke(
        cli_main.main,
        ["--provider", "mock", "plan", "--json", str(example_path)],
    )
    assert res.exit_code == cli_main.EXIT_CHANGES, res.output

    class VerifiedEmptyLiveProvider:
        def discover_gateway_ha(self, _manifest: object) -> dict[str, Any]:
            return {}

    monkeypatch.setattr(
        cli_main, "_make_provider", lambda *_args, **_kwargs: VerifiedEmptyLiveProvider()
    )
    ctx_live_empty = click.Context(cli_main.main)
    ctx_live_empty.obj = {"renderer": _Renderer(), "provider": "commander"}
    with pytest.raises(SystemExit) as empty_exc:
        cli_main.build_plan(ctx_live_empty, example_path, allow_delete=False)
    assert empty_exc.value.code == cli_main.EXIT_CAPABILITY

    valid_manifest_path = tmp_path / "valid-gw-ha.yaml"
    valid_manifest_path.write_text(
        "\n".join(
            [
                "schema: gateway-ha.v1",
                "name: edge-ha",
                "clusters:",
                "  - name: edge-gateway",
                "    max_instances: 2",
            ]
        ),
        encoding="utf-8",
    )

    class BrokenNoneLiveProvider:
        def discover_gateway_ha(self, _manifest: object) -> object:
            return None

    monkeypatch.setattr(
        cli_main, "_make_provider", lambda *_args, **_kwargs: BrokenNoneLiveProvider()
    )
    ctx_broken_none = click.Context(cli_main.main)
    ctx_broken_none.obj = {"renderer": _Renderer(), "provider": "commander"}
    with pytest.raises(SystemExit) as none_exc:
        cli_main.build_plan(ctx_broken_none, valid_manifest_path, allow_delete=False)
    assert none_exc.value.code == cli_main.EXIT_CAPABILITY


def test_gateway_ha_fallback_list_discriminates_empty_vs_router_or_malformed_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = object()
    current_payload: Any = None

    class VariableListCommand:
        def execute(self, call_params: object, *, format: str) -> Any:
            assert call_params is params
            assert format == "json"
            return current_payload

    _install_pam_gateway_module(monkeypatch, command_cls=VariableListCommand)
    handler = GatewayHaHandler(get_keeper_params=lambda: params)

    for bad_payload in (
        None,
        "",
        "   ",
        {},
        {"error": "down"},
        {"message": "no gateways key"},
        [{"gateway_name": "ok", "max_instances": 1}, "not-a-row"],
    ):
        current_payload = bad_payload
        with pytest.raises(CapabilityError):
            handler.discover_gateway_ha(_manifest())

    for empty_payload in (
        [],
        "[]",
        {"controllers": []},
        json.dumps({"gateways": [], "message": "This Enterprise does not have Gateways yet."}),
    ):
        current_payload = empty_payload
        assert handler.discover_gateway_ha(_manifest()) == {}


def test_gateway_ha_never_fabricates_capacity_when_absent_or_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = object()
    ba6c3a94_rows = [
        {
            "ksm_app_name": "PAM App",
            "ksm_app_uid": "APP1",
            "ksm_app_accessible": True,
            "gateway_name": "edge-primary",
            "gateway_uid": "GW1",
            "status": "ONLINE",
            "gateway_version": "1.14.2",
        },
        {
            "ksm_app_name": "PAM App",
            "ksm_app_uid": "APP1",
            "ksm_app_accessible": True,
            "gateway_name": "edge-pool",
            "gateway_uid": "GW2",
            "status": "ONLINE (2 instances)",
            "instances": [
                {
                    "instance_number": 1,
                    "status": "ONLINE",
                    "gateway_version": "1.14.2",
                    "ip_address": "10.0.0.1",
                    "connected_on": 1700000000000,
                }
            ],
        },
    ]
    current_payload: Any = json.dumps(ba6c3a94_rows)

    class FallbackListCmd:
        def execute(self, call_params: object, *, format: str) -> Any:
            assert call_params is params
            assert format == "json"
            return current_payload

    _install_pam_gateway_module(monkeypatch, command_cls=FallbackListCmd)
    handler = GatewayHaHandler(get_keeper_params=lambda: params)

    live = handler.discover_gateway_ha(_manifest())
    assert "max_instances" not in live["GW1"]
    assert "max_instances" not in live["GW2"]

    for desired_count in (1, 2):
        desired_manifest = _manifest(
            clusters=[{"name": "edge-primary", "max_instances": desired_count}]
        )
        with pytest.raises(CapabilityError, match="max_instances"):
            compute_gateway_ha_diff(desired_manifest, live=live)

    for bad_max in (0, -1, "bad", True):
        current_payload = [
            {"gateway_uid": "GW1", "gateway_name": "edge-primary", "max_instances": bad_max}
        ]
        with pytest.raises(CapabilityError):
            handler.discover_gateway_ha(_manifest())

    fake_pam_pkg = types.ModuleType("keepercommander.commands.pam")
    fake_gw_helper = types.ModuleType("keepercommander.commands.pam.gateway_helper")
    zero_ctrl = types.SimpleNamespace(
        controllerUid=b"0123456789abcdef",
        controllerName="edge-proto-zero",
        maxInstanceCount=0,
    )
    fake_gw_helper.get_all_gateways = lambda _p: [zero_ctrl]  # type: ignore[attr-defined]
    fake_pam_pkg.gateway_helper = fake_gw_helper  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam", fake_pam_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.gateway_helper", fake_gw_helper)

    proto_live = handler.discover_gateway_ha(_manifest())
    proto_row = next(iter(proto_live.values()))
    assert proto_row["name"] == "edge-proto-zero"
    # Proto3 scalar default maxInstanceCount=0 means unset single-instance capacity (1).
    assert proto_row["max_instances"] == 1
    noop_diff = compute_gateway_ha_diff(
        _manifest(clusters=[{"name": "edge-proto-zero", "max_instances": 1}]),
        live=proto_live,
    )
    assert len(noop_diff) == 1
    assert noop_diff[0].kind is ChangeKind.NOOP

    upd_diff = compute_gateway_ha_diff(
        _manifest(clusters=[{"name": "edge-proto-zero", "max_instances": 2}]),
        live=proto_live,
    )
    assert len(upd_diff) == 1
    assert upd_diff[0].kind is ChangeKind.UPDATE
    assert upd_diff[0].before["max_instances"] == 1
    assert upd_diff[0].after["max_instances"] == 2


def test_km13_observed_snapshot_invariants_and_end_to_end_gateway_ha_plan_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """KM-13: ObservedSnapshot enforces verified_empty invariants and propagates end-to-end through GatewayHA plan."""
    import keeper_manifest.core as core_pkg
    import keeper_manifest.core.interfaces as interfaces_mod
    from keeper_manifest.cli.plan_context import _load_plan_context

    ObservedSnapshot = getattr(interfaces_mod, "ObservedSnapshot", None)
    ContextIdentity = getattr(interfaces_mod, "ContextIdentity", None)
    assert ObservedSnapshot is not None, "ObservedSnapshot missing from core.interfaces"
    assert ContextIdentity is not None, "ContextIdentity missing from core.interfaces"
    assert getattr(core_pkg, "ObservedSnapshot", None) is ObservedSnapshot

    # 1. verified_empty=True is rejected for failed/unknown/stale/partial or non-empty snapshots.
    for bad_status in ("failed", "unknown", "stale", "partial"):
        with pytest.raises(ValueError):
            ObservedSnapshot(items={}, status=bad_status, verified_empty=True)
    with pytest.raises(ValueError):
        ObservedSnapshot(
            items={"GW1": {"name": "edge-gateway", "max_instances": 2}},
            status="complete",
            verified_empty=True,
        )

    # 2. GatewayHaHandler emits complete verified_empty=True snapshot on genuine 0-controller response.
    params = types.SimpleNamespace(
        session_token="gw-live-tok",
        user="admin@example.com",
        enterprise_id="ENT_GW",
    )

    class EmptyListCommand:
        def execute(self, call_params: object, *, format: str) -> str:
            assert call_params is params
            assert format == "json"
            return "[]"

    _install_pam_gateway_module(monkeypatch, command_cls=EmptyListCommand)
    handler = GatewayHaHandler(get_keeper_params=lambda: params)
    snap_fn = getattr(handler, "discover_gateway_ha_snapshot", None)
    assert callable(snap_fn), "GatewayHaHandler.discover_gateway_ha_snapshot missing"
    ctx_a = ContextIdentity(principal="admin@example.com", tenant_id="ENT_GW", folder_uid="F1")
    zero_snap = snap_fn(
        _manifest(clusters=[{"name": "edge-gateway", "max_instances": 3}]),
        context=ctx_a,
        observed_at_monotonic=10.0,
        ttl_seconds=30.0,
    )
    assert zero_snap.status == "complete"
    assert zero_snap.verified_empty is True
    assert zero_snap.items == {}

    # 3. Context mismatch or expired TTL on a complete zero-item snapshot downgrades and fails closed!
    ctx_b = ContextIdentity(principal="other@example.com", tenant_id="ENT_OTHER", folder_uid="F1")
    desired = _manifest(clusters=[{"name": "edge-gateway", "max_instances": 3}])
    with pytest.raises(CapabilityError):
        compute_gateway_ha_diff(
            desired,
            live={},
            observation=zero_snap,
            expected_context=ctx_b,
            now_monotonic=15.0,
        )
    with pytest.raises(CapabilityError):
        compute_gateway_ha_diff(
            desired,
            live={},
            observation=zero_snap,
            expected_context=ctx_a,
            now_monotonic=50.0,
        )

    # Failed/partial/unknown observations with empty items also fail closed (never plan CREATE).
    for unverified_status in ("failed", "partial", "unknown", "stale"):
        bad_obs = ObservedSnapshot(
            items={},
            status=unverified_status,
            verified_empty=False,
            reason="degraded_gateway_readback",
        )
        with pytest.raises(CapabilityError):
            compute_gateway_ha_diff(desired, live={}, observation=bad_obs)

    # Genuine verified_empty=True with matching context and fresh TTL plans CREATE cleanly!
    valid_changes = compute_gateway_ha_diff(
        desired,
        live={},
        observation=zero_snap,
        expected_context=ctx_a,
        now_monotonic=15.0,
    )
    assert len(valid_changes) == 1
    assert valid_changes[0].kind is ChangeKind.CREATE

    # 4. Public CLI plan path propagates observation through PlanLoadBundle -> build_plan:
    manifest_file = tmp_path / "gw-max.yaml"
    manifest_file.write_text(
        "schema: gateway-ha.v1\nname: edge-ha\nclusters:\n  - name: edge-gateway\n    max_instances: 3\n",
        encoding="utf-8",
    )
    provider, _ = _commander_provider(monkeypatch)
    provider._folder_uid = "F1"
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(cli_main, "_make_provider", lambda *_a, **_kw: provider)

    ctx_cli = click.Context(cli_main.main)
    ctx_cli.obj = {"renderer": _Renderer(), "provider": "commander"}
    bundle = _load_plan_context(ctx_cli, manifest_file, make_provider=cli_main._make_provider)
    assert getattr(bundle, "live_gateway_ha_observation", None) is not None
    assert bundle.live_gateway_ha_observation.verified_empty is True

    planned = cli_main.build_plan(ctx_cli, manifest_file, allow_delete=False)
    assert [c.kind for c in planned.changes] == [ChangeKind.CREATE]

    # Now inject an unverified/stale/mismatched observation on the provider -> CLI build_plan MUST exit EXIT_CAPABILITY (no CREATE)!
    class StaleEmptyGatewayProvider:
        def discover_gateway_ha(self, _m: object) -> dict[str, Any]:
            return {}

        @property
        def _last_gateway_ha_observation(self) -> Any:
            return ObservedSnapshot(
                items={},
                status="stale",
                verified_empty=False,
                reason="ttl_expired",
            )

    monkeypatch.setattr(cli_main, "_make_provider", lambda *_a, **_kw: StaleEmptyGatewayProvider())
    ctx_stale = click.Context(cli_main.main)
    ctx_stale.obj = {"renderer": _Renderer(), "provider": "commander"}
    with pytest.raises(SystemExit) as stale_exit:
        cli_main.build_plan(ctx_stale, manifest_file, allow_delete=False)
    assert stale_exit.value.code == cli_main.EXIT_CAPABILITY


def test_km13_r2_gateway_ha_global_cache_isolation_malformed_controllers_and_clock_metadata_guards(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """C2A-OBS-01 / C2A-OBS-02 / C2A-OBS-03: Isolate Commander global gateway cache per ContextIdentity, reject None/{} controller lists, and fail closed on missing context, NaN/future clocks, and complete+degraded_sources."""
    import math
    import time
    import types

    import keepercommander.commands.pam.gateway_helper as gh_mod
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.interfaces import ContextIdentity, ObservedSnapshot

    manifest_file = tmp_path / "gw-r2.yaml"
    manifest_file.write_text(
        "schema: gateway-ha.v1\nname: edge-ha\nclusters:\n  - name: edge-gateway\n    max_instances: 3\n",
        encoding="utf-8",
    )

    # 1. C2A-OBS-01: Two providers/contexts using real pinned gateway_helper.get_all_gateways global cache MUST NOT leak A's capacity into B!
    gh_mod.invalidate_gateway_cache()
    rpc_users: list[str] = []

    def fake_communicate_rest(params: Any, _rq: Any, _endpoint: str, *, rs_type: Any) -> Any:
        user = str(getattr(params, "user", ""))
        rpc_users.append(user)
        resp = rs_type()
        ctrl = pam_pb2.PAMController()
        ctrl.controllerUid = b"\x11" * 16
        ctrl.controllerName = "edge-gateway"
        ctrl.applicationUid = b"\x22" * 16
        ctrl.maxInstanceCount = 3 if user == "synthetic-a" else 1
        resp.controllers.append(ctrl)
        return resp

    monkeypatch.setattr(gh_mod.api, "communicate_rest", fake_communicate_rest)

    params_a = types.SimpleNamespace(
        user="synthetic-a", enterprise_id="tenant-a", session_token="tok-a"
    )
    params_b = types.SimpleNamespace(
        user="synthetic-b", enterprise_id="tenant-b", session_token="tok-b"
    )
    prov_a, _ = _commander_provider(monkeypatch)
    prov_a._folder_uid = "FA"
    monkeypatch.setattr(prov_a, "_get_keeper_params", lambda: params_a)

    prov_b, _ = _commander_provider(monkeypatch)
    prov_b._folder_uid = "FB"
    monkeypatch.setattr(prov_b, "_get_keeper_params", lambda: params_b)

    monkeypatch.setattr(cli_main, "_make_provider", lambda *_a, **_kw: prov_a)
    ctx_cli_a = click.Context(cli_main.main)
    ctx_cli_a.obj = {"renderer": _Renderer(), "provider": "commander"}
    plan_a = cli_main.build_plan(ctx_cli_a, manifest_file, allow_delete=False)
    assert [c.kind for c in plan_a.changes] == [ChangeKind.NOOP]

    monkeypatch.setattr(cli_main, "_make_provider", lambda *_a, **_kw: prov_b)
    ctx_cli_b = click.Context(cli_main.main)
    ctx_cli_b.obj = {"renderer": _Renderer(), "provider": "commander"}
    plan_b = cli_main.build_plan(ctx_cli_b, manifest_file, allow_delete=False)
    assert rpc_users == ["synthetic-a", "synthetic-b"]
    assert [c.kind for c in plan_b.changes] == [ChangeKind.UPDATE]
    gh_mod.invalidate_gateway_cache()

    # 2. C2A-OBS-03: get_all_gateways returning None or {} MUST raise CapabilityError with status="failed", verified_empty=False!
    for bad_ret in (None, {}):
        monkeypatch.setattr(gh_mod, "get_all_gateways", lambda _p, _v=bad_ret: _v)
        h_bad = GatewayHaHandler(get_keeper_params=lambda: params_a)
        with pytest.raises(CapabilityError):
            h_bad.discover_gateway_ha_snapshot(
                _manifest(clusters=[{"name": "edge-gateway", "max_instances": 3}]),
                observed_at_monotonic=10.0,
                ttl_seconds=30.0,
            )
        assert h_bad.last_observation is not None
        assert h_bad.last_observation.status == "failed"
        assert h_bad.last_observation.verified_empty is False

    # 3. C2A-OBS-02: Missing snapshot context when provider exposes _context_identity_for_params, future timestamp, NaN timestamp/TTL, and complete+degraded_sources all exit EXIT_CAPABILITY (5)!
    expected_ctx = ContextIdentity(
        principal="synthetic-a",
        tenant_id="tenant-a",
        folder_uid="FA",
        provider="commander:1",
        sdk_identity="18.1.9",
        session_generation=1,
    )
    now_mono = time.monotonic()
    for bad_snapshot in (
        ObservedSnapshot(
            items={},
            status="complete",
            verified_empty=True,
            context=None,
            observed_at_monotonic=now_mono,
            ttl_seconds=60.0,
        ),
        ObservedSnapshot(
            items={},
            status="complete",
            verified_empty=True,
            context=expected_ctx,
            observed_at_monotonic=now_mono + 3600.0,
            ttl_seconds=60.0,
        ),
        ObservedSnapshot(
            items={},
            status="complete",
            verified_empty=True,
            context=expected_ctx,
            observed_at_monotonic=math.nan,
            ttl_seconds=60.0,
        ),
        ObservedSnapshot(
            items={},
            status="complete",
            verified_empty=True,
            context=expected_ctx,
            observed_at_monotonic=now_mono,
            ttl_seconds=math.nan,
        ),
        ObservedSnapshot(
            items={"edge-gateway": {"name": "edge-gateway", "max_instances": 1}},
            status="complete",
            verified_empty=False,
            degraded_sources=("missing-page",),
            context=expected_ctx,
            observed_at_monotonic=now_mono,
            ttl_seconds=60.0,
        ),
    ):

        class _SnapProvider:
            def __init__(self, snap: ObservedSnapshot) -> None:
                self._snap = snap
                self._last_gateway_ha_observation: ObservedSnapshot | None = None

            def discover_gateway_ha(self, _m: object) -> dict[str, Any]:
                self._last_gateway_ha_observation = self._snap
                return dict(self._snap.items)

            def _get_keeper_params(self) -> object:
                return params_a

            def _context_identity_for_params(self, _p: object) -> ContextIdentity:
                return expected_ctx

        monkeypatch.setattr(
            cli_main, "_make_provider", lambda *_a, _sp=_SnapProvider(bad_snapshot), **_kw: _sp
        )
        c = click.Context(cli_main.main)
        c.obj = {"renderer": _Renderer(), "provider": "commander"}
        with pytest.raises(SystemExit) as bad_exit:
            cli_main.build_plan(c, manifest_file, allow_delete=False)
        assert bad_exit.value.code == cli_main.EXIT_CAPABILITY


@pytest.mark.parametrize(
    "row_kind", ["none", "mapping", "missing", "blank", "invalid_types", "protobuf", "empty"]
)
def test_r3_retained_native_controller_rows_through_public_build_plan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, row_kind: str
) -> None:
    """Malformed native rows cannot authorize absence-based gateway creation."""
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    manifest_file = tmp_path / "r3-gateway.yaml"
    manifest_file.write_text(
        "schema: gateway-ha.v1\nname: edge-ha\nclusters:\n"
        "  - name: edge-gateway\n    max_instances: 3\n",
        encoding="utf-8",
    )
    controller = pam_pb2.PAMController(
        controllerUid=b"\x11" * 16, controllerName="edge-gateway", maxInstanceCount=3
    )
    rows = {
        "none": [None],
        "mapping": [{}],
        "missing": [types.SimpleNamespace(maxInstanceCount=3)],
        "blank": [pam_pb2.PAMController()],
        "invalid_types": [
            types.SimpleNamespace(controllerUid=123, controllerName=None, maxInstanceCount=3)
        ],
        "protobuf": [controller],
        "empty": [],
    }[row_kind]
    provider, _ = _commander_provider(monkeypatch)
    params = types.SimpleNamespace(
        user="r3-offline", session_token="synthetic-r3-token", enterprise_id="r3-tenant"
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(gateway_helper, "get_all_gateways", lambda _p: rows)
    monkeypatch.setattr(cli_main, "_make_provider", lambda *_a, **_kw: provider)
    ctx = click.Context(cli_main.main)
    ctx.obj = {"renderer": _Renderer(), "provider": "commander"}
    if row_kind in ("protobuf", "empty"):
        plan = cli_main.build_plan(ctx, manifest_file, allow_delete=False)
        expected = ChangeKind.NOOP if row_kind == "protobuf" else ChangeKind.CREATE
        assert [change.kind for change in plan.changes] == [expected]
        assert provider._last_gateway_ha_observation.status == "complete"
    else:
        with pytest.raises(SystemExit) as exc:
            cli_main.build_plan(ctx, manifest_file, allow_delete=False)
        assert exc.value.code == cli_main.EXIT_CAPABILITY
        assert provider._last_gateway_ha_observation.status == "failed"
        assert provider._last_gateway_ha_observation.verified_empty is False


@pytest.mark.parametrize("byte_value", [32, 9], ids=["spaces", "tabs"])
def test_r3_retained_review_binary_whitespace_controller_uid(byte_value: int) -> None:
    """Opaque protobuf UID bytes retain their exact identity, including whitespace."""
    import base64

    from keepercommander.proto import pam_pb2

    from keeper_manifest.providers._commander_handlers.gateway_ha import (
        _normalize_protobuf_controller,
    )

    uid = bytes([byte_value]) * 16
    controller = pam_pb2.PAMController(controllerUid=uid, controllerName="")
    key, row = _normalize_protobuf_controller(controller, 0)
    expected = base64.urlsafe_b64encode(uid).decode("ascii").rstrip("=")
    assert key == expected
    assert row["uid"] == row["gateway_uid"] == expected
    assert row["name"] == ""


@pytest.mark.parametrize("text_uid", [" " * 16, "\t" * 16], ids=["spaces", "tabs"])
def test_r3_retained_review_textual_whitespace_controller_uid_rejected(text_uid: str) -> None:
    from keeper_manifest.providers._commander_handlers.gateway_ha import (
        _normalize_protobuf_controller,
    )

    controller = types.SimpleNamespace(controllerUid=text_uid, controllerName="")
    with pytest.raises(CapabilityError, match="malformed controller identity"):
        _normalize_protobuf_controller(controller, 0)


@pytest.fixture
def r4_gateway_plan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    from keepercommander import api
    from keepercommander.commands import discoveryrotation
    from keepercommander.commands.pam import gateway_helper

    from keeper_manifest.providers._commander_handlers import gateway_ha as handler_module

    monkeypatch.setattr(handler_module, "_GATEWAY_HELPER_CACHE_OWNER", None)
    monkeypatch.setattr(gateway_helper, "_gateway_cache_result", None)
    monkeypatch.setattr(gateway_helper, "_gateway_cache_time", 0)
    provider, _ = _commander_provider(monkeypatch)
    params = types.SimpleNamespace(
        user="r4-offline", session_token="synthetic-r4-token", enterprise_id="r4-tenant"
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(cli_main, "_make_provider", lambda *_a, **_kw: provider)
    manifest_file = tmp_path / "r4-gateway.yaml"
    manifest_file.write_text(
        "schema: gateway-ha.v1\nname: edge-ha\nclusters:\n"
        "  - name: edge-gateway\n    max_instances: 3\n",
        encoding="utf-8",
    )
    calls: list[str] = []

    def run(route: str, rows: list[Any]) -> Any:
        if route == "native":

            def rest(_params: Any, _request: Any, endpoint: str, **_kw: Any) -> Any:
                calls.append(endpoint)
                assert endpoint == "pam/get_controllers"
                return types.SimpleNamespace(controllers=rows)

            monkeypatch.setattr(api, "communicate_rest", rest)
        else:
            # The supported legacy fallback exists when the native helper is absent.
            monkeypatch.setattr(gateway_helper, "get_all_gateways", None)

            def execute(_self: Any, _params: Any, **kwargs: Any) -> Any:
                calls.append("pam gateway list")
                assert kwargs == {"format": "json"}
                return rows

            monkeypatch.setattr(discoveryrotation.PAMGatewayListCommand, "execute", execute)
        ctx = click.Context(cli_main.main)
        ctx.obj = {"renderer": _Renderer(), "provider": "commander"}
        return cli_main.build_plan(ctx, manifest_file, allow_delete=False)

    return types.SimpleNamespace(run=run, provider=provider, handler=handler_module, calls=calls)


@pytest.mark.parametrize(
    "bad_row",
    [
        {},
        {"max_instances": 2},
        {"uid": " \t", "name": " "},
        {"uid": 123},
        {"uid": True},
        {"uid": []},
        {"uid": {"bad": 1}},
        {"name": 123},
        {"name": []},
        {"uid": 123, "name": "edge-gateway"},
    ],
)
def test_r4_retained_fallback_malformed_identity_refuses_public_plan(
    r4_gateway_plan: Any, bad_row: dict[str, Any]
) -> None:
    f = r4_gateway_plan
    with pytest.raises(SystemExit) as exc:
        f.run("fallback", [bad_row])
    assert exc.value.code == cli_main.EXIT_CAPABILITY
    assert f.provider._last_gateway_ha_observation.status == "failed"
    assert f.handler._GATEWAY_HELPER_CACHE_OWNER is None
    assert f.calls == ["pam gateway list"]


@pytest.mark.parametrize("route", ["native", "fallback"])
@pytest.mark.parametrize(
    "case",
    [
        "duplicate_uid",
        "duplicate_name",
        "name_only_duplicate",
        "key_collision",
        "cross_alias",
        "trimmed_name",
        "empty",
        "unique_name",
        "unique_uid",
        "binary_uid",
    ],
)
def test_r4_retained_gateway_alias_ambiguity_and_valid_controls(
    r4_gateway_plan: Any, route: str, case: str
) -> None:
    import base64

    from keepercommander.proto import pam_pb2

    uid_a, uid_b = b"\x11" * 16, b"\x22" * 16
    text_a = base64.urlsafe_b64encode(uid_a).decode().rstrip("=")
    rows = {
        "duplicate_uid": [(uid_a, "edge-gateway"), (uid_a, "other")],
        "duplicate_name": [(uid_a, "edge-gateway"), (uid_b, "edge-gateway")],
        "name_only_duplicate": [(b"", "edge-gateway"), (b"", "edge-gateway")],
        "key_collision": [(b"", text_a), (uid_a, "edge-gateway")],
        "cross_alias": [(uid_a, "edge-gateway"), (uid_b, text_a)],
        "trimmed_name": [(uid_a, " edge-gateway "), (uid_b, "edge-gateway")],
        "empty": [],
        "unique_name": [(b"", "edge-gateway")],
        "unique_uid": [(uid_a, "edge-gateway")],
        "binary_uid": [(b" " * 16, "edge-gateway")],
    }[case]
    if route == "native":
        payload = [
            pam_pb2.PAMController(controllerUid=uid, controllerName=name, maxInstanceCount=3)
            for uid, name in rows
        ]
    else:
        payload = [{"uid": uid, "name": name, "max_instances": 3} for uid, name in rows]
    f = r4_gateway_plan
    if case in ("empty", "unique_name", "unique_uid", "binary_uid"):
        plan = f.run(route, payload)
        expected = ChangeKind.CREATE if case == "empty" else ChangeKind.NOOP
        assert [change.kind for change in plan.changes] == [expected]
    else:
        with pytest.raises(SystemExit) as exc:
            f.run(route, payload)
        assert exc.value.code == cli_main.EXIT_CAPABILITY
        assert f.provider._last_gateway_ha_observation.status == "failed"
        assert f.handler._GATEWAY_HELPER_CACHE_OWNER is None
    assert f.calls == (["pam/get_controllers"] if route == "native" else ["pam gateway list"])


def test_km15_gateway_ha_mixin_keeps_public_surface_and_documented_prepare_method() -> None:
    _GatewayHaMixin = gateway_ha_mixin._GatewayHaMixin

    assert [
        name
        for name in _GatewayHaMixin.__dict__
        if not name.startswith("_") and callable(_GatewayHaMixin.__dict__[name])
    ] == ["discover_gateway_ha", "prepare_gateway_ha_plan", "apply_gateway_ha_plan"]
    assert _GatewayHaMixin.prepare_gateway_ha_plan.__doc__
    assert _GatewayHaMixin.prepare_gateway_ha_plan.__doc__.strip()
    assert callable(getattr(GatewayHaHandler, "prepare_gateway_ha_plan", None))


@pytest.fixture
def km15_r4_native_gateway(monkeypatch: pytest.MonkeyPatch) -> Any:
    from keepercommander import api
    from keepercommander.commands.pam import gateway_helper

    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.providers._commander_handlers import gateway_ha as handler_module

    monkeypatch.setattr(gateway_helper, "_gateway_cache_result", None)
    monkeypatch.setattr(gateway_helper, "_gateway_cache_time", 0)
    monkeypatch.setattr(handler_module, "_GATEWAY_HELPER_CACHE_OWNER", None)
    app_bytes = b"\x22" * 16
    app_uid = base64.urlsafe_b64encode(app_bytes).decode("ascii").rstrip("=")
    params = types.SimpleNamespace(
        user="offline",
        session_token="synthetic-r4-token",
        enterprise_id="T1",
        record_cache={
            app_uid: {
                "version": 5,
                "data_unencrypted": b'{"type":"app","title":"edge-app"}',
            }
        },
    )
    context = ContextIdentity(
        principal="offline", provider="commander", tenant_id="T1", folder_uid="F1"
    )
    server = types.SimpleNamespace(
        rows=[],
        writes=[],
        rename_after_write=False,
        handler=GatewayHaHandler(
            get_keeper_params=lambda: params,
            resolve_context=lambda _params: context,
            ensure_keepercommander_version_for_apply=lambda: None,
        ),
    )

    def rest(_params, request, endpoint, *, rs_type=None):
        if endpoint == "pam/get_controllers":
            for row in server.rows:
                if not row.applicationUid:
                    row.applicationUid = app_bytes
            response = rs_type()
            response.controllers.extend(server.rows)
            return response
        assert endpoint == "pam/set_controller_max_instance_count"
        server.writes.append(request)
        if server.rename_after_write:
            assert request.controllerUid == b"\x15" * 16
        target = next(row for row in server.rows if row.controllerUid == request.controllerUid)
        target.maxInstanceCount = request.maxInstanceCount
        if server.rename_after_write:
            target.controllerName = "edge-renamed"
        return None

    monkeypatch.setattr(api, "communicate_rest", rest)
    return server


def _km15_r4_gateway_update_plan() -> Plan:
    return Plan(
        "edge-ha",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.one",
                "gateway_ha_cluster",
                "edge-one",
                after={"gateway": "edge-one", "max_instances": 3},
            )
        ],
        ["ha.one"],
    )


def test_km15_r4_public_prepared_plan_refuses_replaced_same_name_controller_before_write(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, km15_r4_native_gateway: Any
) -> None:
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import VerifiedOutcome

    server = km15_r4_native_gateway
    controller = pam_pb2.PAMController(
        controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
    )
    server.rows.append(controller)
    prepared = server.handler.prepare_gateway_ha_plan(_km15_r4_gateway_update_plan())
    assert prepared.steps[0].keeper_uid == "FRUVFRUVFRUVFRUVFRUVFQ"

    controller.controllerUid = b"\x17" * 16
    controller.maxInstanceCount = 1
    gateway_helper.invalidate_gateway_cache()
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "r4")
    assert checkpoint.record_outcome(VerifiedOutcome("prior", "P", "update"))
    old_bytes = checkpoint._path.read_bytes()

    with pytest.raises(CapabilityError):
        server.handler.apply_gateway_ha_plan(prepared, dry_run=False, checkpoint=checkpoint)

    assert server.writes == []
    assert not checkpoint.is_applied("ha.one")
    assert checkpoint._path.read_bytes() == old_bytes


@pytest.mark.parametrize("target_initial_max", [3, 1])
@pytest.mark.parametrize("prepared_input", [False, True], ids=["plan", "prepared"])
def test_km15_r4_native_setter_binds_resolved_uid_despite_case_insensitive_display_name_alias(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    target_initial_max: int,
    prepared_input: bool,
    km15_r4_native_gateway: Any,
) -> None:
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import VerifiedOutcome

    server = km15_r4_native_gateway
    server.rows.extend(
        [
            pam_pb2.PAMController(
                controllerUid=b"\x17" * 16, controllerName="EDGE-ONE", maxInstanceCount=1
            ),
            pam_pb2.PAMController(
                controllerUid=b"\x15" * 16,
                controllerName="edge-one",
                maxInstanceCount=target_initial_max,
            ),
        ]
    )
    plan = _km15_r4_gateway_update_plan()
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "r4")
    if prepared_input:
        plan = server.handler.prepare_gateway_ha_plan(plan)

    outcomes = server.handler.apply_gateway_ha_plan(plan, dry_run=False, checkpoint=checkpoint)

    assert all(request.controllerUid == b"\x15" * 16 for request in server.writes)
    assert not any(request.controllerUid == b"\x17" * 16 for request in server.writes)
    assert server.rows[0].maxInstanceCount == 1
    assert server.rows[1].maxInstanceCount == 3
    assert isinstance(outcomes[0], VerifiedOutcome)
    assert outcomes[0].keeper_uid == "FRUVFRUVFRUVFRUVFRUVFQ"
    assert checkpoint.is_applied("ha.one")


def test_km15_r4_same_uid_renamed_after_write_still_verifies_by_bound_uid(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, km15_r4_native_gateway: Any
) -> None:
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import VerifiedOutcome

    server = km15_r4_native_gateway
    controller = pam_pb2.PAMController(
        controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
    )
    server.rows.append(controller)
    server.rename_after_write = True
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "r4")

    outcomes = server.handler.apply_gateway_ha_plan(
        _km15_r4_gateway_update_plan(), dry_run=False, checkpoint=checkpoint
    )

    assert server.writes
    assert all(request.controllerUid == b"\x15" * 16 for request in server.writes)
    assert controller.controllerName == "edge-renamed"
    assert controller.maxInstanceCount == 3
    assert isinstance(outcomes[0], VerifiedOutcome)
    assert outcomes[0].keeper_uid == "FRUVFRUVFRUVFRUVFRUVFQ"
    assert checkpoint.is_applied("ha.one")


def test_km15_r4_native_setter_refuses_when_other_controller_name_spoofs_target_uid_casefold(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, km15_r4_native_gateway: Any
) -> None:
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import VerifiedOutcome

    server = km15_r4_native_gateway
    server.rows.extend(
        [
            pam_pb2.PAMController(
                controllerUid=b"\x17" * 16,
                controllerName="fruvfruvfruvfruvfruvfq",
                maxInstanceCount=1,
            ),
            pam_pb2.PAMController(
                controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=3
            ),
        ]
    )
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m.yaml"), "r4")
    assert checkpoint.record_outcome(VerifiedOutcome("prior", "P", "update"))
    old_bytes = checkpoint._path.read_bytes()

    with pytest.raises(CapabilityError):
        server.handler.apply_gateway_ha_plan(
            _km15_r4_gateway_update_plan(), dry_run=False, checkpoint=checkpoint
        )

    assert server.writes == []
    assert server.rows[0].maxInstanceCount == 1
    assert not checkpoint.is_applied("ha.one")
    assert checkpoint._path.read_bytes() == old_bytes


def test_km15_r5_overlapping_native_applies_preserve_global_sdk_helper_and_later_ordinary_sdk_calls(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import threading

    from keepercommander import api
    from keepercommander.commands.discoveryrotation import PAMSetMaxInstancesCommand
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.providers._commander_handlers import gateway_ha as gh_handler_mod

    orig_helper = gateway_helper.set_gateway_max_instances
    uid_a, uid_b, uid_c = b"\x15" * 16, b"\x17" * 16, b"\x19" * 16
    state = {
        uid_a: {"name": "edge-a", "maxInstanceCount": 1},
        uid_b: {"name": "edge-b", "maxInstanceCount": 1},
        uid_c: {"name": "edge-c", "maxInstanceCount": 1},
    }
    state_lock = threading.Lock()
    a_in_write = threading.Event()
    b_paused_in_run_params = threading.Event()
    release_a_write = threading.Event()
    a_finished = threading.Event()
    observed: dict[str, Any] = {}
    recorded_writes: list[tuple[bytes, int]] = []
    ctx = ContextIdentity(
        principal="offline", provider="commander", tenant_id="T1", folder_uid="F1"
    )

    app_bytes = b"\x22" * 16
    app_uid = base64.urlsafe_b64encode(app_bytes).decode("ascii").rstrip("=")
    app_cache = {
        app_uid: {
            "version": 5,
            "data_unencrypted": b'{"type":"app","title":"edge-app"}',
        }
    }

    def communicate_rest(_params, req, endpoint, **kw):
        gateway_helper._gateway_cache_result = None
        gateway_helper._gateway_cache_time = 0
        if endpoint == "pam/get_controllers":
            with state_lock:
                rows = [
                    pam_pb2.PAMController(
                        controllerUid=uid,
                        controllerName=row["name"],
                        maxInstanceCount=row["maxInstanceCount"],
                        applicationUid=app_bytes,
                    )
                    for uid, row in state.items()
                ]
            response = kw["rs_type"]()
            response.controllers.extend(rows)
            return response
        assert endpoint == "pam/set_controller_max_instance_count"
        with state_lock:
            recorded_writes.append((req.controllerUid, req.maxInstanceCount))
        if req.controllerUid == uid_a and not a_in_write.is_set():
            observed["helper_during_a_write"] = gateway_helper.set_gateway_max_instances
            a_in_write.set()
            assert release_a_write.wait(timeout=5.0), "A write was not released"
        with state_lock:
            state[req.controllerUid]["maxInstanceCount"] = req.maxInstanceCount
        return None

    monkeypatch.setattr(api, "communicate_rest", communicate_rest)
    handler_a = GatewayHaHandler(
        get_keeper_params=lambda: types.SimpleNamespace(
            user="offline",
            session_token="syn",
            enterprise_id="T1",
            record_cache=dict(app_cache),
        ),
        ensure_keepercommander_version_for_apply=lambda **kw: None,
        resolve_context=lambda _p: ctx,
    )
    b_params_calls = 0

    def get_b_params():
        nonlocal b_params_calls
        assert threading.current_thread() is thread_b
        b_params_calls += 1
        # Preflight reads params for discovery and again for snapshot context binding.
        if b_params_calls == 3:
            observed["helper_during_b_pause"] = gateway_helper.set_gateway_max_instances
            b_paused_in_run_params.set()
            assert a_finished.wait(timeout=5.0), "A apply did not finish"
        return types.SimpleNamespace(
            user="offline",
            session_token="syn",
            enterprise_id="T1",
            record_cache=dict(app_cache),
        )

    handler_b = GatewayHaHandler(
        get_keeper_params=get_b_params,
        ensure_keepercommander_version_for_apply=lambda **kw: None,
        resolve_context=lambda _p: ctx,
    )
    cp_a = ApplyCheckpoint.load_or_create(str(tmp_path / "m-a.yaml"), "r5-a")
    cp_b = ApplyCheckpoint.load_or_create(str(tmp_path / "m-b.yaml"), "r5-b")
    plan_a = Plan(
        "m-a",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.a",
                "gateway_ha_cluster",
                "edge-a",
                before={"max_instances": 1},
                after={"gateway": "edge-a", "max_instances": 3},
            )
        ],
        ["ha.a"],
    )
    plan_b = Plan(
        "m-b",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.b",
                "gateway_ha_cluster",
                "edge-b",
                before={"max_instances": 1},
                after={"gateway": "edge-b", "max_instances": 4},
            )
        ],
        ["ha.b"],
    )
    out_a, out_b = [], []
    err_a = err_b = unrelated_c_exc = ordinary_b_exc = None
    helper_after_both = None

    def apply_a():
        nonlocal out_a, err_a
        try:
            out_a = handler_a.apply_gateway_ha_plan(plan_a, dry_run=False, checkpoint=cp_a)
        except Exception as exc:
            err_a = exc

    def apply_b():
        nonlocal out_b, err_b
        try:
            out_b = handler_b.apply_gateway_ha_plan(plan_b, dry_run=False, checkpoint=cp_b)
        except Exception as exc:
            err_b = exc

    def unrelated_sdk_call():
        nonlocal unrelated_c_exc
        try:
            PAMSetMaxInstancesCommand().execute(
                types.SimpleNamespace(
                    user="other", session_token="other", record_cache=dict(app_cache)
                ),
                gateway="edge-c",
                max_instances=2,
            )
        except Exception as exc:
            unrelated_c_exc = exc

    thread_a = threading.Thread(target=apply_a, name="r5-apply-a")
    thread_b = threading.Thread(target=apply_b, name="r5-apply-b")
    thread_unrelated = threading.Thread(target=unrelated_sdk_call, name="r5-unrelated-sdk")
    threads = (thread_a, thread_b, thread_unrelated)
    try:
        gateway_helper.invalidate_gateway_cache()
        gh_handler_mod._GATEWAY_HELPER_CACHE_OWNER = None
        thread_a.start()
        assert a_in_write.wait(timeout=5.0), "A did not reach its native write"
        thread_b.start()
        assert b_paused_in_run_params.wait(timeout=5.0), "B did not reach native run params"
        thread_unrelated.start()
        thread_unrelated.join(timeout=5.0)
        assert not thread_unrelated.is_alive(), "Unrelated SDK call did not finish"
        release_a_write.set()
        thread_a.join(timeout=5.0)
        assert not thread_a.is_alive(), "A apply did not finish"
        a_finished.set()
        thread_b.join(timeout=5.0)
        assert not thread_b.is_alive(), "B apply did not finish"

        helper_after_both = gateway_helper.set_gateway_max_instances
        try:
            PAMSetMaxInstancesCommand().execute(
                types.SimpleNamespace(
                    user="ordinary", session_token="ord", record_cache=dict(app_cache)
                ),
                gateway="edge-b",
                max_instances=5,
            )
        except Exception as exc:
            ordinary_b_exc = exc
    finally:
        gateway_helper.set_gateway_max_instances = orig_helper
        for event in (a_in_write, b_paused_in_run_params, release_a_write, a_finished):
            event.set()
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=5.0)
        gateway_helper.set_gateway_max_instances = orig_helper
        gateway_helper.invalidate_gateway_cache()
        gh_handler_mod._GATEWAY_HELPER_CACHE_OWNER = None

    assert err_a is None
    assert err_b is None
    assert out_a[0].keeper_uid == "FRUVFRUVFRUVFRUVFRUVFQ"
    assert cp_a.is_applied("ha.a")
    assert out_b[0].keeper_uid == "FxcXFxcXFxcXFxcXFxcXFw"
    assert cp_b.is_applied("ha.b")
    assert (uid_a, 3) in recorded_writes
    assert (uid_b, 4) in recorded_writes
    assert "helper_during_a_write" in observed
    assert "helper_during_b_pause" in observed
    assert unrelated_c_exc is None, (unrelated_c_exc, helper_after_both, ordinary_b_exc)
    assert (uid_c, 2) in recorded_writes
    assert helper_after_both is orig_helper
    assert ordinary_b_exc is None
    assert (uid_b, 5) in recorded_writes


def test_km15_r5_native_late_selector_redirect_refuses_zero_writes_and_preserves_sdk_helper(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from keepercommander import api
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.checkpoint import ApplyCheckpoint
    from keeper_manifest.core.interfaces import ContextIdentity, VerifiedOutcome
    from keeper_manifest.providers._commander_handlers import gateway_ha as gh_handler_mod

    orig_helper = gateway_helper.set_gateway_max_instances
    ctx = ContextIdentity(
        principal="offline", provider="commander", tenant_id="T1", folder_uid="F1"
    )
    writes = []
    reads = 0
    params_calls = 0

    app_bytes = b"\x22" * 16
    app_uid = base64.urlsafe_b64encode(app_bytes).decode("ascii").rstrip("=")
    app_cache = {
        app_uid: {
            "version": 5,
            "data_unencrypted": b'{"type":"app","title":"edge-app"}',
        }
    }

    def communicate_rest(_params, req, endpoint, **kw):
        nonlocal reads
        if endpoint == "pam/get_controllers":
            reads += 1
            controller = pam_pb2.PAMController(
                controllerUid=(b"\x15" if reads == 1 else b"\x17") * 16,
                controllerName="edge-one" if reads == 1 else "fruvfruvfruvfruvfruvfq",
                maxInstanceCount=1,
                applicationUid=app_bytes,
            )
            response = kw["rs_type"]()
            response.controllers.append(controller)
            return response
        assert endpoint == "pam/set_controller_max_instance_count"
        writes.append((req.controllerUid, req.maxInstanceCount))
        return None

    def get_params():
        nonlocal params_calls
        params_calls += 1
        # Expire the preflight cache immediately before the native command selects a UID.
        if params_calls == 3:
            gateway_helper.invalidate_gateway_cache()
        return types.SimpleNamespace(
            user="offline",
            session_token="syn",
            enterprise_id="T1",
            record_cache=dict(app_cache),
        )

    monkeypatch.setattr(api, "communicate_rest", communicate_rest)
    handler = GatewayHaHandler(
        get_keeper_params=get_params,
        ensure_keepercommander_version_for_apply=lambda **kw: None,
        resolve_context=lambda _p: ctx,
    )
    plan = Plan(
        "m-late-redirect",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.one",
                "gateway_ha_cluster",
                "edge-one",
                before={"max_instances": 1},
                after={"gateway": "edge-one", "max_instances": 3},
            )
        ],
        ["ha.one"],
    )
    checkpoint = ApplyCheckpoint.load_or_create(str(tmp_path / "m-redirect.yaml"), "r5")
    assert checkpoint.record_outcome(VerifiedOutcome("prior", "P", "update"))
    old_bytes = checkpoint._path.read_bytes()
    helper_after_apply = None
    try:
        gateway_helper.invalidate_gateway_cache()
        gh_handler_mod._GATEWAY_HELPER_CACHE_OWNER = None
        with pytest.raises(
            CapabilityError, match="native setter resolved unexpected controller identity"
        ):
            handler.apply_gateway_ha_plan(plan, dry_run=False, checkpoint=checkpoint)
        helper_after_apply = gateway_helper.set_gateway_max_instances
    finally:
        gateway_helper.set_gateway_max_instances = orig_helper
        gateway_helper.invalidate_gateway_cache()
        gh_handler_mod._GATEWAY_HELPER_CACHE_OWNER = None

    assert reads == 2
    assert writes == []
    assert checkpoint._path.read_bytes() == old_bytes
    assert helper_after_apply is orig_helper


def test_p3a_gateway_journal_bound_uid_and_fresh_reconcile(
    tmp_path, monkeypatch, km15_r4_native_gateway
):
    from keepercommander import api
    from keepercommander.proto import pam_pb2

    from tests.test_checkpoint import _p3a_assert_intent, _p3a_bind_session_if_available

    server = km15_r4_native_gateway
    server.rows.append(
        pam_pb2.PAMController(
            controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
        )
    )
    source = tmp_path / "gateway.yaml"
    source.write_text("schema: gateway-ha.v1\nname: edge-ha\n")
    _p3a_bind_session_if_available(server.handler, source, "gateway-ha:clusters")
    rest = api.communicate_rest

    def guarded(params, request, endpoint, **kwargs):
        if endpoint == "pam/set_controller_max_instance_count":
            data = _p3a_assert_intent(source, "ha.one")
            row = next(e for e in data["events"] if e["phase"] == "intent")
            assert row["target_uid"] == "FRUVFRUVFRUVFRUVFRUVFQ"
        return rest(params, request, endpoint, **kwargs)

    monkeypatch.setattr(api, "communicate_rest", guarded)
    prepared = server.handler.prepare_gateway_ha_plan(_km15_r4_gateway_update_plan())
    result = server.handler.apply_gateway_ha_plan(prepared)
    assert result[0].keeper_uid == "FRUVFRUVFRUVFRUVFRUVFQ"
    data = _p3a_assert_intent(source)
    assert [e["phase"] for e in data["events"]][-3:] == ["intent", "returned", "verified"]
    assert len(server.writes) == 1


def test_p3a_gateway_uncertain_mismatch_zero_replay(tmp_path, monkeypatch, km15_r4_native_gateway):
    from keepercommander import api
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from tests.test_checkpoint import _p3a_assert_intent, _p3a_bind_session_if_available

    server = km15_r4_native_gateway
    controller = pam_pb2.PAMController(
        controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
    )
    server.rows.append(controller)
    source = tmp_path / "gateway.yaml"
    source.write_text("schema: gateway-ha.v1\nname: edge-ha\n")
    _p3a_bind_session_if_available(server.handler, source, "gateway-ha:clusters")
    rest = api.communicate_rest

    def lost(params, request, endpoint, **kwargs):
        answer = rest(params, request, endpoint, **kwargs)
        if endpoint == "pam/set_controller_max_instance_count":
            raise KeyboardInterrupt("synthetic gateway response lost")
        return answer

    monkeypatch.setattr(api, "communicate_rest", lost)
    with pytest.raises(KeyboardInterrupt):
        server.handler.apply_gateway_ha_plan(_km15_r4_gateway_update_plan())
    assert len(server.writes) == 1
    _p3a_assert_intent(source, "ha.one")
    # A same-name replacement is not the original controller, even if it
    # already has the desired capacity. No retry may touch the replacement.
    controller.controllerUid = b"\x17" * 16
    gateway_helper.invalidate_gateway_cache()
    monkeypatch.setattr(api, "communicate_rest", rest)
    _p3a_bind_session_if_available(server.handler, source, "gateway-ha:clusters")
    try:
        server.handler.apply_gateway_ha_plan(_km15_r4_gateway_update_plan())
    except CapabilityError:
        pass
    assert len(server.writes) == 1


def test_p3a_gateway_public_prepared_intent_survives_session_dispatch(
    tmp_path, km15_r4_native_gateway
):
    from keepercommander.proto import pam_pb2

    from keeper_manifest.cli._dispatch.apply_runner import _dispatch_apply_plan
    from keeper_manifest.core.capabilities import DISPATCH_ATTR_TO_FAMILY
    from keeper_manifest.core.planner import PreparedPlan

    server = km15_r4_native_gateway
    server.rows.append(
        pam_pb2.PAMController(
            controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
        )
    )
    prepared = server.handler.prepare_gateway_ha_plan(_km15_r4_gateway_update_plan())
    received = []

    class Pilot:
        def _context_identity_for_params(self):
            return prepared.context

        def apply_gateway_ha_plan(self, plan, **kwargs):
            received.append(plan)
            assert isinstance(plan, PreparedPlan), (
                "KM16 dispatcher erased frozen prepared target/intent"
            )
            assert plan.steps[0].bound_target_uid == prepared.steps[0].bound_target_uid
            return server.handler.apply_gateway_ha_plan(plan, **kwargs)

    bundle = types.SimpleNamespace(**{key: None for key in DISPATCH_ATTR_TO_FAMILY})
    bundle.gateway_ha = types.SimpleNamespace(target_mc="")
    bundle.manifest_name = prepared.manifest_name
    provider = Pilot()
    _dispatch_apply_plan(
        bundle,
        provider,
        prepared,
        provider_name="mock",
        manifest_path=tmp_path / "gateway.yaml",
        dry_run=False,
    )
    assert received == [prepared]


def test_p3a_gateway_known_uid_uncertainty_recovers_by_fresh_read_without_setter(
    tmp_path, monkeypatch, km15_r4_native_gateway
):
    from keepercommander import api
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from tests.test_checkpoint import _p3a_assert_intent, _p3a_bind_session_if_available

    server = km15_r4_native_gateway
    server.rows.append(
        pam_pb2.PAMController(
            controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
        )
    )
    source = tmp_path / "known-gateway.yaml"
    source.write_text("schema: gateway-ha.v1\nname: edge-ha\n")
    _p3a_bind_session_if_available(server.handler, source, "gateway-ha:clusters")
    native = api.communicate_rest
    global_helper = gateway_helper.set_gateway_max_instances

    def lose_response(params, request, endpoint, **kwargs):
        result = native(params, request, endpoint, **kwargs)
        if endpoint == "pam/set_controller_max_instance_count":
            raise KeyboardInterrupt("synthetic known-UID response lost")
        return result

    monkeypatch.setattr(api, "communicate_rest", lose_response)
    with pytest.raises(KeyboardInterrupt):
        server.handler.apply_gateway_ha_plan(_km15_r4_gateway_update_plan())
    before = _p3a_assert_intent(source, "ha.one")
    operation = next(e["operation_id"] for e in before["events"] if e["phase"] == "intent")
    assert len(server.writes) == 1 and server.rows[0].maxInstanceCount == 3
    monkeypatch.setattr(api, "communicate_rest", native)
    gateway_helper.invalidate_gateway_cache()
    _p3a_bind_session_if_available(server.handler, source, "gateway-ha:clusters")
    result = server.handler.apply_gateway_ha_plan(_km15_r4_gateway_update_plan())
    assert len(result) == 1 and result[0].keeper_uid == "FRUVFRUVFRUVFRUVFRUVFQ"
    assert result[0].verification_state == "verified"
    assert len(server.writes) == 1
    after = _p3a_assert_intent(source)
    assert any(e["operation_id"] == operation and e["phase"] == "verified" for e in after["events"])
    assert gateway_helper.set_gateway_max_instances is global_helper


def test_p3a_public_gateway_resume_observes_known_uid_before_clean_shortcut(
    tmp_path, monkeypatch, km15_r4_native_gateway
):
    from click.testing import CliRunner
    from keepercommander import api
    from keepercommander.proto import pam_pb2

    from tests.test_checkpoint import _p3a_assert_intent

    server = km15_r4_native_gateway
    params = server.handler._get_keeper_params()
    params.account_uid = "synthetic-authenticated-account-uid"
    params.rest_context = types.SimpleNamespace(server_base="https://synthetic-keeper.example")
    server.rows.append(
        pam_pb2.PAMController(
            controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
        )
    )
    provider, _ = _commander_provider(monkeypatch)
    provider._folder_uid = "F1"
    provider._manifest_name = "edge-ha"
    provider._manifest_source = {}
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(
        provider,
        "_context_identity_for_params",
        lambda *_args: server.handler._effective_context_for_params(params),
    )
    monkeypatch.setattr(cli_main, "_make_provider", lambda *a, **k: provider)
    source = tmp_path / "edge.yaml"
    source.write_text(
        "schema: gateway-ha.v1\nname: edge-ha\nclusters:\n  - name: edge-one\n    max_instances: 3\n"
    )
    native = api.communicate_rest

    def lost(params, request, endpoint, **kwargs):
        result = native(params, request, endpoint, **kwargs)
        if endpoint == "pam/set_controller_max_instance_count":
            raise KeyboardInterrupt("synthetic public-route response loss")
        return result

    monkeypatch.setattr(api, "communicate_rest", lost)
    argv = ["--provider", "commander", "apply", str(source)]
    first = CliRunner().invoke(cli_main.main, argv, input="y\n")
    assert first.exit_code != 0 and len(server.writes) == 1, first.output
    data = _p3a_assert_intent(source, "edge.clusters.0")
    operation = next(e["operation_id"] for e in data["events"] if e["phase"] == "intent")
    monkeypatch.setattr(api, "communicate_rest", native)
    second = CliRunner().invoke(cli_main.main, argv, input="y\n")
    assert second.exit_code == 0, second.output
    assert len(server.writes) == 1
    assert any(
        e["operation_id"] == operation and e["phase"] == "verified"
        for e in _p3a_assert_intent(source)["events"]
    )


def _p3a_r3_public_gateway_case(base, mismatch):
    import hashlib
    import importlib
    import json
    from pathlib import Path

    from keeper_manifest import api as public_api
    from tests import test_gateway_ha_apply as gateway_tests
    from tests.test_checkpoint import _p3a_r3_attempt as attempt

    cli_main = importlib.import_module("keeper_manifest.cli.main")

    def sha(value):
        return hashlib.sha256(value).hexdigest()

    import types

    from keepercommander import api as sdk_api
    from keepercommander.proto import pam_pb2

    with pytest.MonkeyPatch.context() as mp:
        server = gateway_tests.km15_r4_native_gateway.__wrapped__(mp)
        params = server.handler._get_keeper_params()
        params.account_uid = "synthetic-authenticated-account-uid"
        params.rest_context = types.SimpleNamespace(server_base="https://synthetic-keeper.example")
        initial = 3 if mismatch else 1
        server.rows.append(
            pam_pb2.PAMController(
                controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=initial
            )
        )
        provider, _ = gateway_tests._commander_provider(mp)
        provider._folder_uid = "F1"
        provider._manifest_name = "edge-ha"
        provider._manifest_source = {}
        mp.setattr(provider, "_get_keeper_params", lambda: params)
        mp.setattr(
            provider,
            "_context_identity_for_params",
            lambda *_: server.handler._effective_context_for_params(params),
        )
        mp.setattr(cli_main, "_make_provider", lambda *a, **k: provider)
        source = base / "edge.yaml"
        source.write_text(
            "schema: gateway-ha.v1\nname: edge-ha\nclusters:\n  - name: edge-one\n    max_instances: 3\n"
        )
        (base / "alternate").mkdir()
        plan_source = base / "alternate/edge.yaml"
        plan_source.write_text(source.read_text().replace("max_instances: 3", "max_instances: 5"))
        plan = public_api.plan(
            plan_source if mismatch else source, provider="commander", folder_uid="F1"
        )
        plan_summary = [
            {
                "uid_ref": c.uid_ref,
                "kind": c.kind.value,
                "keeper_uid": c.keeper_uid,
                "after": c.after,
            }
            for c in plan.changes
        ]
        native = sdk_api.communicate_rest
        blocked = []

        def interrupted(params, request, endpoint, **kwargs):
            if endpoint == "pam/set_controller_max_instance_count":
                blocked.append(request.maxInstanceCount)
                if mismatch:
                    raise KeyboardInterrupt("synthetic before-effect interruption")
                native(params, request, endpoint, **kwargs)
                raise KeyboardInterrupt("synthetic after-effect response loss")
            return native(params, request, endpoint, **kwargs)

        from keeper_manifest.core.planner import PreparedPlan

        ctx_id = server.handler._effective_context_for_params(params)
        prepared_plan = PreparedPlan.from_plan(plan, context=ctx_id)
        mp.setattr(sdk_api, "communicate_rest", interrupted)
        first = attempt(
            lambda: vars(
                public_api.apply(
                    prepared_plan,
                    manifest_path=source,
                    provider="commander",
                    folder_uid="F1",
                    auto_approve=True,
                )
            )
        )
        journal = Path(str(source) + ".keeper-manifest-journal")
        first_data = json.loads(journal.read_text()) if journal.exists() else {}
        operation = next(
            (e["operation_id"] for e in first_data.get("events", []) if e["phase"] == "intent"),
            None,
        )
        mp.setattr(sdk_api, "communicate_rest", native)
        # A separate public replan needs a fresh native read after response loss.
        from keepercommander.commands.pam import gateway_helper

        gateway_helper.invalidate_gateway_cache()
        fresh_plan = public_api.plan(source, provider="commander", folder_uid="F1")
        assert fresh_plan.is_clean and len(fresh_plan.noops) == 1
        assert fresh_plan.noops[0].keeper_uid == plan.changes[0].keeper_uid
        prepared_fresh = PreparedPlan.from_plan(fresh_plan, context=ctx_id)
        second = attempt(
            lambda: vars(
                public_api.apply(
                    prepared_fresh,
                    manifest_path=source,
                    provider="commander",
                    folder_uid="F1",
                    auto_approve=True,
                )
            )
        )
        final = json.loads(journal.read_text()) if journal.exists() else {}
        phases = [e["phase"] for e in final.get("events", []) if e.get("operation_id") == operation]
        return {
            "route": "api.plan(valid source) -> api.apply(Plan, manifest_path=other valid same-name source) -> ordinary api.apply(original source)",
            "source_capacity": 3,
            "supplied_plan": plan_summary,
            "blocked_setter_capacities": blocked,
            "first": first,
            "second": second,
            "initial_capacity": initial,
            "final_capacity": server.rows[0].maxInstanceCount,
            "native_effect_count": len(server.writes),
            "operation_id": operation,
            "first_events": first_data.get("events", []),
            "operation_final_phases": phases,
            "verified": "verified" in phases,
            "source_sha256": sha(source.read_bytes()),
            "plan_source_sha256": sha((plan_source if mismatch else source).read_bytes()),
        }


def test_p3a_r3_public_resume_rejects_other_consumed_plan_intent(tmp_path):
    case = _p3a_r3_public_gateway_case(tmp_path, True)
    # C327: cross-path/cross-intent prepared plan is rejected before any native setter runs.
    assert case["first"]["returned"] and case["first"]["value"]["exit_code"] == 5, case
    assert "does not match the target manifest" in case["first"]["value"]["stderr"], case
    assert case["supplied_plan"][0]["after"]["max_instances"] == 5
    assert case["blocked_setter_capacities"] == []
    assert case["final_capacity"] == 3 and case["native_effect_count"] == 0
    assert not case["verified"]
    assert case["second"]["returned"] and case["second"]["value"]["exit_code"] == 0, case


def test_p3a_r3_public_resume_matching_intent_survives_noop_replan(tmp_path):
    case = _p3a_r3_public_gateway_case(tmp_path, False)
    assert case["first"]["exception"] == "KeyboardInterrupt", case
    assert case["second"]["returned"] and case["second"]["value"]["exit_code"] == 0, case
    assert case["verified"] and case["final_capacity"] == 3
    assert case["native_effect_count"] == 1 and case["blocked_setter_capacities"] == [3]


def _p3a_sec_r4_gateway_retry(tmp_path, monkeypatch, server, case):
    import hashlib
    import importlib
    import json
    from types import SimpleNamespace

    from keepercommander import api as native_api
    from keepercommander import utils
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest import api
    from keeper_manifest.core.checkpoint import RunJournal

    cli = importlib.import_module("keeper_manifest.cli.main")
    params = server.handler._get_keeper_params()
    params.account_uid = "synthetic-authenticated-account-uid"
    params.rest_context = SimpleNamespace(server_base="https://synthetic-keeper.example")
    server.rows.append(
        pam_pb2.PAMController(
            controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
        )
    )
    provider, _ = _commander_provider(monkeypatch)
    provider._folder_uid, provider._manifest_name, provider._manifest_source = "F1", "edge-ha", {}
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(
        provider,
        "_context_identity_for_params",
        lambda *_: server.handler._effective_context_for_params(params),
    )
    monkeypatch.setattr(cli, "_make_provider", lambda *a, **k: provider)
    source = tmp_path / "edge.yaml"
    body = "schema: gateway-ha.v1\nname: edge-ha\nclusters:\n  - name: edge-one\n    max_instances: %d\n"
    source.write_text(body % 5)
    initial_source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
    if case == "cross-path-refused":
        alternate = tmp_path / "alternate"
        alternate.mkdir()
        plan_source = alternate / "edge.yaml"
        plan_source.write_text(body % 5)
    else:
        plan_source = source
    native = native_api.communicate_rest
    trace = []
    phase = "planning"

    def observed_rest(active, request, endpoint, **kwargs):
        assert active is params
        if endpoint == "pam/set_controller_max_instance_count":
            trace.append(
                {
                    "kind": "write",
                    "phase": phase,
                    "uid": utils.base64_url_encode(request.controllerUid),
                    "max_instances": request.maxInstanceCount,
                }
            )
        value = native(active, request, endpoint, **kwargs)
        if endpoint == "pam/get_controllers":
            trace.append(
                {
                    "kind": "read",
                    "phase": phase,
                    "rows": [
                        {
                            "uid": utils.base64_url_encode(row.controllerUid),
                            "max_instances": row.maxInstanceCount,
                        }
                        for row in value.controllers
                    ],
                }
            )
        return value

    monkeypatch.setattr(native_api, "communicate_rest", observed_rest)
    gateway_helper.invalidate_gateway_cache()
    supplied = api.plan(plan_source, provider="commander", folder_uid="F1")
    assert supplied.changes[0].after["max_instances"] == 5
    if case == "prepared-bound":
        from keeper_manifest.core.planner import PreparedPlan

        # Native preparation legitimately binds an unresolved name selector to
        # the observed UID. Recovery must consume that frozen binding too.
        supplied.changes[0].keeper_uid = None
        supplied = PreparedPlan.from_plan(
            supplied,
            context=provider._context_identity_for_params(),
            target_uids={0: "FRUVFRUVFRUVFRUVFRUVFQ"},
        )
    phase = "interrupted-apply"

    def lose_response(params, request, endpoint, **kwargs):
        value = observed_rest(params, request, endpoint, **kwargs)
        if endpoint == "pam/set_controller_max_instance_count":
            raise KeyboardInterrupt("synthetic after-effect response loss")
        return value

    from keeper_manifest.core.planner import PreparedPlan

    ctx_id = provider._context_identity_for_params()
    prepared_supplied = (
        supplied
        if isinstance(supplied, PreparedPlan)
        else PreparedPlan.from_plan(supplied, context=ctx_id)
    )
    if case == "cross-path-refused":
        monkeypatch.setattr(native_api, "communicate_rest", observed_rest)
        refused = api.apply(
            prepared_supplied,
            manifest_path=source,
            provider="commander",
            folder_uid="F1",
            auto_approve=True,
        )
        return refused, [], {"native_order": trace, "unresolved_count": 0}
    monkeypatch.setattr(native_api, "communicate_rest", lose_response)
    with pytest.raises(KeyboardInterrupt, match="after-effect"):
        api.apply(
            prepared_supplied,
            manifest_path=source,
            provider="commander",
            folder_uid="F1",
            auto_approve=True,
        )
    assert server.rows[0].maxInstanceCount == 5 and len(server.writes) == 1
    monkeypatch.setattr(native_api, "communicate_rest", observed_rest)
    phase = "retry"
    gateway_helper.invalidate_gateway_cache()
    journal = Path(str(source) + ".keeper-manifest-journal")
    events = json.loads(journal.read_text())["events"]
    operation = next(e["operation_id"] for e in events if e["phase"] == "intent")
    if case == "changed-retry":
        source.write_text(body % 3)
        retry = PreparedPlan.from_plan(
            api.plan(source, provider="commander", folder_uid="F1"), context=ctx_id
        )
    else:
        retry = prepared_supplied
    result = api.apply(
        retry, manifest_path=source, provider="commander", folder_uid="F1", auto_approve=True
    )
    phases = [
        e["phase"]
        for e in json.loads(journal.read_text())["events"]
        if e.get("operation_id") == operation
    ]
    gateway_helper.invalidate_gateway_cache()
    unresolved = RunJournal.open(source, initial_source_sha).unresolved
    return result, phases, {"native_order": trace, "unresolved_count": len(unresolved)}


def test_p3a_sec_r4_06_same_supplied_plan_reconciles_consumed_intent(
    tmp_path, monkeypatch, km15_r4_native_gateway, record_property
):
    result, phases, evidence = _p3a_sec_r4_gateway_retry(
        tmp_path, monkeypatch, km15_r4_native_gateway, "same-supplied"
    )
    record_property("gateway_recovery", __import__("json").dumps(evidence))
    assert result.exit_code == 0, (
        "P3A-SEC-06: same supplied5 retry against canonical3 refused: " + result.stderr
    )
    assert "verified" in phases


def test_p3a_sec_r4_06_changed_retry_refused_control(
    tmp_path, monkeypatch, km15_r4_native_gateway, record_property
):
    result, phases, evidence = _p3a_sec_r4_gateway_retry(
        tmp_path, monkeypatch, km15_r4_native_gateway, "changed-retry"
    )
    record_property("gateway_recovery", __import__("json").dumps(evidence))
    assert result.exit_code != 0 and "verified" not in phases
    assert len(km15_r4_native_gateway.writes) == 1


def test_p3a_sec_r4_06_matching_source_control(
    tmp_path, monkeypatch, km15_r4_native_gateway, record_property
):
    result, phases, evidence = _p3a_sec_r4_gateway_retry(
        tmp_path, monkeypatch, km15_r4_native_gateway, "matching-source"
    )
    record_property("gateway_recovery", __import__("json").dumps(evidence))
    assert result.exit_code == 0, result.stderr
    assert "verified" in phases and evidence["unresolved_count"] == 0
    trace = evidence["native_order"]
    writes = [(index, event) for index, event in enumerate(trace) if event["kind"] == "write"]
    assert len(writes) in (1, 2), trace
    assert len(km15_r4_native_gateway.writes) == len(writes)
    assert all(
        event["uid"] == "FRUVFRUVFRUVFRUVFRUVFQ" and event["max_instances"] == 5
        for index, event in writes
    ), trace
    assert any(
        event["kind"] == "read"
        and event["phase"] == "retry"
        and any(
            row["uid"] == "FRUVFRUVFRUVFRUVFRUVFQ" and row["max_instances"] == 5
            for row in event["rows"]
        )
        for event in trace[writes[0][0] + 1 :]
    ), trace
    if len(writes) == 2:
        first, second = writes[0][0], writes[1][0]
        assert any(
            event["kind"] == "read"
            and event["phase"] == "retry"
            and any(
                row["uid"] == "FRUVFRUVFRUVFRUVFRUVFQ" and row["max_instances"] == 5
                for row in event["rows"]
            )
            for event in trace[first + 1 : second]
        ), trace


def test_p3a_sec_r4_06_prepared_retry_preserves_native_bound_target(
    tmp_path, monkeypatch, km15_r4_native_gateway, record_property
):
    result, phases, evidence = _p3a_sec_r4_gateway_retry(
        tmp_path, monkeypatch, km15_r4_native_gateway, "prepared-bound"
    )
    record_property("gateway_recovery", __import__("json").dumps(evidence))
    assert result.exit_code == 0, (
        "P3A-SEC-06: recovery flattened the prepared native bound target: " + result.stderr
    )
    assert "verified" in phases and evidence["unresolved_count"] == 0
    writes = [event for event in evidence["native_order"] if event["kind"] == "write"]
    assert 1 <= len(writes) <= 2
    assert all(
        event["uid"] == "FRUVFRUVFRUVFRUVFRUVFQ" and event["max_instances"] == 5 for event in writes
    )


def test_p3a_sec_r4_06_cross_path_same_content_refused_c327(
    tmp_path, monkeypatch, km15_r4_native_gateway, record_property
):
    """C327: canonical manifest path is an authorization input even for identical YAML content."""
    result, phases, evidence = _p3a_sec_r4_gateway_retry(
        tmp_path, monkeypatch, km15_r4_native_gateway, "cross-path-refused"
    )
    record_property("gateway_recovery", __import__("json").dumps(evidence))
    assert result.exit_code == 5, result.stderr
    assert "does not match the target manifest" in result.stderr
    assert not phases and len(km15_r4_native_gateway.writes) == 0


def test_apply_readback_mismatch_includes_expected_and_observed(monkeypatch):
    from keepercommander import api
    from keepercommander.commands import discoveryrotation
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.interfaces import ContextIdentity

    uid_bytes = b"\x15" * 16
    app_bytes = b"\x22" * 16
    app_uid = base64.urlsafe_b64encode(app_bytes).decode("ascii").rstrip("=")
    params = types.SimpleNamespace(
        user="offline",
        session_token="syn",
        enterprise_id="T1",
        record_cache={
            app_uid: {"version": 5, "data_unencrypted": b'{"type":"app","title":"edge-app"}'}
        },
    )

    def communicate_rest(_params, _req, endpoint, **kw):
        gateway_helper._gateway_cache_result = None
        gateway_helper._gateway_cache_time = 0
        if endpoint == "pam/get_controllers":
            response = kw["rs_type"]()
            response.controllers.extend(
                [
                    pam_pb2.PAMController(
                        controllerUid=uid_bytes,
                        controllerName="edge-one",
                        maxInstanceCount=0,
                        applicationUid=app_bytes,
                    )
                ]
            )
            return response
        assert endpoint == "pam/set_controller_max_instance_count"
        return b""

    monkeypatch.setattr(api, "communicate_rest", communicate_rest)
    monkeypatch.setattr(discoveryrotation, "ensure_gateway_management_allowed", lambda _p: True)
    monkeypatch.setattr(
        discoveryrotation, "ensure_gateway_application_access", lambda _p, _g, _c: None
    )

    handler = GatewayHaHandler(
        get_keeper_params=lambda: params,
        ensure_keepercommander_version_for_apply=lambda **kw: None,
        resolve_context=lambda _p: ContextIdentity(
            principal="offline", provider="commander", tenant_id="T1", folder_uid="F1"
        ),
    )
    plan = Plan(
        "m",
        [
            Change(
                ChangeKind.UPDATE,
                "ha.one",
                "gateway_ha_cluster",
                "edge-one",
                before={"max_instances": 1},
                after={"gateway": "edge-one", "max_instances": 2},
            )
        ],
        ["ha.one"],
    )
    with pytest.raises(CapabilityError) as exc_info:
        handler.apply_gateway_ha_plan(plan, dry_run=False)
    err = exc_info.value
    assert "expected=2" in err.reason
    assert "observed=1" in err.reason
    assert err.context["expected_max_instances"] == 2
    assert err.context["observed_max_instances"] == 1
