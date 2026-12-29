"""Unit tests for direct Commander SDK/protobuf/DAG unblockers in keeper-manifest."""

from __future__ import annotations

import base64
import sys
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.pam.gateway_ha_diff import compute_gateway_ha_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.enterprise import (
    _enterprise_role_enforcements_from_params,
)
from keeper_manifest.providers._commander_handlers.compliance import ComplianceHandler
from keeper_manifest.providers._commander_handlers.gateway_ha import GatewayHaHandler
from keeper_manifest.providers._commander_handlers.keeper_drive import (
    _resolve_keeper_drive_folder_uid,
    _resolve_keeper_drive_record_uid,
)
from keeper_manifest.providers._commander_handlers.rotation import RotationHandler
from keeper_manifest.providers._commander_mixins.workflow_epm_bridges import (
    apply_ai_policy_plan,
    apply_cloud_jit_plan,
    apply_db_access_plan,
    apply_itsm_gate_plan,
    apply_mcp_binding_plan,
    apply_pipeline_env_plan,
    apply_slack_gate_plan,
    apply_spiffe_plan,
    discover_ai_policy,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_epm import (
    apply_epm_policy_plan,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_jit import (
    apply_jit_dag_settings,
    discover_jit_dag_settings,
    remove_jit_dag_settings,
)
from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
    _enrich_connection_profile_from_dag,
    apply_connection_profile_m_plan,
)
from keeper_manifest.providers.ai_policy_provider import AiPolicyProvider


def _change(
    *,
    kind: ChangeKind,
    uid_ref: str,
    resource_type: str,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    title: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=title or uid_ref,
        before=before or {},
        after=after or {},
    )


def _plan(changes: list[Change]) -> Plan:
    return Plan(manifest_name="test", changes=changes)


def _fake_provider(params: Any = None) -> Any:
    p = params or SimpleNamespace(enterprise={"nodes": []})
    return SimpleNamespace(
        _get_keeper_params=lambda: p,
        _with_keeper_session_refresh=lambda fn: fn(),
        _ensure_keepercommander_version_for_apply=lambda: None,
    )


def test_gateway_ha_discover_via_protobuf_gateway_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    raw_uid = b"0123456789abcdef"
    expected_uid = base64.urlsafe_b64encode(raw_uid).decode("ascii").rstrip("=")

    fake_gw = SimpleNamespace(
        controllerUid=raw_uid,
        controllerName="gw-primary",
        applicationUid=raw_uid,
        maxInstanceCount=4,
    )
    fake_pam_pkg = ModuleType("keepercommander.commands.pam")
    fake_mod = ModuleType("keepercommander.commands.pam.gateway_helper")
    fake_mod.get_all_gateways = lambda params: [fake_gw]  # type: ignore[attr-defined]
    fake_pam_pkg.gateway_helper = fake_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam", fake_pam_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.gateway_helper", fake_mod)

    handler = GatewayHaHandler(
        get_keeper_params=lambda: SimpleNamespace(),
        with_keeper_session_refresh=lambda fn: fn(),
    )
    res = handler.discover_gateway_ha(None)
    assert expected_uid in res
    assert res[expected_uid]["gateway_uid"] == expected_uid
    assert res[expected_uid]["max_instances"] == 4


def test_compute_gateway_ha_diff_live_vs_desired() -> None:
    class FakeCluster:
        def __init__(self, uid_ref: str, gateway_uid_ref: str, max_instances: int) -> None:
            self.uid_ref = uid_ref
            self.name = uid_ref
            self.gateway_uid_ref = gateway_uid_ref
            self.max_instances = max_instances

        def model_dump(self, **kwargs: Any) -> dict[str, Any]:
            return {
                "uid_ref": self.uid_ref,
                "gateway_uid_ref": self.gateway_uid_ref,
                "max_instances": self.max_instances,
            }

    manifest = SimpleNamespace(
        name="ha-test",
        clusters=[
            FakeCluster("pool-same", "gw-1", 3),
            FakeCluster("pool-diff", "gw-2", 5),
            FakeCluster("pool-new", "gw-3", 2),
        ],
    )
    live = {
        "gw-1": {"uid": "gw-1", "gateway_uid": "gw-1", "name": "gw-1", "max_instances": 3},
        "gw-2": {"uid": "gw-2", "gateway_uid": "gw-2", "name": "gw-2", "max_instances": 2},
    }
    changes = compute_gateway_ha_diff(manifest, live)  # type: ignore[arg-type]
    by_ref = {c.uid_ref: c for c in changes}
    assert by_ref["pool-same"].kind is ChangeKind.NOOP
    assert by_ref["pool-diff"].kind is ChangeKind.UPDATE
    assert by_ref["pool-diff"].before["max_instances"] == 2
    assert by_ref["pool-diff"].after["max_instances"] == 5
    assert by_ref["pool-new"].kind is ChangeKind.CREATE

    with pytest.raises(NotImplementedError):
        compute_gateway_ha_diff(manifest, {"clusters": []})  # type: ignore[arg-type]


def test_enterprise_role_enforcements_from_params() -> None:
    params = SimpleNamespace(
        enterprise={
            "role_enforcements": [
                {
                    "role_id": 101,
                    "enforcements": {
                        "require_two_factor": True,
                        "master_password_minimum_length": 16,
                    },
                },
                {
                    "role_id": 101,
                    "enforcement_type": "restrict_ip_addresses",
                    "value": "10.0.0.0/8",
                },
            ]
        }
    )
    grouped = _enterprise_role_enforcements_from_params(params)
    assert grouped["101"]["require_two_factor"] is True
    assert grouped["101"]["master_password_minimum_length"] == 16
    assert grouped["role.101"]["require_two_factor"] is True


def test_keeper_drive_nested_share_cache_fallback() -> None:
    fake_kd_mod = SimpleNamespace()
    params = SimpleNamespace(
        folder_cache={},
        record_cache={},
        nested_share_folders={"ns-folder-1": {"name": "Shared Architecture"}},
        nested_share_records={"ns-folder-1": ["ns-rec-1"]},
        nested_share_record_data={"ns-rec-1": {"title": "Runbook Doc"}},
    )
    assert _resolve_keeper_drive_folder_uid(fake_kd_mod, params, "Shared Architecture") is None
    assert _resolve_keeper_drive_record_uid(fake_kd_mod, params, "Runbook Doc") is None


def test_connection_profile_delete_and_dag_enrichment(monkeypatch: pytest.MonkeyPatch) -> None:
    executed: list[dict[str, Any]] = []

    class FakeEditCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            executed.append(kwargs)

    fake_mod = ModuleType("keepercommander.commands.tunnel_and_connections")
    fake_mod.PAMConnectionEditCommand = FakeEditCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.tunnel_and_connections", fake_mod)

    plan = _plan(
        [
            _change(
                kind=ChangeKind.DELETE,
                uid_ref="cp-ssh",
                resource_type="pam_connection_profile",
                before={"record_uid_ref": "rec-123", "configuration_uid": "cfg-456"},
            )
        ]
    )
    with pytest.raises(CapabilityError, match="DELETE.*unsupported"):
        apply_connection_profile_m_plan(_fake_provider(), plan, dry_run=False)
    assert executed == []

    class FakeTunnelDAG:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.linking_dag = SimpleNamespace(
                get_vertex=lambda uid: SimpleNamespace(
                    get_data=lambda: SimpleNamespace(
                        content_as_dict={
                            "allowedSettings": {
                                "connections": True,
                                "typescriptRecording": True,
                                "sessionRecording": True,
                            }
                        }
                    )
                )
            )

    fake_dto_mod = ModuleType("keepercommander.commands.pam.pam_dto")
    fake_dto_mod.GatewayAction = object  # type: ignore[attr-defined]
    fake_tgraph_mod = ModuleType("keepercommander.commands.tunnel.port_forward.TunnelGraph")
    fake_tgraph_mod.TunnelDAG = FakeTunnelDAG  # type: ignore[attr-defined]
    fake_tdag_mod = ModuleType("keepercommander.commands.tunnel.port_forward.tunnel_helpers")
    fake_tdag_mod.get_keeper_tokens = lambda params: (b"tok", b"key", b"tkey")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.pam_dto", fake_dto_mod)
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.tunnel.port_forward.TunnelGraph", fake_tgraph_mod
    )
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.tunnel.port_forward.tunnel_helpers", fake_tdag_mod
    )
    rows: dict[str, Any] = {"rec-123": {"uid": "rec-123", "title": "SSH Host"}}
    _enrich_connection_profile_from_dag(
        _fake_provider(),
        {"profiles": [{"record_uid_ref": "rec-123", "configuration_uid": "cfg-456"}]},
        rows,
    )
    assert rows["rec-123"]["connections_enabled"] is True
    assert rows["rec-123"]["typescript_recording"] is True
    assert rows["rec-123"]["recording"] is True


def test_pam_extended_service_mapping_and_rotation_schedule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class FakeAddCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("service_add", kwargs))

    class FakeRemoveCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("service_remove", kwargs))

    class FakeRotCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("rot_new", kwargs))

    fake_add_mod = ModuleType("keepercommander.commands.pam_service.add")
    fake_add_mod.PAMActionServiceAddCommand = FakeAddCmd  # type: ignore[attr-defined]
    fake_rem_mod = ModuleType("keepercommander.commands.pam_service.remove")
    fake_rem_mod.PAMActionServiceRemoveCommand = FakeRemoveCmd  # type: ignore[attr-defined]
    fake_disc_mod = ModuleType("keepercommander.commands.discoveryrotation")
    fake_disc_mod.PAMCreateRecordRotationCommand = FakeRotCmd  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_service.add", fake_add_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_service.remove", fake_rem_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discoveryrotation", fake_disc_mod)

    plan = _plan(
        [
            _change(
                kind=ChangeKind.CREATE,
                uid_ref="svc-1",
                resource_type="pam_extended_service_mapping",
                after={
                    "gateway_uid": "GW_1_AAAAAAAAAAAAAAAAA",
                    "machine_uid": "MACH_1_AAAAAAAAAAAAAAA",
                    "user_uid": "USR_1_AAAAAAAAAAAAAAAA",
                    "mapping_type": "service",
                },
            ),
            _change(
                kind=ChangeKind.DELETE,
                uid_ref="svc-2",
                resource_type="pam_extended_service_mapping",
                before={
                    "gateway_uid": "GW_1_AAAAAAAAAAAAAAAAA",
                    "machine_uid": "MACH_1_AAAAAAAAAAAAAAA",
                    "user_uid": "USR_1_AAAAAAAAAAAAAAAA",
                    "mapping_type": "task",
                },
            ),
            _change(
                kind=ChangeKind.CREATE,
                uid_ref="sched-1",
                resource_type="pam_extended_rotation_schedule",
                after={
                    "record_uid": "REC_ROT_1_AAAAAAAAAAAA",
                    "configuration_uid": "CFG_1_AAAAAAAAAAAAAAAA",
                    "cron": "0 3 * * *",
                },
            ),
        ],
    )
    plan.allow_delete = True
    fake_api_mod = ModuleType("keepercommander.api")
    fake_api_mod.sync_down = lambda params: None  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api_mod)
    if "keepercommander" in sys.modules:
        monkeypatch.setattr(sys.modules["keepercommander"], "api", fake_api_mod, raising=False)

    handler = RotationHandler(
        get_keeper_params=lambda: SimpleNamespace(
            sync_down_token="tok",
            batch_mode=True,
            record_cache={
                "REC_ROT_1_AAAAAAAAAAAA": {"record_uid": "REC_ROT_1_AAAAAAAAAAAA"},
                "CFG_1_AAAAAAAAAAAAAAAA": {"record_uid": "CFG_1_AAAAAAAAAAAAAAAA"},
                "GW_1_AAAAAAAAAAAAAAAAA": {"record_uid": "GW_1_AAAAAAAAAAAAAAAAA"},
                "MACH_1_AAAAAAAAAAAAAAA": {"record_uid": "MACH_1_AAAAAAAAAAAAAAA"},
                "USR_1_AAAAAAAAAAAAAAAA": {"record_uid": "USR_1_AAAAAAAAAAAAAAAA"},
            },
            record_owner_cache={
                "REC_ROT_1_AAAAAAAAAAAA": SimpleNamespace(owner=True),
                "CFG_1_AAAAAAAAAAAAAAAA": SimpleNamespace(owner=True),
                "GW_1_AAAAAAAAAAAAAAAAA": SimpleNamespace(owner=True),
                "MACH_1_AAAAAAAAAAAAAAA": SimpleNamespace(owner=True),
                "USR_1_AAAAAAAAAAAAAAAA": SimpleNamespace(owner=True),
            },
        ),
        with_keeper_session_refresh=lambda fn: fn(),
        discover_privileged_access=lambda _m: {},
        ensure_keepercommander_version_for_apply=lambda: None,
    )
    outcomes = handler.apply_pam_extended_plan(plan, dry_run=False)
    by_ref = {o.uid_ref: o.action for o in outcomes}
    assert by_ref == {"svc-1": "create", "svc-2": "delete", "sched-1": "create"}
    call_names = {c[0] for c in calls}
    assert call_names == {"service_add", "service_remove", "rot_new"}


def test_epm_watchlist_and_approval_apply(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    coll_del_uid = "COLL_UID_2_AAAAAAAAAAA"
    req_uid = "REQ_99_AAAAAAAAAAAAAAA"

    class FakeCollAdd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("coll_add", kwargs))

    class FakeApprovalAction:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append(("approval_action", kwargs))

    fake_pedm = ModuleType("keepercommander.commands.pedm.pedm_admin")
    fake_pedm.PedmCollectionAddCommand = FakeCollAdd  # type: ignore[attr-defined]
    fake_pedm.PedmApprovalStatusCommand = FakeApprovalAction  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pedm.pedm_admin", fake_pedm)

    coll_entity = SimpleNamespace(
        collection_uid=coll_del_uid,
        collection_type=202,
        collection_data={
            "Name": "Old Watchlist",
            "keeper_manifest_marker": {
                "manager": "keeper-manifest",
                "manifest": "test-manifest",
                "uid_ref": "wl-2",
            },
        },
    )

    class _FakePedmPlugin:
        collections = SimpleNamespace(
            get_entity=lambda uid: coll_entity if uid == coll_del_uid else None,
            get_all_entities=lambda: [coll_entity],
        )

        def sync_down(self) -> None:
            return None

        def modify_collections(
            self, *, remove_collections: list[str] | None = None, **_kw: Any
        ) -> Any:
            calls.append(("coll_del", {"remove_collections": list(remove_collections or [])}))
            return SimpleNamespace(
                add=[],
                update=[],
                remove=[
                    SimpleNamespace(entity_uid=u, success=True, message="")
                    for u in (remove_collections or [])
                ],
            )

    kc_pkg = sys.modules.get("keepercommander") or ModuleType("keepercommander")
    pedm_pkg = ModuleType("keepercommander.pedm")
    admin_plugin_mod = ModuleType("keepercommander.pedm.admin_plugin")
    admin_plugin_mod.get_pedm_plugin = lambda _p: _FakePedmPlugin()  # type: ignore[attr-defined]
    pedm_pkg.admin_plugin = admin_plugin_mod  # type: ignore[attr-defined]
    setattr(kc_pkg, "pedm", pedm_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander", kc_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm", pedm_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.pedm.admin_plugin", admin_plugin_mod)

    plan = Plan(
        manifest_name="test-manifest",
        changes=[
            _change(
                kind=ChangeKind.CREATE,
                uid_ref="wl-1",
                resource_type="epm_watchlist",
                after={"title": "Critical Binaries", "collection_type": "202"},
            ),
            _change(
                kind=ChangeKind.DELETE,
                uid_ref="wl-2",
                resource_type="epm_watchlist",
                before={"collection_uid": coll_del_uid},
            ),
            _change(
                kind=ChangeKind.UPDATE,
                uid_ref="appr-1",
                resource_type="epm_approver",
                after={"approve": req_uid},
            ),
        ],
        order=["wl-1", "wl-2", "appr-1"],
        allow_delete=True,
    )
    outcomes = apply_epm_policy_plan(
        _fake_provider(),
        plan,
        dry_run=False,
    )
    by_ref = {o.uid_ref: o.action for o in outcomes}
    assert by_ref == {"wl-1": "create", "wl-2": "delete", "appr-1": "update"}
    call_names = {c[0] for c in calls}
    assert call_names == {"coll_add", "coll_del", "approval_action"}


def test_jit_and_ai_policy_pam_dag_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    dag_calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
    fake_pam_import_pkg = ModuleType("keepercommander.commands.pam_import")
    fake_ai_mod = ModuleType("keepercommander.commands.pam_import.keeper_ai_settings")
    fake_ai_mod.set_resource_jit_settings = (  # type: ignore[attr-defined]
        lambda params, resource_uid, config_uid, jit_settings, **kw: (
            dag_calls.append(("set_jit", (resource_uid, config_uid, jit_settings), kw)) or True
        )
    )
    fake_ai_mod.remove_resource_jit_settings = (  # type: ignore[attr-defined]
        lambda params, resource_uid, config_uid, **kw: (
            dag_calls.append(("rem_jit", (resource_uid, config_uid), kw)) or True
        )
    )
    fake_ai_mod.get_resource_jit_settings = (  # type: ignore[attr-defined]
        lambda params, resource_uid, config_uid: {"autoApprove": True, "maxDurationSeconds": 1800}
    )
    fake_ai_mod.set_resource_keeper_ai_settings = (  # type: ignore[attr-defined]
        lambda params, resource_uid, config_uid, ai_settings, **kw: (
            dag_calls.append(("set_ai", (resource_uid, config_uid, ai_settings), kw)) or True
        )
    )
    fake_ai_mod.remove_resource_keeper_ai_settings = (  # type: ignore[attr-defined]
        lambda params, resource_uid, config_uid, **kw: (
            dag_calls.append(("rem_ai", (resource_uid, config_uid), kw)) or True
        )
    )
    fake_ai_mod.get_resource_keeper_ai_settings = (  # type: ignore[attr-defined]
        lambda params, resource_uid, config_uid: {"riskThreshold": "medium", "auditLogging": True}
    )
    fake_pam_import_pkg.keeper_ai_settings = fake_ai_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_import", fake_pam_import_pkg)
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.pam_import.keeper_ai_settings", fake_ai_mod
    )

    res_uid = "RES_1_AAAAAAAAAAAAAAAA"
    cfg_uid = "CFG_1_AAAAAAAAAAAAAAAA"
    owned_params = SimpleNamespace(
        sync_down_token="tok",
        batch_mode=True,
        record_cache={res_uid: {}, cfg_uid: {}},
        record_owner_cache={
            res_uid: SimpleNamespace(owner=True),
            cfg_uid: SimpleNamespace(owner=True),
        },
    )
    fake_prov = SimpleNamespace(
        _get_keeper_params=lambda: owned_params,
        _with_keeper_session_refresh=lambda fn: fn(),
    )
    jit_outcomes: list[ApplyOutcome] = []
    apply_jit_dag_settings(
        fake_prov,
        _change(
            kind=ChangeKind.CREATE,
            uid_ref="jit-1",
            resource_type="jit_policy",
            after={
                "record_uid": res_uid,
                "pam_config_uid": cfg_uid,
                "jit_settings": {"autoApprove": True},
            },
        ),
        False,
        jit_outcomes,
    )
    assert len(jit_outcomes) == 1
    assert jit_outcomes[0].action == "create"

    rem_outcomes: list[ApplyOutcome] = []
    remove_jit_dag_settings(
        fake_prov,
        _change(
            kind=ChangeKind.DELETE,
            uid_ref="jit-1",
            resource_type="jit_policy",
            before={
                "record_uid": res_uid,
                "pam_config_uid": cfg_uid,
                "jit_settings": {"autoApprove": True},
            },
        ),
        False,
        rem_outcomes,
    )
    assert len(rem_outcomes) == 1
    assert rem_outcomes[0].action == "delete"

    assert discover_jit_dag_settings(
        fake_prov,
        {
            "policies": [
                {
                    "pam_config_uid": cfg_uid,
                    "resources": [{"record_uid": res_uid}],
                }
            ]
        },
    ) == {res_uid: {"autoApprove": True, "maxDurationSeconds": 1800}}

    provider = AiPolicyProvider(
        manifest_source={
            "policies": [{"uid_ref": "pol-1", "resource_uid": res_uid, "config_uid": cfg_uid}]
        },
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: owned_params)
    discovered = provider.discover_ai_policy_configuration()
    assert len(discovered["policies"]) == 1
    assert discovered["policies"][0]["uid_ref"] == "pol-1"

    ai_plan = _plan(
        [
            _change(
                kind=ChangeKind.CREATE,
                uid_ref="pol-1",
                resource_type="ai_policy",
                after={"resource_uid": res_uid, "config_uid": cfg_uid, "risk_threshold": "low"},
            )
        ]
    )
    ai_outcomes = provider.apply_ai_policy_plan(ai_plan, dry_run=False)
    assert ai_outcomes[0].action == "create"


def test_direct_commander_bridges_in_workflow_epm_bridges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    live_alerts: list[dict[str, Any]] = []
    r1_uid = "RES_1_AAAAAAAAAAAAAAAA"
    c1_uid = "CFG_1_AAAAAAAAAAAAAAAA"

    def _seed_bridge_params(p: Any) -> None:
        if not isinstance(getattr(p, "record_cache", None), dict):
            p.record_cache = {}
        if not isinstance(getattr(p, "record_owner_cache", None), dict):
            p.record_owner_cache = {}
        p.record_cache.setdefault(r1_uid, {"record_uid": r1_uid})
        p.record_cache.setdefault(c1_uid, {"record_uid": c1_uid})
        p.record_owner_cache.setdefault(r1_uid, SimpleNamespace(owner=True))
        p.record_owner_cache.setdefault(c1_uid, SimpleNamespace(owner=True))
        if not getattr(p, "enterprise", None):
            p.enterprise = {"nodes": [{"node_id": 1, "data": {}}]}

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.workflow_epm_bridges._hydrate_cold_vault_params",
        _seed_bridge_params,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins._shared._ensure_enterprise_session_queried",
        lambda p, **_kw: _seed_bridge_params(p) or False,
    )

    class FakeWorkflowCmd:
        def execute(self, params: Any, **kwargs: Any) -> dict[str, str]:
            calls.append("workflow")
            return {"uid": "wf-uid-1"}

    class FakeProvisionCmd:
        def execute(self, params: Any, **kwargs: Any) -> dict[str, str]:
            calls.append("provision")
            return {"uid": "prov-uid-1"}

    class FakeAuditAlertAddCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append("audit_alert")
            live_alerts.append({"id": 1, "name": str(kwargs.get("name") or ""), "recipients": []})

    class FakeConnEditCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            calls.append("conn_edit")

    app_1 = "AAAAAAAAAAAAAAAAAAAAAA"
    sec_1 = "CCCCCCCCCCCCCCCCCCCCCA"  # pragma: allowlist secret

    fake_clients_1: list[Any] = []
    fake_shares_1: list[Any] = [SimpleNamespace(secretUid=sec_1, editable=False)]

    class FakeKSMCmd:
        @staticmethod
        def get_app_record(params: Any, uid: str) -> Any:
            return params.record_cache.get(uid)

        @staticmethod
        def resolve_secret_uids(params: Any, secret_uids: list[str]) -> list[str]:
            return list(secret_uids)

        @staticmethod
        def add_client(params: Any, **kwargs: Any) -> None:
            calls.append("ksm_add_client")
            fake_clients_1.append(
                SimpleNamespace(
                    clientId=f"cli1-{len(fake_clients_1):02d}-synthetic-id",
                    clientName=kwargs.get("client_name", ""),
                )
            )

        @staticmethod
        def add_app_share(params: Any, *args: Any, **kwargs: Any) -> None:
            calls.append("ksm_add_share")

        @staticmethod
        def share_secret(**kwargs: Any) -> None:
            calls.append("ksm_add_share")
            for suid in kwargs.get("secret_uids", ()):
                fake_shares_1[:] = [s for s in fake_shares_1 if s.secretUid != suid]
                fake_shares_1.append(
                    SimpleNamespace(secretUid=suid, editable=bool(kwargs.get("is_editable", False)))
                )

        @staticmethod
        def update_secrets_user_permissions(params: Any, app_uid: str) -> None:
            return None

        @staticmethod
        def get_app_info(params: Any, app_uids: Any) -> list[Any]:
            return [
                SimpleNamespace(
                    appRecordUid=app_1,
                    shares=list(fake_shares_1),
                    clients=list(fake_clients_1),
                )
            ]

    fake_wf = ModuleType("keepercommander.commands.workflow.config_commands")
    fake_wf.WorkflowCreateCommand = FakeWorkflowCmd  # type: ignore[attr-defined]
    fake_wf.WorkflowUpdateCommand = FakeWorkflowCmd  # type: ignore[attr-defined]
    fake_wf.WorkflowDeleteCommand = FakeWorkflowCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.workflow.config_commands", fake_wf)

    fake_pam_acc = ModuleType("keepercommander.commands.pam_cloud.pam_privileged_access")
    fake_pam_acc.PAMAccessUserProvisionCommand = FakeProvisionCmd  # type: ignore[attr-defined]
    fake_pam_acc.PAMAccessUserDeprovisionCommand = FakeProvisionCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.pam_cloud.pam_privileged_access", fake_pam_acc
    )

    fake_alerts = ModuleType("keepercommander.commands.audit_alerts")
    fake_alerts.AuditAlertAdd = FakeAuditAlertAddCmd  # type: ignore[attr-defined]
    fake_alerts.AuditAlertRecipients = type(  # type: ignore[attr-defined]
        "FakeAuditAlertRecipientsCmd",
        (),
        {"execute": lambda self, params, **kwargs: calls.append("audit_alert_recip")},
    )
    fake_alerts.AuditSettingMixin = SimpleNamespace(  # type: ignore[attr-defined]
        invalidate_alerts=lambda: None,
        load_settings=lambda params, reload=False: {"AuditAlertFilter": list(live_alerts)},
    )
    monkeypatch.setitem(sys.modules, "keepercommander.commands.audit_alerts", fake_alerts)

    fake_cfg = ModuleType("keepercommander.commands.tunnel_and_connections")
    fake_cfg.PAMConnectionEditCommand = FakeConnEditCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.tunnel_and_connections", fake_cfg)

    fake_ksm = ModuleType("keepercommander.commands.ksm")
    fake_ksm.KSMCommand = FakeKSMCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", fake_ksm)

    fake_pam_import_pkg = ModuleType("keepercommander.commands.pam_import")
    fake_ai = ModuleType("keepercommander.commands.pam_import.keeper_ai_settings")
    fake_ai.set_resource_keeper_ai_settings = lambda *a, **k: True  # type: ignore[attr-defined]
    fake_ai.get_resource_keeper_ai_settings = lambda *a, **k: {"enabled": True}  # type: ignore[attr-defined]
    fake_pam_import_pkg.keeper_ai_settings = fake_ai  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam_import", fake_pam_import_pkg)
    monkeypatch.setitem(
        sys.modules, "keepercommander.commands.pam_import.keeper_ai_settings", fake_ai
    )

    from keepercommander.params import RecordOwner

    prov = _fake_provider(
        SimpleNamespace(
            enterprise={"nodes": []},
            record_cache={
                app_1: {
                    "record_uid": app_1,
                    "version": 5,
                    "data_unencrypted": b'{"type":"app","title":"App"}',
                    "record_key_unencrypted": b"k" * 32,
                },
                sec_1: {"record_uid": sec_1},
            },
            record_owner_cache={app_1: RecordOwner(True, b"self")},
        )
    )

    assert (
        apply_ai_policy_plan(
            prov,
            _plan(
                [
                    _change(
                        kind=ChangeKind.CREATE,
                        uid_ref="aip-1",
                        resource_type="ai_policy",
                        after={"resource_uid": r1_uid, "config_uid": c1_uid},
                    )
                ]
            ),
            dry_run=False,
        )[0].action
        == "create"
    )
    assert (
        len(
            discover_ai_policy(
                prov,
                {"policies": [{"uid_ref": "aip-1", "resource_uid": r1_uid, "config_uid": c1_uid}]},
            )["policies"]
        )
        == 1
    )

    assert (
        apply_cloud_jit_plan(
            prov,
            _plan(
                [
                    _change(
                        kind=ChangeKind.CREATE,
                        uid_ref="cj-1",
                        resource_type="cloud_jit_grant",
                        after={
                            "config_uid": c1_uid,
                            "resource_uid": r1_uid,
                            "username": "alice@example.com",
                        },
                    )
                ]
            ),
            dry_run=False,
        )[0].action
        == "create"
    )
    assert (
        apply_itsm_gate_plan(
            prov,
            _plan(
                [
                    _change(
                        kind=ChangeKind.CREATE,
                        uid_ref="itsm-1",
                        resource_type="itsm_gate",
                        after={"record_uid": r1_uid, "title": "ServiceNow Gate"},
                    )
                ]
            ),
            dry_run=False,
        )[0].action
        == "create"
    )
    assert (
        apply_slack_gate_plan(
            prov,
            _plan(
                [
                    _change(
                        kind=ChangeKind.CREATE,
                        uid_ref="slk-1",
                        resource_type="slack_gate",
                        after={
                            "record_uid": r1_uid,
                            "title": "Slack SecOps",
                            "webhook_url": "https://hooks.slack.com/x",
                        },
                    )
                ]
            ),
            dry_run=False,
        )[0].action
        == "create"
    )
    assert (
        apply_db_access_plan(
            prov,
            _plan(
                [
                    _change(
                        kind=ChangeKind.CREATE,
                        uid_ref="db-1",
                        resource_type="db_access_policy",
                        after={"record_uid": r1_uid, "configuration_uid": c1_uid},
                    )
                ]
            ),
            dry_run=False,
        )[0].action
        == "create"
    )
    assert (
        apply_pipeline_env_plan(
            prov,
            _plan(
                [
                    _change(
                        kind=ChangeKind.CREATE,
                        uid_ref="pipe-1",
                        resource_type="pipeline_env",
                        after={"app_uid": app_1},
                    )
                ]
            ),
            dry_run=False,
        )[0].action
        == "create"
    )
    assert (
        apply_mcp_binding_plan(
            prov,
            _plan(
                [
                    _change(
                        kind=ChangeKind.CREATE,
                        uid_ref="mcp-1",
                        resource_type="mcp_binding",
                        after={"app_uid": app_1, "record_uid": sec_1},
                    )
                ]
            ),
            dry_run=False,
        )[0].action
        == "create"
    )
    assert (
        apply_spiffe_plan(
            prov,
            _plan(
                [
                    _change(
                        kind=ChangeKind.CREATE,
                        uid_ref="spiffe-1",
                        resource_type="spiffe_binding",
                        after={"app_uid": app_1, "spiffe_id": "spiffe://prod/ns/default/sa/web"},
                    )
                ]
            ),
            dry_run=False,
        )[0].action
        == "create"
    )
    assert {
        "workflow",
        "provision",
        "audit_alert",
        "conn_edit",
        "ksm_add_client",
        "ksm_add_share",
    } <= set(calls)


def test_compliance_attestation_vault_record_and_evidence_webhook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands import audit_alerts

    load_calls = {"n": 0}

    def _fake_load_settings(cls: Any, params: Any, reload: bool = False) -> dict[str, Any]:
        load_calls["n"] += 1
        if load_calls["n"] == 1:
            return {"AuditAlertFilter": []}
        return {"AuditAlertFilter": [{"id": 42, "name": "Hourly Audit Stream"}]}

    monkeypatch.setattr(
        audit_alerts.AuditSettingMixin,
        "load_settings",
        classmethod(_fake_load_settings),
    )
    cmd_calls: list[list[str]] = []

    def fake_run_cmd(argv: list[str]) -> str:
        cmd_calls.append(argv)
        return "created-uid-123"

    comp_folder_uid = "FLD_SOC2_AAAAAAAAAAAAA"
    comp_params = SimpleNamespace(
        sync_down_token="tok",
        enterprise={"alerts": []},
        folder_cache={comp_folder_uid: SimpleNamespace(uid=comp_folder_uid, type="user_folder")},
        shared_folder_cache={},
    )
    handler = ComplianceHandler(
        run_cmd=fake_run_cmd,
        apply_manifest_path=None,
        get_keeper_params=lambda: comp_params,
    )
    comp_plan = _plan(
        [
            _change(
                kind=ChangeKind.CREATE,
                uid_ref="att-1",
                resource_type="compliance_attestation_record",
                after={"title": "SOC2 Attestation", "folder_uid": comp_folder_uid},
            )
        ]
    )
    comp_outcomes = handler.apply_compliance_m_plan(comp_plan, dry_run=False)
    assert comp_outcomes[0].action == "create"
    assert comp_outcomes[0].keeper_uid == "created-uid-123"
    assert cmd_calls[0][:2] == ["record-add", "--title=SOC2 Attestation"]

    ev_plan = _plan(
        [
            _change(
                kind=ChangeKind.CREATE,
                uid_ref="ev-1",
                resource_type="evidence_export_schedule",
                after={
                    "title": "Hourly Audit Stream",
                    "report": "security-audit",
                    "schedule": "0 * * * *",
                    "webhook_url": "https://siem.example.com/keeper-webhook",
                },
            )
        ]
    )
    ev_outcomes = handler.apply_evidence_stream_plan(ev_plan, dry_run=False)
    assert ev_outcomes[0].action == "create"
    assert cmd_calls[1][:2] == ["audit-alert", "add"]


def test_live_diff_unblocked_for_all_19_previously_offline_families() -> None:
    from keeper_manifest.core.domains.ai.agent_kit_diff import compute_agent_kit_diff
    from keeper_manifest.core.domains.ai.agent_memory_policy_diff import (
        compute_agent_memory_policy_diff,
    )
    from keeper_manifest.core.domains.ai.agentic_skill_policy_diff import (
        compute_agentic_skill_policy_diff,
    )
    from keeper_manifest.core.domains.ai.ai_act_diff import compute_ai_act_diff
    from keeper_manifest.core.domains.ai.ai_agent_diff import compute_ai_agent_diff
    from keeper_manifest.core.domains.ai.nhi_diff import compute_nhi_diff
    from keeper_manifest.core.domains.compliance.cspm_diff import compute_cspm_diff
    from keeper_manifest.core.domains.compliance.pqc_diff import compute_pqc_diff
    from keeper_manifest.core.domains.compliance.trust_chain_diff import compute_trust_chain_diff
    from keeper_manifest.core.domains.integrations.itsm_gate_diff import compute_itsm_gate_diff
    from keeper_manifest.core.domains.integrations.mcp_allowlist_diff import (
        compute_mcp_allowlist_diff,
    )
    from keeper_manifest.core.domains.integrations.slack_gate_diff import compute_slack_gate_diff
    from keeper_manifest.core.domains.jit.cloud_jit_diff import compute_cloud_jit_diff
    from keeper_manifest.core.domains.pam.db_access_diff import compute_db_access_diff
    from keeper_manifest.core.domains.pam.pipeline_env_diff import compute_pipeline_env_diff
    from keeper_manifest.core.domains.pam.secret_scanner_diff import compute_secret_scanner_diff
    from keeper_manifest.core.domains.spiffe.spiffe_diff import compute_spiffe_diff
    from keeper_manifest.core.mcp_diff import compute_mcp_diff
    from keeper_manifest.core.models_agent_kit import AgentKitManifestV1
    from keeper_manifest.core.models_agent_memory_policy import AgentMemoryPolicyManifest
    from keeper_manifest.core.models_agentic_skill_policy import AgenticSkillPolicyManifest
    from keeper_manifest.core.models_ai_act import AiActProfileManifestV1
    from keeper_manifest.core.models_ai_agent import AiAgentManifest
    from keeper_manifest.core.models_cloud_jit import CloudJitManifestV1
    from keeper_manifest.core.models_cspm import CspmRemediationManifestV1
    from keeper_manifest.core.models_db_access import DbAccessPolicyManifestV1
    from keeper_manifest.core.models_itsm_gate import ItsmApprovalGateManifestV1
    from keeper_manifest.core.models_mcp import McpSecretsBindingManifestV1
    from keeper_manifest.core.models_mcp_allowlist import McpAllowlistManifest
    from keeper_manifest.core.models_nhi import NhiAgentManifest
    from keeper_manifest.core.models_pipeline_env import PipelineEphemeralManifestV1
    from keeper_manifest.core.models_pqc import PqcPolicyManifestV1
    from keeper_manifest.core.models_secret_scanner import SecretScannerBridgeManifestV1
    from keeper_manifest.core.models_slack_gate import SlackApprovalGateManifestV1
    from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1
    from keeper_manifest.core.models_trust_chain import TrustChainManifestV1

    cases: list[tuple[Any, Any, str]] = [
        (
            compute_agent_memory_policy_diff,
            AgentMemoryPolicyManifest.model_validate(
                {
                    "schema": "agent-memory-policy.v1",
                    "name": "memory",
                    "policies": [{"uid_ref": "mem.session", "name": "Session memory"}],
                }
            ),
            "policies",
        ),
        (
            compute_agentic_skill_policy_diff,
            AgenticSkillPolicyManifest.model_validate(
                {
                    "schema": "agentic-skill-policy.v1",
                    "name": "skills",
                    "skills": [
                        {
                            "uid_ref": "skill.codex",
                            "name": "Codex",
                            "skill_id": "codex",
                            "platform": "codex",
                        }
                    ],
                }
            ),
            "skills",
        ),
        (
            compute_ai_act_diff,
            AiActProfileManifestV1.model_validate(
                {
                    "schema": "ai-act-profile.v1",
                    "name": "act",
                    "logging_requirements": [{"uid_ref": "ai.system", "retain_days": 90}],
                }
            ),
            "logging_requirements",
        ),
        (
            compute_db_access_diff,
            DbAccessPolicyManifestV1.model_validate(
                {
                    "schema": "db-access-policy.v1",
                    "name": "db",
                    "rules": [{"uid_ref": "db.prod", "db_engine": "postgresql"}],
                }
            ),
            "rules",
        ),
        (
            compute_mcp_diff,
            McpSecretsBindingManifestV1.model_validate(
                {
                    "schema": "mcp-secrets-binding.v1",
                    "name": "mcp",
                    "servers": [{"name": "github", "mcp_server_id": "github"}],
                }
            ),
            "servers",
        ),
        (
            compute_cloud_jit_diff,
            CloudJitManifestV1.model_validate(
                {
                    "schema": "cloud-jit.v1",
                    "name": "cloud",
                    "policies": [
                        {
                            "name": "AWS break-glass",
                            "provider": "aws",
                            "keeper_pam_uid_ref": "pam.aws",
                            "aws": {
                                "account_id": "123456789012",
                                "permission_set_arn": "arn:aws:sso:::permissionSet/ssoins/ps",
                                "identity_store_id": "d-123",
                            },
                        }
                    ],
                }
            ),
            "policies",
        ),
        (
            compute_cspm_diff,
            CspmRemediationManifestV1.model_validate(
                {
                    "schema": "cspm-remediation.v1",
                    "name": "cspm",
                    "webhook": {
                        "source": "wiz",
                        "finding_rules": [
                            {"finding_type": "EXPOSED_VM", "action": "add_pam_gateway"}
                        ],
                    },
                }
            ),
            "webhook",
        ),
        (
            compute_pipeline_env_diff,
            PipelineEphemeralManifestV1.model_validate(
                {
                    "schema": "pipeline-ephemeral-environment.v1",
                    "name": "pipeline",
                    "environments": [
                        {
                            "name": "PR database",
                            "resources": [{"uid_ref": "pam.db", "credential_scope": "write"}],
                        }
                    ],
                }
            ),
            "environments",
        ),
        (
            compute_pqc_diff,
            PqcPolicyManifestV1.model_validate(
                {
                    "schema": "pqc-policy.v1",
                    "name": "pqc",
                    "requirements": [
                        {"uid_ref": "vault.db-password", "required_algorithm": "kyber-768"}
                    ],
                }
            ),
            "requirements",
        ),
        (
            compute_secret_scanner_diff,
            SecretScannerBridgeManifestV1.model_validate(
                {
                    "schema": "secret-scanner-bridge.v1",
                    "name": "scanner",
                    "repos": ["acme/backend"],
                }
            ),
            "repos",
        ),
        (
            compute_agent_kit_diff,
            AgentKitManifestV1.model_validate(
                {
                    "schema": "keeper-agent-kit.v1",
                    "name": "sak",
                    "policies": [{"uid_ref": "sak.codex", "enabled_agents": ["codex"]}],
                }
            ),
            "policies",
        ),
        (
            compute_ai_agent_diff,
            AiAgentManifest.model_validate(
                {
                    "schema": "ai-agent.v1",
                    "resources": [
                        {"uid_ref": "agent.build", "name": "Build agent", "purpose": "CI"}
                    ],
                }
            ),
            "resources",
        ),
        (
            compute_nhi_diff,
            NhiAgentManifest.model_validate(
                {
                    "schema": "nhi-agent.v1",
                    "resources": [
                        {
                            "uid_ref": "nhi.build",
                            "name": "Build service",
                            "type": "service_account",
                        }
                    ],
                }
            ),
            "resources",
        ),
        (
            compute_itsm_gate_diff,
            ItsmApprovalGateManifestV1.model_validate(
                {
                    "schema": "itsm-approval-gate.v1",
                    "name": "itsm",
                    "gates": [{"name": "CAB approval"}],
                }
            ),
            "gates",
        ),
        (
            compute_mcp_allowlist_diff,
            McpAllowlistManifest.model_validate(
                {
                    "schema": "mcp-server-allowlist.v1",
                    "name": "mcp-allow",
                    "servers": [
                        {
                            "uid_ref": "mcp.github",
                            "name": "GitHub",
                            "server_uri": "https://mcp.github.example",
                            "transport": "http",
                        }
                    ],
                }
            ),
            "servers",
        ),
        (
            compute_slack_gate_diff,
            SlackApprovalGateManifestV1.model_validate(
                {
                    "schema": "slack-approval-gate.v1",
                    "name": "slack",
                    "gates": [
                        # pragma: allowlist nextline secret - Synthetic Slack channel identifier; no credential.
                        {"name": "Security approve", "channel": "C01234567"}
                    ],  # pragma: allowlist secret
                }
            ),
            "gates",
        ),
        (
            compute_spiffe_diff,
            SpiffeBindingManifestV1.model_validate(
                {
                    "schema": "spiffe-binding.v1",
                    "name": "spiffe",
                    "trust_domain": "acme.test",
                    "rules": [
                        {
                            "spiffe_id": "spiffe://acme.test/ns/prod/sa/api",
                            "trust_domain": "acme.test",
                        }
                    ],
                }
            ),
            "rules",
        ),
        (
            compute_trust_chain_diff,
            TrustChainManifestV1.model_validate(
                {
                    "schema": "ai-agent-trust-chain.v1",
                    "name": "trust",
                    "rules": [
                        {
                            "name": "orchestrator to worker",
                            "orchestrator_uid_ref": "nhi.orchestrator",
                        }
                    ],
                }
            ),
            "rules",
        ),
    ]

    for compute, manifest, key in cases:
        dumped = manifest.model_dump(mode="python", exclude_none=True, by_alias=True)
        live_items = dumped[key]
        if compute is compute_secret_scanner_diff:
            # secret_scanner_diff propagates manifest-level bridge settings onto each repo row.
            bridge_settings = {
                "source": str(dumped["source"]),
                "require_liveness_verified": bool(dumped["require_liveness_verified"]),
                "dry_run_mode": bool(dumped["dry_run_mode"]),
                "webhook": dumped["webhook"],
            }
            live_items = [{"repo": repo, **bridge_settings} for repo in live_items]
        elif compute is compute_spiffe_diff:
            # spiffe_diff propagates manifest trust_domain and allowed_audiences onto each rule row.
            live_items = [
                {
                    **rule,
                    "manifest_trust_domain": dumped["trust_domain"],
                    "allowed_audiences": list(dumped.get("allowed_audiences", [])),
                }
                for rule in live_items
            ]
        noops = compute(manifest, live={key: live_items}, manifest_name="mcp-test")
        assert noops[0].kind is ChangeKind.NOOP


def test_commander_nhi_ai_agent_and_governance_bridges(monkeypatch: pytest.MonkeyPatch) -> None:
    from keepercommander.params import RecordOwner

    from keeper_manifest.providers.ai_token_provider import AiTokenProvider
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    app_1 = "AAAAAAAAAAAAAAAAAAAAAA"
    rec_1 = "CCCCCCCCCCCCCCCCCCCCCA"  # pragma: allowlist secret
    ksm_calls: list[tuple[str, Any]] = []

    fake_clients_2: list[Any] = []

    class FakeKSMCmd:
        @staticmethod
        def get_app_record(params: Any, uid: str) -> Any:
            return params.record_cache.get(uid)

        @staticmethod
        def resolve_secret_uids(params: Any, secret_uids: list[str]) -> list[str]:
            return list(secret_uids)

        @staticmethod
        def add_client(params: Any, **kwargs: Any) -> None:
            ksm_calls.append(("add_client", kwargs))
            fake_clients_2.append(
                SimpleNamespace(
                    clientId=f"cli2-{len(fake_clients_2):02d}-synthetic-id",
                    clientName=kwargs.get("client_name", ""),
                )
            )

        @staticmethod
        def add_app_share(params: Any, *args: Any, **kwargs: Any) -> None:
            ksm_calls.append(("add_app_share", (args, kwargs)))

        @staticmethod
        def share_secret(**kwargs: Any) -> None:
            ksm_calls.append(("share_secret", kwargs))

        @staticmethod
        def update_secrets_user_permissions(params: Any, app_uid: str) -> None:
            return None

        @staticmethod
        def get_app_info(params: Any, app_uids: Any) -> list[Any]:
            return [
                SimpleNamespace(
                    appRecordUid=app_1,
                    shares=[SimpleNamespace(secretUid=rec_1, editable=False)],
                    clients=list(fake_clients_2),
                )
            ]

    fake_ksm = ModuleType("keepercommander.commands.ksm")
    fake_ksm.KSMCommand = FakeKSMCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", fake_ksm)

    provider = CommanderCliProvider()
    monkeypatch.setattr(
        provider,
        "_get_keeper_params",
        lambda: SimpleNamespace(
            record_cache={
                app_1: {
                    "record_uid": app_1,
                    "version": 5,
                    "data_unencrypted": b'{"type":"app","title":"App"}',
                    "record_key_unencrypted": b"k" * 32,
                },
                rec_1: {"record_uid": rec_1},
            },
            record_owner_cache={app_1: RecordOwner(True, b"self")},
        ),
    )
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    with pytest.raises(CapabilityError, match="readback"):
        provider.discover_nhi(
            {"resources": [{"uid_ref": "nhi.1", "name": "Bot", "ksm_app_uid": app_1}]}
        )
    with pytest.raises(CapabilityError, match="readback"):
        provider.discover_ai_agent(
            {
                "schema": "ai-agent.v1",
                "resources": [{"uid_ref": "ai.1", "name": "Agent", "ksm_app_uid": app_1}],
            }
        )

    nhi_outcomes = provider.apply_nhi_plan(
        _plan(
            [
                _change(
                    kind=ChangeKind.CREATE,
                    uid_ref="nhi.1",
                    resource_type="nhi_agent",
                    after={"name": "Bot", "ksm_app_uid": app_1, "scope": [rec_1]},
                )
            ]
        ),
        dry_run=False,
    )
    assert nhi_outcomes[0].action == "create"

    ai_outcomes = provider.apply_ai_agent_plan(
        _plan(
            [
                _change(
                    kind=ChangeKind.CREATE,
                    uid_ref="ai.1",
                    resource_type="ai_agent",
                    after={"name": "Agent", "ksm_app_uid": app_1, "scope": [rec_1]},
                )
            ]
        ),
        dry_run=False,
    )
    assert ai_outcomes[0].action == "create"

    for method_name in (
        "apply_ai_token_plan",
        "apply_pqc_plan",
        "apply_trust_chain_plan",
        "apply_cspm_plan",
        "apply_secret_scanner_plan",
        "apply_agent_kit_m_plan",
        "apply_agentic_skill_policy_plan",
        "apply_agent_memory_policy_plan",
        "apply_mcp_allowlist_plan",
    ):
        method = getattr(provider, method_name)
        with pytest.raises(CapabilityError):
            method(
                _plan(
                    [
                        _change(
                            kind=ChangeKind.CREATE,
                            uid_ref="item.1",
                            resource_type="bridge_item",
                            after={"name": "Item", "ksm_app_uid": "app-1"},
                        )
                    ]
                ),
                dry_run=False,
            )

    tok_app_uid = app_1
    tok_provider = AiTokenProvider(
        manifest_source={"tokens": [{"uid_ref": "t.1", "name": "Tok", "ksm_app_uid": tok_app_uid}]}
    )
    tok_params = SimpleNamespace(
        record_cache={
            tok_app_uid: {
                "record_uid": tok_app_uid,
                "version": 5,
                "data_unencrypted": b'{"type":"app","title":"App"}',
                "record_key_unencrypted": b"k" * 32,
                "revision": 1,
            }
        },
        record_owner_cache={tok_app_uid: RecordOwner(True, b"self")},
    )
    monkeypatch.setattr(tok_provider, "_get_keeper_params", lambda: tok_params)
    tok_live = tok_provider.discover_ai_token_configuration()
    assert len(tok_live["tokens"]) == 1
    tok_outcomes = tok_provider.apply_ai_token_plan(
        _plan(
            [
                _change(
                    kind=ChangeKind.CREATE,
                    uid_ref="t.1",
                    resource_type="ai_capability_token",
                    after={"name": "Tok", "ksm_app_uid": tok_app_uid, "ttl_seconds": 1800},
                )
            ]
        ),
        dry_run=False,
    )
    assert tok_outcomes[0].action == "create"


def test_gateway_ha_same_process_apply_invalidates_sdk_and_provider_caches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.domains.pam.models_gateway_ha import GatewayHaManifestV1
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    raw_uid = b"0123456789abcdef"
    app_bytes = b"\x22" * 16
    app_uid = base64.urlsafe_b64encode(app_bytes).decode("ascii").rstrip("=")
    gw_uid = base64.urlsafe_b64encode(raw_uid).decode("ascii").rstrip("=")
    backend_state = {"max_instances": 1}

    def fake_communicate_rest(
        _params: Any,
        rq: Any,
        endpoint: str,
        *,
        rs_type: Any = None,
        **_kwargs: Any,
    ) -> Any:
        if endpoint == "pam/get_controllers":
            resp = pam_pb2.PAMControllersResponse()
            ctrl = resp.controllers.add()
            ctrl.controllerUid = raw_uid
            ctrl.controllerName = "edge-prod-gw"
            ctrl.maxInstanceCount = backend_state["max_instances"]
            ctrl.applicationUid = app_bytes
            return resp
        if endpoint == "pam/set_controller_max_instance_count":
            assert rq.controllerUid == raw_uid
            backend_state["max_instances"] = int(rq.maxInstanceCount)
            return None
        raise AssertionError(f"unexpected endpoint: {endpoint}")

    monkeypatch.setattr(gateway_helper.api, "communicate_rest", fake_communicate_rest)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = SimpleNamespace(
        record_cache={
            app_uid: {
                "version": 5,
                "data_unencrypted": b'{"type":"app","title":"edge-app"}',
            }
        }
    )
    provider._pam_gateway_rows_cache = [{"stale": True}]  # type: ignore[attr-defined]
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.gateway_ha._ensure_keepercommander_version_for_apply",
        lambda: None,
    )

    manifest = GatewayHaManifestV1.model_validate(
        {
            "schema": "gateway-ha.v1",
            "name": "edge-ha",
            "clusters": [{"name": "edge-prod-gw", "max_instances": 2}],
        }
    )

    gateway_helper.invalidate_gateway_cache()
    try:
        live_before = provider.discover_gateway_ha(manifest)
        assert live_before[gw_uid]["max_instances"] == 1

        changes_before = compute_gateway_ha_diff(manifest, live_before)
        assert [c.kind for c in changes_before] == [ChangeKind.UPDATE]

        outcomes = provider.apply_gateway_ha_plan(
            Plan(
                manifest_name="edge-ha", changes=changes_before, order=[changes_before[0].uid_ref]
            ),
            dry_run=False,
        )
        assert [o.action for o in outcomes] == ["update"]
        assert not hasattr(provider, "_pam_gateway_rows_cache")

        live_after = provider.discover_gateway_ha(manifest)
        assert live_after[gw_uid]["max_instances"] == 2

        changes_after = compute_gateway_ha_diff(manifest, live_after)
        assert [c.kind for c in changes_after] == [ChangeKind.NOOP]
    finally:
        gateway_helper.invalidate_gateway_cache()


def test_ai_token_delete_enforces_allow_delete_and_calls_remove_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.params import RecordOwner

    from keeper_manifest.providers.ai_token_provider import AiTokenProvider

    app_uid = base64.urlsafe_b64encode(b"\x11" * 16).decode("ascii").rstrip("=")
    client_id = base64.urlsafe_b64encode(b"\x33" * 32).decode("ascii").rstrip("=")
    removed: list[dict[str, Any]] = []

    class FakeKSMWithRemove:
        @staticmethod
        def get_app_record(params: Any, uid: str) -> Any:
            return params.record_cache.get(uid)

        @staticmethod
        def add_client(*_a: Any, **_kw: Any) -> None:
            raise AssertionError("add_client must not be called on DELETE")

        @staticmethod
        def remove_client(
            params: Any,
            app_name_or_uid: Any,
            client_names_and_hashes: Any,
            force: bool = False,
        ) -> None:
            removed.append(
                {
                    "params": params,
                    "app_name_or_uid": app_name_or_uid,
                    "client_names_and_hashes": client_names_and_hashes,
                    "force": force,
                }
            )

        @staticmethod
        def get_app_info(params: Any, uid: Any) -> list[Any]:
            clients = [] if removed else [SimpleNamespace(clientId=client_id, id="Tok")]
            return [SimpleNamespace(appRecordUid=uid, clients=clients)]

    fake_ksm = ModuleType("keepercommander.commands.ksm")
    fake_ksm.KSMCommand = FakeKSMWithRemove  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", fake_ksm)

    provider = AiTokenProvider(
        manifest_source={"tokens": [{"uid_ref": "t.1", "name": "Tok", "ksm_app_uid": app_uid}]}
    )
    params = SimpleNamespace(
        record_cache={
            app_uid: {
                "record_uid": app_uid,
                "version": 5,
                "data_unencrypted": b'{"type":"app","title":"App"}',
                "revision": 1,
            }
        },
        record_owner_cache={app_uid: RecordOwner(True, b"self")},
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    delete_change = _change(
        kind=ChangeKind.DELETE,
        uid_ref="t.1",
        resource_type="ai_capability_token",
        before={"name": "Tok", "ksm_app_uid": app_uid, "client_id": client_id},
    )
    plan_denied = _plan([delete_change])
    with pytest.raises(CapabilityError, match="allow_delete"):
        provider.apply_ai_token_plan(plan_denied, dry_run=False)
    assert removed == []

    plan_allowed = _plan([delete_change])
    plan_allowed.allow_delete = True
    outcomes = provider.apply_ai_token_plan(plan_allowed, dry_run=False)
    assert outcomes[0].action == "delete"
    assert outcomes[0].details["native"] == "KSMCommand.remove_client"
    assert removed == [
        {
            "params": removed[0]["params"],
            "app_name_or_uid": app_uid,
            "client_names_and_hashes": [client_id],
            "force": True,
        }
    ]

    # Fails closed when remove_client is unavailable
    class FakeKSMNoRemove:
        @staticmethod
        def add_client(*_a: Any, **_kw: Any) -> None:
            pass

    fake_ksm.KSMCommand = FakeKSMNoRemove  # type: ignore[attr-defined]
    with pytest.raises(CapabilityError, match="remove_client"):
        provider.apply_ai_token_plan(plan_allowed, dry_run=False)


def test_agent_identity_live_apply_requires_app_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    provider = CommanderCliProvider()
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: SimpleNamespace(record_cache={}))
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    plan = _plan(
        [
            _change(
                kind=ChangeKind.CREATE,
                uid_ref="nhi.missing-app",
                resource_type="nhi_agent",
                after={"name": "BotWithoutApp"},
            )
        ]
    )
    with pytest.raises(CapabilityError, match="credential_ref|ksm_app_uid"):
        provider.apply_nhi_plan(plan, dry_run=False)
