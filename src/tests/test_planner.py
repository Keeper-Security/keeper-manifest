from pathlib import Path

import pytest

from keeper_manifest.core import (
    build_graph,
    build_plan,
    compute_diff,
    execution_order,
    load_manifest,
)
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.planner import Plan


def test_ordered_plan_creates_deps_first(minimal_manifest_path: Path) -> None:
    manifest = load_manifest(minimal_manifest_path)
    graph = build_graph(manifest)
    order = execution_order(graph)
    changes = compute_diff(manifest, live_records=[])
    plan = build_plan(manifest.name, changes, order)
    uids = [c.uid_ref for c in plan.ordered() if c.kind is ChangeKind.CREATE and c.uid_ref]
    assert uids.index("acme-lab-cfg") < uids.index("acme-lab-linux1")


def test_plan_is_clean_when_no_changes(minimal_manifest_path: Path) -> None:
    manifest = load_manifest(minimal_manifest_path)
    plan = build_plan(manifest.name, [], [])
    assert plan.is_clean


def test_plan_not_clean_with_create_change() -> None:
    change = Change(
        kind=ChangeKind.CREATE,
        resource_type="pam_machine",
        uid_ref="machine.x",
        title="X",
        keeper_uid=None,
        reason=None,
        before=None,
        after={"hostname": "x"},
    )
    plan = Plan(manifest_name="test", changes=[change])
    assert not plan.is_clean
    assert len(plan.creates) == 1
    assert plan.creates[0].uid_ref == "machine.x"


def test_plan_categorises_create_update_delete_noop() -> None:
    changes = [
        Change(
            kind=ChangeKind.CREATE,
            resource_type="t",
            uid_ref="c1",
            title="C1",
            keeper_uid=None,
            reason=None,
            before=None,
            after={},
        ),
        Change(
            kind=ChangeKind.UPDATE,
            resource_type="t",
            uid_ref="u1",
            title="U1",
            keeper_uid="uid22chars0000000000AB",
            reason=None,
            before={},
            after={},
        ),
        Change(
            kind=ChangeKind.DELETE,
            resource_type="t",
            uid_ref="d1",
            title="D1",
            keeper_uid="uid22chars0000000000AB",
            reason=None,
            before={},
            after=None,
        ),
        Change(
            kind=ChangeKind.NOOP,
            resource_type="t",
            uid_ref="n1",
            title="N1",
            keeper_uid="uid22chars0000000000AB",
            reason=None,
            before={},
            after={},
        ),
    ]
    plan = Plan(manifest_name="cat-test", changes=changes)
    assert len(plan.creates) == 1
    assert len(plan.updates) == 1
    assert len(plan.deletes) == 1
    assert len(plan.noops) == 1
    assert len(plan.conflicts) == 0


def test_plan_conflict_change_is_counted() -> None:
    change = Change(
        kind=ChangeKind.CONFLICT,
        resource_type="pam_machine",
        uid_ref="machine.conflict",
        title="Conflict",
        keeper_uid=None,
        reason="duplicate uid_ref",
        before=None,
        after=None,
    )
    plan = Plan(manifest_name="conflict-test", changes=[change])
    assert len(plan.conflicts) == 1
    assert not plan.is_clean


def test_plan_ordered_returns_all_changes(minimal_manifest_path: Path) -> None:
    manifest = load_manifest(minimal_manifest_path)
    graph = build_graph(manifest)
    order = execution_order(graph)
    changes = compute_diff(manifest, live_records=[])
    plan = build_plan(manifest.name, changes, order)
    ordered = list(plan.ordered())
    assert len(ordered) == len(changes)


def _km15_gateway_change(uid_ref: str = "ha.one") -> Change:
    return Change(
        ChangeKind.UPDATE,
        uid_ref,
        "gateway_ha_cluster",
        uid_ref,
        keeper_uid="K1",
        before={"max_instances": 1, "nested": {"values": [1]}},
        after={"max_instances": 3, "nested": {"values": [3]}},
    )


@pytest.mark.parametrize("raw", [False, True], ids=["ordinary", "raw"])
@pytest.mark.parametrize("mutated_row", [ChangeKind.NOOP, ChangeKind.SKIP, ChangeKind.CREATE])
def test_km15_prepared_plan_to_plan_preserves_skip_and_noop_diagnostics_once(
    raw: bool, mutated_row: ChangeKind
) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.planner import PreparedPlan

    class RawPlan(Plan):
        def ordered(self) -> list[Change]:
            return list(self.changes)

    skip = Change(
        ChangeKind.SKIP,
        "ha.skip",
        "gateway_ha_cluster",
        "Skipped gateway",
        keeper_uid="K-SKIP",
        before={"max_instances": 1, "nested": {"values": [1]}},
        after={"max_instances": 2, "nested": {"values": [2]}},
        reason="gateway is externally managed",
    )
    noop = Change(
        ChangeKind.NOOP,
        "ha.noop",
        "gateway_ha_cluster",
        "Unchanged gateway",
        before={"max_instances": 3},
        after={"max_instances": 3},
        reason="already matches",
    )
    create = _km15_gateway_change("ha.create")
    create.kind = ChangeKind.CREATE
    rows = [noop, skip, create] if raw else [skip, noop, create]
    origin = (RawPlan if raw else Plan)("m", rows, ["ha.create"])

    prepared = PreparedPlan.from_plan(origin)
    restored = prepared.to_plan()

    assert restored.changes == rows
    assert len(restored.noops) == 1
    assert sum(row.kind is ChangeKind.SKIP for row in restored.changes) == 1
    assert restored.ordered() == [create]
    prepared.assert_ready_for_apply()
    next(row for row in rows if row.kind is mutated_row).after["max_instances"] = 99
    assert prepared.to_plan().changes == restored.changes
    with pytest.raises(CapabilityError, match="mutated"):
        prepared.assert_ready_for_apply()


def test_km15_prepared_plan_diagnostic_only_rows_need_no_live_observation() -> None:
    from keeper_manifest.core.planner import PreparedPlan

    class RawPlan(Plan):
        def ordered(self) -> list[Change]:
            return list(self.changes)

    origin = RawPlan(
        "m",
        [
            Change(ChangeKind.NOOP, "ha.noop", "gateway_ha_cluster", "Unchanged"),
            Change(ChangeKind.SKIP, "ha.skip", "gateway_ha_cluster", "Skipped"),
        ],
    )
    PreparedPlan.from_plan(origin, observation_status="partial").assert_ready_for_apply()


def test_km15_prepared_plan_is_frozen_and_deeply_snapshots_steps() -> None:
    from dataclasses import FrozenInstanceError, is_dataclass

    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan, PreparedStep

    change = _km15_gateway_change()
    noop = Change(ChangeKind.NOOP, "ha.noop", "gateway_ha_cluster", "Unchanged")
    conflict = Change(ChangeKind.CONFLICT, "ha.conflict", "gateway_ha_cluster", "Blocked")
    origin = Plan("m", [change, noop, conflict], ["ha.one"])
    assert origin.manifest_name == "m"
    assert origin.changes == [change, noop, conflict] and origin.order == ["ha.one"]
    ctx = ContextIdentity(provider="commander", folder_uid="F1")

    prepared = PreparedPlan.from_plan(origin, context=ctx, observation_status="complete")

    assert isinstance(prepared, PreparedPlan) and is_dataclass(prepared)
    assert prepared.manifest_name == "m" and prepared.context == ctx
    assert isinstance(prepared.steps, tuple) and len(prepared.steps) == 1
    assert isinstance(prepared.steps[0], PreparedStep)
    assert isinstance(prepared.intent_digest, str) and prepared.intent_digest
    assert prepared.noops == ("ha.noop",)
    assert prepared.conflicts == ("ha.conflict",)
    step = prepared.steps[0]
    assert step.before["max_instances"] == 1
    assert step.after["max_instances"] == 3
    with pytest.raises(FrozenInstanceError):
        prepared.manifest_name = "changed"
    with pytest.raises(FrozenInstanceError):
        step.uid_ref = "changed"
    for payload in (step.before, step.after):
        with pytest.raises(TypeError):
            payload["x"] = 1
        with pytest.raises(TypeError):
            payload["nested"]["x"] = 1
        with pytest.raises(TypeError):
            payload["nested"]["values"][0] = 99
    change.before["nested"]["values"][0] = 99
    change.after["nested"]["values"][0] = 99
    assert step.before["nested"]["values"][0] == 1
    assert step.after["nested"]["values"][0] == 3


@pytest.mark.parametrize("mutation", ["payload", "nested_payload", "order", "changes"])
def test_km15_prepared_plan_detects_origin_mutation(mutation: str) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan

    change = _km15_gateway_change()
    origin = Plan("m", [change, _km15_gateway_change("ha.two")], ["ha.one", "ha.two"])
    prepared = PreparedPlan.from_plan(origin, context=ContextIdentity(provider="commander"))
    prepared.assert_ready_for_apply(origin_plan=origin)
    if mutation == "payload":
        change.after["max_instances"] = 99
    elif mutation == "nested_payload":
        change.after["nested"]["values"][0] = 99
    elif mutation == "order":
        origin.order.reverse()
    else:
        origin.changes.pop()

    assert prepared.steps[0].after["max_instances"] == 3
    assert prepared.steps[0].after["nested"]["values"] == (3,)
    with pytest.raises(CapabilityError):
        prepared.assert_ready_for_apply(origin_plan=origin)


@pytest.mark.parametrize("status", ["partial", "stale", "unknown", "failed"])
def test_km15_prepared_plan_refuses_incomplete_observation(status: str) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan

    origin = Plan("m", [_km15_gateway_change()], ["ha.one"])
    prepared = PreparedPlan.from_plan(
        origin, context=ContextIdentity(provider="commander"), observation_status=status
    )
    with pytest.raises(CapabilityError):
        prepared.assert_ready_for_apply(dry_run=False)


@pytest.mark.parametrize("blocker", ["conflict", "precondition", "context", "manifest"])
def test_km15_prepared_plan_refuses_readiness_blockers(blocker: str) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan

    changes = [_km15_gateway_change()]
    if blocker == "conflict":
        changes.append(Change(ChangeKind.CONFLICT, "blocked", "gateway_ha_cluster", "Blocked"))
    origin = Plan("m", changes, ["ha.one"])
    ctx = ContextIdentity(provider="commander", folder_uid="F1")
    prepare_kwargs = (
        {"unmet_preconditions": ("gateway must be online",)} if blocker == "precondition" else {}
    )
    prepared = PreparedPlan.from_plan(origin, context=ctx, **prepare_kwargs)
    readiness_kwargs = {}
    if blocker == "context":
        readiness_kwargs["expected_context"] = ContextIdentity(
            provider="commander", folder_uid="F2"
        )
    elif blocker == "manifest":
        readiness_kwargs["expected_manifest_name"] = "another-manifest"
    with pytest.raises(CapabilityError):
        prepared.assert_ready_for_apply(dry_run=False, **readiness_kwargs)


@pytest.mark.parametrize("concrete", [False, True], ids=["empty-identity", "scoped-identity"])
def test_km15_r3_prepared_plan_missing_context_refuses_concrete_expected_context(
    concrete: bool,
) -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan

    origin = Plan("m", [_km15_gateway_change()], ["ha.one"])
    prep = PreparedPlan.from_plan(origin, context=None)
    ctx = ContextIdentity(provider="commander", folder_uid="F1") if concrete else ContextIdentity()

    with pytest.raises(CapabilityError):
        prep.assert_ready_for_apply(expected_context=ctx)


def test_km15_r3_prepared_plan_standalone_dry_run_and_bound_controls() -> None:
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan

    origin = Plan("m", [_km15_gateway_change()], ["ha.one"])
    prep = PreparedPlan.from_plan(origin, context=None)
    prep.assert_ready_for_apply(expected_context=None)
    prep.assert_ready_for_apply(dry_run=True, expected_context=None)
    ctx = ContextIdentity(provider="commander", folder_uid="F1")
    PreparedPlan.from_plan(origin, context=ctx).assert_ready_for_apply(expected_context=ctx)


def test_km15_r4_prepared_plan_binds_observed_gateway_target_uid_in_frozen_intent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace

    from keepercommander import api
    from keepercommander.commands.pam import gateway_helper
    from keepercommander.proto import pam_pb2

    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.providers._commander_handlers import gateway_ha as handler_module
    from keeper_manifest.providers._commander_handlers.gateway_ha import GatewayHaHandler

    controller = pam_pb2.PAMController(
        controllerUid=b"\x15" * 16, controllerName="edge-one", maxInstanceCount=1
    )

    def rest(_params, _request, endpoint, *, rs_type):
        assert endpoint == "pam/get_controllers"
        response = rs_type()
        response.controllers.append(controller)
        return response

    monkeypatch.setattr(api, "communicate_rest", rest)
    monkeypatch.setattr(gateway_helper, "_gateway_cache_result", None)
    monkeypatch.setattr(gateway_helper, "_gateway_cache_time", 0)
    monkeypatch.setattr(handler_module, "_GATEWAY_HELPER_CACHE_OWNER", None)
    context = ContextIdentity(
        principal="offline", provider="commander", tenant_id="T1", folder_uid="F1"
    )
    params = SimpleNamespace(user="offline", session_token="synthetic", enterprise_id="T1")
    handler = GatewayHaHandler(
        get_keeper_params=lambda: params,
        resolve_context=lambda _params: context,
        ensure_keepercommander_version_for_apply=lambda: None,
    )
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
    assert origin.changes[0].keeper_uid is None

    prep_a = handler.prepare_gateway_ha_plan(origin)
    controller.controllerUid = b"\x17" * 16
    gateway_helper.invalidate_gateway_cache()
    prep_b = handler.prepare_gateway_ha_plan(origin)

    assert origin.changes[0].keeper_uid is None
    prep_a.assert_ready_for_apply(origin_plan=origin, expected_context=prep_a.context)
    assert prep_a.steps[0].keeper_uid == "FRUVFRUVFRUVFRUVFRUVFQ"
    assert prep_b.steps[0].keeper_uid == "FxcXFxcXFxcXFxcXFxcXFw"
    assert prep_a.intent_digest != prep_b.intent_digest


def test_km15_r4_generic_prepared_plan_without_gateway_binding_remains_valid() -> None:
    from keeper_manifest.core.interfaces import ContextIdentity
    from keeper_manifest.core.planner import PreparedPlan

    plan = Plan(
        "vault",
        [
            Change(
                ChangeKind.CREATE,
                "rec.one",
                "pam_user",
                "Service Account",
                after={"login": "svc"},
            )
        ],
        ["rec.one"],
    )
    prepared = PreparedPlan.from_plan(
        plan, context=ContextIdentity(provider="commander", folder_uid="F1")
    )

    prepared.assert_ready_for_apply(
        expected_context=ContextIdentity(provider="commander", folder_uid="F1")
    )
    assert prepared.to_plan().changes == plan.changes


def test_build_plan_rejects_duplicate_actionable_identities_with_conflict() -> None:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.core.planner import PreparedPlan

    c1 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="res.app:attachment:cfg.txt",
        resource_type="pam_resource_attachment",
        title="app: cfg.txt",
        after={"source_sha256": "a" * 64},
    )
    c2 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="res.app:attachment:CFG.TXT",
        resource_type="pam_resource_attachment",
        title="app: CFG.TXT",
        after={"source_sha256": "a" * 64},
    )
    distinct = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="res.app",
        resource_type="pamMachine",
        title="app",
        keeper_uid="R" * 22,
        after={"title": "app"},
    )
    plan = build_plan("collision-test", [c1, distinct, c2], ["res.app"])
    assert not plan.is_clean
    assert len(plan.creates) == 0
    assert len(plan.updates) == 1
    assert plan.updates[0].uid_ref == "res.app"
    assert len(plan.conflicts) == 1
    assert "duplicate actionable plan identity" in (plan.conflicts[0].reason or "")
    with pytest.raises(CapabilityError, match="conflicts"):
        PreparedPlan.from_plan(plan).assert_ready_for_apply()


def test_plan_intent_matches_enforces_multiset_counts() -> None:
    from keeper_manifest.core.planner import plan_intent_matches

    c1 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="u.app:script:rot.sh",
        resource_type="pam_rotation_script",
        title="dbadmin: rot.sh",
        after={"source_sha256": "a" * 64},
    )
    c2 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="u.app:script:aux.sh",
        resource_type="pam_rotation_script",
        title="dbadmin: aux.sh",
        after={"source_sha256": "b" * 64},
    )
    # Duplicate replay against single expected occurrence must fail.
    assert not plan_intent_matches(Plan("m", [c1, c1]), Plan("m", [c1]))
    # Subset plan remains supported.
    assert plan_intent_matches(Plan("m", [c1]), Plan("m", [c1, c2]))
    # Exact multiplicity match succeeds.
    assert plan_intent_matches(Plan("m", [c1, c1]), Plan("m", [c1, c1]))
    # Idempotent retry against a single NOOP cannot satisfy duplicate CREATEs.
    noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="u.app:script:rot.sh",
        resource_type="pam_rotation_script",
        title="dbadmin: rot.sh",
        after={"source_sha256": "a" * 64},
    )
    expected_noop = Plan(
        "m",
        [noop],
        _source_path="/tmp/m.yaml",
        _source_digest="1" * 64,
    )
    single_create = Plan(
        "m",
        [c1],
        _source_path="/tmp/m.yaml",
        _source_digest="1" * 64,
    )
    dup_create = Plan(
        "m",
        [c1, c1],
        _source_path="/tmp/m.yaml",
        _source_digest="1" * 64,
    )
    assert plan_intent_matches(single_create, expected_noop)
    assert not plan_intent_matches(dup_create, expected_noop)
