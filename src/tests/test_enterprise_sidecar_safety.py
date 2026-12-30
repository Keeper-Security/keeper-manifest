"""Offline native-ownership and exact-identity enterprise sidecar regressions."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.params import RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.domains.enterprise.models_enterprise import load_enterprise_manifest
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander import enterprise as ent


def _params() -> Any:
    return SimpleNamespace(
        enterprise={"enterprise_id": 123, "nodes": [{"node_id": 42, "name": "Managed"}]},
        record_cache={},
        record_owner_cache={},
    )


def _managed(uid: str = "42") -> dict[str, Any]:
    return {
        "nodes": {
            uid: {
                "keeper_uid": uid,
                "name": "Managed",
                "marker": encode_marker(
                    uid_ref="node.managed",
                    manifest="lab",
                    resource_type="enterprise_node",
                    last_applied_at="",
                ),
            }
        }
    }


def _sidecar(params: Any, uid: str, owner: Any = True, *, notes: str | None = None) -> None:
    params.record_cache[uid] = {
        "data_unencrypted": json.dumps(
            {
                "type": "general",
                "title": ent._enterprise_sidecar_title(params, "lab"),
                "notes": notes if notes is not None else json.dumps({"managed": _managed()}),
            }
        )
    }
    if owner is not None:
        params.record_owner_cache[uid] = RecordOwner(owner, "self-account")


@pytest.mark.parametrize("owner", [False, None, 1, "true"])
def test_foreign_or_unproven_sidecar_cannot_supply_markers(owner: Any) -> None:
    params = _params()
    _sidecar(params, "shared", owner)
    provisional = {"nodes": [{"keeper_uid": "42", "uid_ref": "node.42", "name": "Managed"}]}
    with pytest.raises(CapabilityError):
        ent._apply_enterprise_ownership_markers(provisional, params, "lab")
    assert "marker" not in provisional["nodes"][0]


@pytest.mark.parametrize("owners", [(True, False), (False, True), (True, True)])
def test_any_duplicate_title_refuses_even_when_owned_record_is_first(owners: tuple) -> None:
    params = _params()
    for uid, owner in zip(("first", "second"), owners, strict=True):
        _sidecar(params, uid, owner)
    with pytest.raises(CapabilityError):
        ent._load_enterprise_ownership_index(params, "lab")


def test_foreign_malformed_notes_do_not_hide_same_title_collision() -> None:
    params = _params()
    _sidecar(params, "foreign", False, notes="not-json")
    _sidecar(params, "owned", True)
    with pytest.raises(CapabilityError):
        ent._load_enterprise_ownership_index(params, "lab")


@pytest.mark.parametrize(
    "share_mode",
    [
        "flag",
        "sf_records_dict",
        "sf_records_str",
        "sfr_cache_key",
        "sfr_cache_set",
        "subfolder_in_sf_cache",
        "subfolder_type_shared",
    ],
)
def test_shared_enterprise_sidecar_fails_closed_even_when_owned(sdk: Any, share_mode: str) -> None:
    params = _params()
    _sidecar(params, "owned", True)
    if share_mode == "flag":
        params.record_cache["owned"]["shared"] = True
    elif share_mode == "sf_records_dict":
        params.shared_folder_cache = {"SF1": {"records": [{"record_uid": "owned"}]}}
    elif share_mode == "sf_records_str":
        params.shared_folder_cache = {"SF1": {"records": ["owned"]}}
    elif share_mode == "sfr_cache_key":
        params.shared_folder_record_cache = {"owned": "SF1"}
    elif share_mode == "sfr_cache_set":
        params.shared_folder_record_cache = {"SF1": {"owned"}}
    elif share_mode == "subfolder_in_sf_cache":
        params.shared_folder_cache = {"SF1": {}}
        params.subfolder_record_cache = {"SF1": {"owned"}}
    elif share_mode == "subfolder_type_shared":
        params.folder_cache = {
            "SF1": SimpleNamespace(type="shared_folder", parent_uid=None),
            "SUB": SimpleNamespace(type="shared_folder_folder", parent_uid="SF1"),
        }
        params.subfolder_record_cache = {"SUB": {"owned"}}

    with pytest.raises(CapabilityError, match="shared"):
        ent._load_enterprise_ownership_index(params, "lab")

    def forbidden_load(*args: Any) -> None:
        pytest.fail("shared sidecar body was loaded")

    sdk.vault.KeeperRecord.load = forbidden_load
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is False
    assert "update" not in sdk.calls and "add" not in sdk.calls


def test_private_user_folder_enterprise_sidecar_still_loads() -> None:
    params = _params()
    _sidecar(params, "owned", True)
    params.folder_cache = {"PRIV": SimpleNamespace(type="user_folder", parent_uid=None)}
    params.subfolder_record_cache = {"PRIV": {"owned"}}
    loaded = ent._load_enterprise_ownership_index(params, "lab")
    assert "42" in loaded["nodes"]


@pytest.mark.parametrize("live_uid,expected", [("42", ChangeKind.DELETE), ("99", ChangeKind.SKIP)])
def test_only_owned_exact_uid_marker_can_authorize_delete(
    live_uid: str, expected: ChangeKind
) -> None:
    params = _params()
    _sidecar(params, "owned")
    provisional = {
        "nodes": [{"keeper_uid": live_uid, "uid_ref": f"node.{live_uid}", "name": "Managed"}]
    }
    ent._apply_enterprise_ownership_markers(provisional, params, "lab")
    changes = compute_enterprise_diff(
        load_enterprise_manifest({"schema": "keeper-enterprise.v1"}),
        provisional,
        manifest_name="lab",
        allow_delete=True,
    )
    assert changes[0].kind is expected


@pytest.fixture
def sdk(monkeypatch: pytest.MonkeyPatch) -> Any:
    from keepercommander import api, record_management, vault

    calls: list[str] = []
    monkeypatch.setattr(api, "sync_down", lambda p: calls.append("sync"))
    monkeypatch.setattr(
        vault.KeeperRecord,
        "load",
        lambda p, uid: SimpleNamespace(record_uid=uid, notes="before"),
    )
    monkeypatch.setattr(record_management, "update_record", lambda p, r: calls.append("update"))
    monkeypatch.setattr(record_management, "add_record_to_folder", lambda p, r: calls.append("add"))
    return SimpleNamespace(calls=calls, api=api, vault=vault, rm=record_management)


@pytest.mark.parametrize("owners", [(False,), (None,), (True, False), (True, True)])
def test_save_never_reads_or_writes_unsafe_same_title_record(sdk: Any, owners: tuple) -> None:
    params = _params()
    for i, owner in enumerate(owners):
        _sidecar(params, str(i), owner)

    def forbidden_load(*args: Any) -> None:
        pytest.fail("unsafe sidecar body was loaded")

    sdk.vault.KeeperRecord.load = forbidden_load
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is False
    assert "update" not in sdk.calls and "add" not in sdk.calls


@pytest.mark.parametrize("loaded_uid", [None, "different"])
def test_existing_sidecar_load_failure_never_falls_back_to_create(
    sdk: Any, loaded_uid: Any
) -> None:
    params = _params()
    _sidecar(params, "owned")
    sdk.vault.KeeperRecord.load = lambda p, uid: (
        None if loaded_uid is None else SimpleNamespace(record_uid=loaded_uid, notes="")
    )
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is False
    assert "add" not in sdk.calls and "update" not in sdk.calls


def test_owned_exact_sidecar_update_remains_supported(sdk: Any) -> None:
    params = _params()
    _sidecar(params, "owned")

    def persist_update(p: Any, record: Any) -> None:
        sdk.calls.append("update")
        p.record_cache[record.record_uid] = {
            "data_unencrypted": json.dumps(
                {
                    "type": "general",
                    "title": ent._enterprise_sidecar_title(p, "lab"),
                    "notes": record.notes,
                }
            )
        }

    sdk.rm.update_record = persist_update
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is True
    assert sdk.calls.count("update") == 1
    assert "add" not in sdk.calls


def test_c366_noop_update_with_stale_managed_nodes_returns_false(sdk: Any) -> None:
    """C366: UID matches on readback, but stale notes content must return False."""
    params = _params()
    _sidecar(
        params, "owned", notes=json.dumps({"kind": "km_sidecar_index", "managed": {"nodes": {}}})
    )
    # sdk fixture's default update_record is a no-op that leaves record_cache stale.
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is False
    assert sdk.calls.count("update") == 1
    assert ent._load_enterprise_ownership_index(params, "lab")["nodes"] == {}


def test_c366_noop_add_returns_false(sdk: Any) -> None:
    """C366: add_record_to_folder that does not persist notes must return False."""
    params = _params()

    def noop_add(p: Any, record: Any) -> None:
        sdk.calls.append("add")
        record.record_uid = "created"

    sdk.rm.add_record_to_folder = noop_add
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is False
    assert sdk.calls.count("add") == 1


def test_c366_sync_enterprise_error_includes_native_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    params = _params()
    change = Change(
        ChangeKind.CREATE, "node.managed", "enterprise_node", "Managed", after={"name": "Managed"}
    )
    outcomes = [ApplyOutcome("node.managed", "42", "create")]
    monkeypatch.setattr(ent, "_save_enterprise_ownership_index", lambda *args: False)
    ctx = SimpleNamespace(
        active_params=lambda: params,
        external_node_uids=set(),
        external_role_uids=set(),
        node_uid_to_name={},
        created_team_uids={},
    )
    with pytest.raises(CapabilityError, match=r"nodes:42"):
        ent._sync_enterprise_ownership_sidecar_index(
            Plan("lab", [change], [change.uid_ref]),
            ctx,
            outcomes,
            strip_node_ref=lambda value: value,
        )


def test_save_refreshes_ownership_before_write(sdk: Any) -> None:
    params = _params()
    _sidecar(params, "owned")

    def sync(p: Any) -> None:
        p.record_owner_cache["owned"] = RecordOwner(False, "self-account")

    sdk.api.sync_down = sync
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is False
    assert "update" not in sdk.calls and "add" not in sdk.calls


@pytest.mark.parametrize("readback", ["missing", "different", "duplicate", "foreign"])
def test_new_sidecar_unproven_readback_is_never_reported_success(sdk: Any, readback: str) -> None:
    params = _params()

    def add(p: Any, record: Any) -> None:
        record.record_uid = "created"
        if readback != "missing":
            _sidecar(p, "different" if readback == "different" else "created")
        if readback == "duplicate":
            _sidecar(p, "other", False)
        if readback == "foreign":
            p.record_owner_cache["created"] = RecordOwner(False, "self-account")

    sdk.rm.add_record_to_folder = add
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is False


@pytest.mark.parametrize("owner", [True, False, None])
def test_new_sidecar_requires_exact_native_owned_readback(sdk: Any, owner: Any) -> None:
    params = _params()

    def add(p: Any, record: Any) -> None:
        record.record_uid = "created"
        _sidecar(p, "created", owner, notes=record.notes)

    sdk.rm.add_record_to_folder = add
    assert ent._save_enterprise_ownership_index(params, "lab", _managed()) is (owner is True)


def _sync(params: Any, monkeypatch: pytest.MonkeyPatch, change: Change, outcomes: list) -> list:
    saves: list = []
    monkeypatch.setattr(
        ent, "_save_enterprise_ownership_index", lambda *args: saves.append(args) or True
    )
    ctx = SimpleNamespace(
        active_params=lambda: params,
        external_node_uids=set(),
        external_role_uids=set(),
        node_uid_to_name={},
        created_team_uids={},
    )
    ent._sync_enterprise_ownership_sidecar_index(
        Plan("lab", [change], [change.uid_ref]), ctx, outcomes, strip_node_ref=lambda value: value
    )
    return saves


@pytest.mark.parametrize("uids", [[], ["99"], ["42", "99"], ["42", "42"]])
def test_create_without_unique_exact_native_readback_never_claims_first_name(
    monkeypatch: pytest.MonkeyPatch, uids: list[str]
) -> None:
    params = _params()
    change = Change(
        ChangeKind.CREATE, "node.managed", "enterprise_node", "Managed", after={"name": "Managed"}
    )
    outcomes = [ApplyOutcome("node.managed", uid, "create") for uid in uids]
    with pytest.raises(CapabilityError):
        _sync(params, monkeypatch, change, outcomes)


def test_create_owned_sidecar_tracks_only_explicit_outcome_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _params()
    change = Change(
        ChangeKind.CREATE, "node.managed", "enterprise_node", "Managed", after={"name": "Managed"}
    )
    saves = _sync(params, monkeypatch, change, [ApplyOutcome("node.managed", "42", "create")])
    assert saves[0][2]["nodes"]["42"]["keeper_uid"] == "42"


@pytest.mark.parametrize("accepted,observed", [(False, True), (True, False)])
def test_unproven_outcome_uid_cannot_authorize_claim(
    monkeypatch: pytest.MonkeyPatch, accepted: bool, observed: bool
) -> None:
    change = Change(ChangeKind.CREATE, "node.managed", "enterprise_node", "Managed")
    outcome = ApplyOutcome("node.managed", "42", "create", accepted=accepted, observed=observed)
    with pytest.raises(CapabilityError):
        _sync(_params(), monkeypatch, change, [outcome])


def test_duplicate_native_uid_readback_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    params = _params()
    params.enterprise["nodes"].append({"node_id": 42, "name": "Other"})
    change = Change(ChangeKind.CREATE, "node.managed", "enterprise_node", "Managed")
    with pytest.raises(CapabilityError):
        _sync(params, monkeypatch, change, [ApplyOutcome("node.managed", "42", "create")])


def test_legacy_uidless_marker_cannot_transfer_by_name() -> None:
    params = _params()
    managed = _managed()
    managed["nodes"]["42"].pop("keeper_uid")
    _sidecar(params, "owned", notes=json.dumps({"managed": managed}))
    provisional = {"nodes": [{"keeper_uid": "42", "uid_ref": "node.42", "name": "Managed"}]}
    ent._apply_enterprise_ownership_markers(provisional, params, "lab")
    assert "marker" not in provisional["nodes"][0]


def test_delete_removes_only_exact_uid_not_reused_name(monkeypatch: pytest.MonkeyPatch) -> None:
    params = _params()
    _sidecar(params, "owned")
    change = Change(
        ChangeKind.DELETE,
        "node.foreign",
        "enterprise_node",
        "Managed",
        keeper_uid="99",
        before={"name": "Managed"},
    )
    saves = _sync(params, monkeypatch, change, [])
    assert "42" in saves[0][2]["nodes"]


@pytest.mark.parametrize("native_uid", [None, "99"])
def test_team_create_never_adopts_same_name_without_exact_returned_uid(native_uid: Any) -> None:
    change = Change(ChangeKind.CREATE, "team.managed", "enterprise_team", "Managed")
    params = SimpleNamespace(enterprise={"teams": [{"team_uid": "42", "name": "Managed"}]})
    with pytest.raises(CapabilityError):
        ent._verify_created_team_uid(
            change=change,
            team_name="Managed",
            rt="enterprise_team",
            create_result=native_uid,
            params_after=params,
            captured_stderr="",
        )


def test_team_create_exact_uid_is_not_confused_by_same_name() -> None:
    change = Change(ChangeKind.CREATE, "team.managed", "enterprise_team", "Managed")
    params = SimpleNamespace(
        enterprise={
            "teams": [
                {"team_uid": "foreign", "name": "Managed"},
                {"team_uid": "created", "name": "Managed"},
            ]
        }
    )
    assert (
        ent._verify_created_team_uid(
            change=change,
            team_name="Managed",
            rt="enterprise_team",
            create_result="created",
            params_after=params,
            captured_stderr="",
        )
        == "created"
    )


def test_enterprise_apply_flushes_committed_sidecar_in_finally_on_partial_failure(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from keeper_manifest.providers._commander_handlers._enterprise_apply import (
        _EnterpriseApplyMixin,
    )
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    prov = CommanderCliProvider.__new__(CommanderCliProvider)
    params = _params()
    prov._get_keeper_params = lambda: params
    prov._ensure_keepercommander_version_for_apply = lambda: None
    prov._resolve_target_mc = lambda _m=None: None
    prov._with_mc_context = lambda _mc, fn: fn(params)
    prov._apply_enterprise_fallback_change = lambda *_a: None

    c1 = Change(
        ChangeKind.CREATE, "node.one", "enterprise_node", "Node One", after={"name": "Node One"}
    )
    c2 = Change(
        ChangeKind.CREATE, "node.two", "enterprise_node", "Node Two", after={"name": "Node Two"}
    )
    plan = Plan("lab", [c1, c2], ["node.one", "node.two"])

    def fake_node_handler(change: Change, _after: dict[str, Any]) -> ApplyOutcome:
        if change.uid_ref == "node.one":
            return ApplyOutcome("node.one", "42", "create")
        raise CapabilityError(reason="second mutation failed")

    flushed: list[tuple[list[str], list[str]]] = []
    monkeypatch.setattr(
        _EnterpriseApplyMixin,
        "_enterprise_apply_handlers",
        lambda _self, _ctx: {"enterprise_node": fake_node_handler},
    )
    monkeypatch.setattr(
        _EnterpriseApplyMixin,
        "_sync_enterprise_ownership_sidecar",
        lambda _self, p, _ctx, outs: flushed.append(
            ([c.uid_ref or "" for c in p.changes], [o.uid_ref for o in outs])
        ),
    )

    with pytest.raises(CapabilityError, match="second mutation failed"):
        prov._apply_enterprise_plan_inner(plan, None, None, dry_run=False)
    assert flushed == [(["node.one"], ["node.one"])]

    # When sidecar flush also raises, log and preserve the original mutation exception.
    monkeypatch.setattr(
        _EnterpriseApplyMixin,
        "_sync_enterprise_ownership_sidecar",
        lambda *_a: (_ for _ in ()).throw(RuntimeError("sidecar save failed")),
    )
    caplog.clear()
    with pytest.raises(CapabilityError, match="second mutation failed"):
        prov._apply_enterprise_plan_inner(plan, None, None, dry_run=False)
    assert any("ownership sidecar flush failed" in rec.getMessage() for rec in caplog.records)
