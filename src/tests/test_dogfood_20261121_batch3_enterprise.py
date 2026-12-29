"""Regression tests for 2026-11-21 dogfood Batch 3 Enterprise fixes:
PY-08, PY-09/TF-08, PY-10, PY-11.
"""

from __future__ import annotations

import json
import sys
import types
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.params import RecordOwner

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.domains.enterprise.models_enterprise import load_enterprise_manifest
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.enterprise import (
    _apply_enterprise_ownership_markers,
    _load_enterprise_ownership_index,
)
from keeper_manifest.providers._commander_handlers._enterprise_helpers import _EnterpriseApplyCtx
from keeper_manifest.providers._commander_handlers.enterprise import EnterpriseHandler


def _make_enterprise_handler() -> EnterpriseHandler:
    return EnterpriseHandler(
        get_keeper_params=lambda: SimpleNamespace(enterprise={}, record_cache={}),
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(SimpleNamespace(enterprise={}, record_cache={})),
        apply_enterprise_plan_inner=lambda *a, **kw: [],
        apply_role_enforcements=lambda *a, **kw: None,
        ensure_keepercommander_version_for_apply=lambda: None,
    )


def test_py08_partial_node_update_preserves_display_name_in_node_uid_to_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-08: Partial node UPDATE without 'name' keeps existing display name instead of uid_ref."""
    executed_kwargs: list[dict[str, Any]] = []

    class _FakeNodeCmd:
        def execute(self, params: Any, **kwargs: Any) -> None:
            executed_kwargs.append(kwargs)

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.enterprise_node_command_class",
        lambda: _FakeNodeCmd,
    )
    fake_api = SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._enterprise_mutations.keeper_api_module",
        lambda: fake_api,
    )

    handler = _make_enterprise_handler()
    manifest = load_enterprise_manifest(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [
                {"uid_ref": "node.eng", "name": "Engineering"},
                {
                    "uid_ref": "node.platform",
                    "name": "Platform",
                    "parent_uid_ref": "keeper-enterprise:nodes:node.eng",
                },
            ],
        }
    )
    fake_api = SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: fake_api,
    )
    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    params = SimpleNamespace(
        enterprise={"nodes": [{"node_id": 1001, "data": {"displayname": "Engineering"}}]},
        record_cache={},
        record_owner_cache={},
    )
    params.record_cache["SC"] = {
        "data_unencrypted": json.dumps(
            {
                "type": "general",
                "title": ent_mod._enterprise_sidecar_title(params, "keeper-enterprise"),
                "notes": json.dumps(
                    {
                        "kind": "km_sidecar_index",
                        "family": "keeper-enterprise.v1",
                        "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
                        "manifest": "keeper-enterprise",
                        "managed": {
                            "nodes": {
                                "1001": {
                                    "uid_ref": "node.eng",
                                    "keeper_uid": "1001",
                                    "marker": encode_marker(
                                        uid_ref="node.eng",
                                        manifest="keeper-enterprise",
                                        resource_type="enterprise_node",
                                    ),
                                }
                            }
                        },
                    }
                ),
            }
        )
    }
    params.record_owner_cache["SC"] = SimpleNamespace(owner=True, account="self")
    ctx = _EnterpriseApplyCtx(
        manifest=manifest,
        active_params=lambda: params,
        dry_run=False,
        external_role_uids=set(),
        external_node_uids=set(),
        node_uid_to_name={"node.eng": "Engineering", "node.platform": "Platform"},
        node_uid_to_keeper_uid={"node.eng": "1001"},
    )

    # Partial update on node.eng omits 'name'
    parent_update = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="node.eng",
        resource_type="enterprise_node",
        title="Engineering",
        keeper_uid="1001",
        before={"parent_uid_ref": "keeper-enterprise:nodes:node.old"},
        after={"parent_uid_ref": None},
    )
    handler._apply_enterprise_node_change(parent_update, ctx, dict(parent_update.after or {}))
    assert ctx.node_uid_to_name["node.eng"] == "Engineering"

    # Child node resolves parent_uid_ref -> verified native node_id "1001"
    child_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="node.platform",
        resource_type="enterprise_node",
        title="Platform",
        after={
            "uid_ref": "node.platform",
            "name": "Platform",
            "parent_uid_ref": "keeper-enterprise:nodes:node.eng",
        },
    )
    handler._apply_enterprise_node_change(child_create, ctx, dict(child_create.after or {}))
    assert executed_kwargs[-1]["parent"] == "1001"


def test_py09_root_node_parent_ref_and_omitted_parent_do_not_drift() -> None:
    """PY-09/TF-08: External root node alias & omitted parent_uid_ref produce 0 false drift."""
    # Case 1: Manifest declares external root node ("node.root") while live root has MC name + numeric uid_ref
    manifest_ext_root = load_enterprise_manifest(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [
                {"uid_ref": "node.root", "name": "dogfood-20261121-py", "external": True},
                {
                    "uid_ref": "node.eng",
                    "name": "Engineering",
                    "parent_uid_ref": "keeper-enterprise:nodes:node.root",
                },
            ],
            "roles": [
                {
                    "uid_ref": "role.dev",
                    "name": "Developers",
                    "node_uid_ref": "keeper-enterprise:nodes:node.root",
                }
            ],
        }
    )
    from keeper_manifest.core.metadata import encode_marker

    live = {
        "nodes": [
            {
                "uid_ref": "node.1538427220656130",
                "name": "dogfood-20261121-py",
                "keeper_uid": "1538427220656130",
            },
            {
                "uid_ref": "node.1538427220656131",
                "name": "Engineering",
                "keeper_uid": "1538427220656131",
                "parent_uid_ref": "keeper-enterprise:nodes:node.1538427220656130",
                "marker": encode_marker(
                    uid_ref="node.1538427220656131",
                    manifest="ent",
                    resource_type="enterprise_node",
                ),
            },
        ],
        "roles": [
            {
                "uid_ref": "role.99",
                "name": "Developers",
                "keeper_uid": "99",
                "node_uid_ref": "keeper-enterprise:nodes:node.1538427220656130",
                "marker": encode_marker(
                    uid_ref="role.99",
                    manifest="ent",
                    resource_type="enterprise_role",
                ),
            }
        ],
    }
    changes = compute_enterprise_diff(manifest_ext_root, live, manifest_name="ent")
    updates = [c for c in changes if c.kind is ChangeKind.UPDATE]
    assert updates == [], f"unexpected drift: {updates}"

    # Case 2: Manifest omits parent_uid_ref on top-level node while live carries numeric root parent_uid_ref
    manifest_implicit_root = load_enterprise_manifest(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "node.eng", "name": "Engineering"}],
        }
    )
    changes2 = compute_enterprise_diff(manifest_implicit_root, live, manifest_name="ent")
    eng_change = next(c for c in changes2 if c.uid_ref == "node.eng")
    assert eng_change.kind is ChangeKind.NOOP


def test_py10_team_create_verifies_materialization_queries_enterprise_and_keys_membership_by_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-10: Team create refreshes enterprise, records team_uid, and fails fast if uncreated."""
    params = SimpleNamespace(
        enterprise={
            "nodes": [{"node_id": 100, "data": {"displayname": "Engineering"}}],
            "roles": [{"role_id": 200, "data": {"displayname": "Developers"}}],
            "teams": [],
            "role_teams": [],
            "team_users": [],
        }
    )
    cmd_calls: list[dict[str, Any]] = []

    class _FakeTeamCmd:
        def execute(self, p: Any, **kwargs: Any) -> Any:
            cmd_calls.append(kwargs)
            if kwargs.get("add"):
                # Simulate Commander creating the team with server-assigned team_uid
                p.enterprise["teams"].append(
                    {"team_uid": "TEAM_UID_NEW_1", "name": kwargs["team_name"]}
                )
                return "TEAM_UID_NEW_1"
            if kwargs.get("add_role"):
                for rid in kwargs["add_role"]:
                    p.enterprise["role_teams"].append(
                        {"team_uid": kwargs["team"][0], "role_id": rid}
                    )
            return None

    query_count = {"n": 0}
    fake_api = SimpleNamespace(
        execute_batch=None,
        query_enterprise=lambda _p: query_count.__setitem__("n", query_count["n"] + 1),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.enterprise_team_command_class",
        lambda: _FakeTeamCmd,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._enterprise_mutations.enterprise_team_command_class",
        lambda: _FakeTeamCmd,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: fake_api,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._enterprise_mutations.keeper_api_module",
        lambda: fake_api,
    )

    handler = _make_enterprise_handler()
    manifest = {
        "schema": "keeper-enterprise.v1",
        "nodes": [{"uid_ref": "node.eng", "name": "Engineering"}],
        "roles": [{"uid_ref": "role.dev", "name": "Developers"}],
        "teams": [
            {
                "uid_ref": "team.platform",
                "name": "Platform Team",
                "node_uid_ref": "keeper-enterprise:nodes:node.eng",
                "role_uid_refs": ["keeper-enterprise:roles:role.dev"],
            }
        ],
    }
    team_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="team.platform",
        resource_type="enterprise_team",
        title="Platform Team",
        after={
            "uid_ref": "team.platform",
            "name": "Platform Team",
            "node_uid_ref": "keeper-enterprise:nodes:node.eng",
            "role_uid_refs": ["keeper-enterprise:roles:role.dev"],
        },
    )
    params.enterprise["managed_nodes"] = []
    ctx = _EnterpriseApplyCtx(
        manifest=manifest,
        active_params=lambda: params,
        dry_run=False,
        external_role_uids=set(),
        external_node_uids=set(),
        node_uid_to_name={"node.eng": "Engineering"},
        role_uid_to_keeper_uid={"role.dev": "200"},
    )
    res = handler._apply_enterprise_team_change(team_change, ctx, dict(team_change.after or {}))
    assert res.keeper_uid == "TEAM_UID_NEW_1"
    assert ctx.created_team_uids["team.platform"] == "TEAM_UID_NEW_1"
    assert cmd_calls[0]["node"] == "100"
    assert query_count["n"] >= 1

    handler._reconcile_enterprise_team_memberships(team_change, ctx)
    assert cmd_calls[-1]["team"] == ["TEAM_UID_NEW_1"]
    assert cmd_calls[-1]["add_role"] == ["200"]

    # Fail-fast when Commander silently fails to create team
    class _SilentFailTeamCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            print("Cannot find node 'Missing'", file=sys.stderr)

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.enterprise_team_command_class",
        lambda: _SilentFailTeamCmd,
    )
    params.enterprise["teams"] = []
    with pytest.raises(CapabilityError, match="did not materialize"):
        handler._apply_enterprise_team_change(team_change, ctx, dict(team_change.after or {}))


def test_py11_enterprise_ownership_sidecar_enables_allow_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PY-11: Persisted enterprise ownership sidecar enables safe --allow-delete after removal."""
    params = SimpleNamespace(
        enterprise={
            "enterprise_id": 358193,
            "nodes": [{"node_id": 5001, "data": {"displayname": "Engineering"}}],
            "roles": [{"role_id": 6001, "data": {"displayname": "Developers"}}],
            "teams": [{"team_uid": "TEAM_7001", "name": "Platform"}],
        },
        record_cache={},
        record_owner_cache={},
    )

    class _TypedRecord:
        def __init__(self) -> None:
            self.type_name = ""
            self.title = ""
            self.notes = ""

    kc_mod = types.ModuleType("keepercommander")
    kc_mod.__path__ = []  # type: ignore[attr-defined]
    vault_mod = types.ModuleType("keepercommander.vault")
    vault_mod.TypedRecord = _TypedRecord  # type: ignore[attr-defined]
    rm_mod = types.ModuleType("keepercommander.record_management")
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.sync_down = lambda _p: None  # type: ignore[attr-defined]

    def fake_add(p: Any, rec: Any) -> None:
        rec.record_uid = "ENT_SIDECAR_UID"
        p.record_owner_cache[rec.record_uid] = RecordOwner(True, "self-account")
        p.record_cache["ENT_SIDECAR_UID"] = {
            "data_unencrypted": json.dumps(
                {"type": "general", "title": rec.title, "notes": rec.notes}
            )
        }

    rm_mod.add_record_to_folder = fake_add  # type: ignore[attr-defined]
    kc_mod.vault = vault_mod  # type: ignore[attr-defined]
    kc_mod.record_management = rm_mod  # type: ignore[attr-defined]
    kc_mod.api = api_mod  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", kc_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.vault", vault_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.record_management", rm_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)

    handler = _make_enterprise_handler()
    changes = [
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="node.eng",
            resource_type="enterprise_node",
            title="Engineering",
            after={"uid_ref": "node.eng", "name": "Engineering"},
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="role.dev",
            resource_type="enterprise_role",
            title="Developers",
            after={"uid_ref": "role.dev", "name": "Developers"},
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="team.platform",
            resource_type="enterprise_team",
            title="Platform",
            after={"uid_ref": "team.platform", "name": "Platform"},
        ),
    ]
    ctx = _EnterpriseApplyCtx(
        manifest=None,
        active_params=lambda: params,
        dry_run=False,
        external_role_uids=set(),
        external_node_uids=set(),
        node_uid_to_name={"node.eng": "Engineering"},
    )
    handler._sync_enterprise_ownership_sidecar(
        Plan("dogfood-ent", changes, [c.uid_ref for c in changes]),
        ctx,
        [
            ApplyOutcome("node.eng", "5001", "create"),
            ApplyOutcome("role.dev", "6001", "create"),
            ApplyOutcome("team.platform", "TEAM_7001", "create"),
        ],
    )

    loaded = _load_enterprise_ownership_index(params, "dogfood-ent")
    assert "5001" in loaded["nodes"]
    assert "6001" in loaded["roles"]
    assert "TEAM_7001" in loaded["teams"]

    # Simulate subsequent discover + diff against empty manifest with allow_delete=True
    discovered = {
        "nodes": [
            {"uid_ref": "node.5001", "name": "Engineering", "keeper_uid": "5001"},
            {"uid_ref": "node.9999", "name": "Unmanaged", "keeper_uid": "9999"},
        ],
        "roles": [{"uid_ref": "role.6001", "name": "Developers", "keeper_uid": "6001"}],
        "teams": [{"uid_ref": "team.TEAM_7001", "name": "Platform", "keeper_uid": "TEAM_7001"}],
    }
    _apply_enterprise_ownership_markers(discovered, params, "dogfood-ent")

    empty_manifest = load_enterprise_manifest({"schema": "keeper-enterprise.v1"})
    del_changes = compute_enterprise_diff(
        empty_manifest,
        discovered,
        manifest_name="dogfood-ent",
        allow_delete=True,
    )
    by_uid = {c.uid_ref: c.kind for c in del_changes}
    assert by_uid["node.5001"] is ChangeKind.DELETE
    assert by_uid["role.6001"] is ChangeKind.DELETE
    assert by_uid["team.TEAM_7001"] is ChangeKind.DELETE
    assert by_uid["node.9999"] is ChangeKind.SKIP
