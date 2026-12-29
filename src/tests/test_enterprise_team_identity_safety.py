"""Enterprise team mutations must not adopt a human-readable name as identity."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_handlers import enterprise
from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
    _EnterpriseApplyCtx,
    _team_update_execute_kwargs,
)


def _handler(params: Any) -> enterprise.EnterpriseHandler:
    return enterprise.EnterpriseHandler(
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda operation: operation(),
        with_mc_context=lambda _mc, operation: operation(params),
        apply_enterprise_plan_inner=lambda *_args, **_kwargs: [],
        apply_role_enforcements=lambda *_args: None,
        ensure_keepercommander_version_for_apply=lambda: None,
    )


def _change(*, uid: str = "", kind: ChangeKind = ChangeKind.UPDATE) -> Change:
    return Change(
        kind=kind,
        uid_ref="team.logical",
        resource_type="enterprise_team",
        title="Platform",
        keeper_uid=uid,
        before={"name": "Platform"},
        after={
            "name": "Platform",
            "role_uid_refs": ["keeper-enterprise:roles:role.logical"],
        },
    )


def _ctx(params: Any) -> _EnterpriseApplyCtx:
    return _EnterpriseApplyCtx(
        manifest={"roles": [{"uid_ref": "role.logical", "name": "Developers"}]},
        active_params=lambda: params,
        dry_run=False,
        external_role_uids=set(),
        external_node_uids=set(),
    )


def test_team_update_without_native_uid_does_not_fall_back_to_before_name() -> None:
    with pytest.raises(CapabilityError, match="native UID"):
        _team_update_execute_kwargs(_change(), "Platform", {"restrict_edit": True})


def test_membership_does_not_adopt_unique_same_named_team(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = SimpleNamespace(
        enterprise={
            "teams": [{"team_uid": "foreign", "name": "Platform"}],
            "roles": [{"role_id": 201, "data": {"displayname": "Developers"}}],
            "role_teams": [],
        }
    )
    calls: list[dict[str, Any]] = []

    class TeamCommand:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    monkeypatch.setattr(enterprise, "enterprise_team_command_class", lambda: TeamCommand)
    monkeypatch.setattr(
        enterprise,
        "keeper_api_module",
        lambda: SimpleNamespace(query_enterprise=lambda _params: None),
    )
    with pytest.raises(CapabilityError, match="native UID"):
        _handler(params)._reconcile_enterprise_team_memberships(_change(), _ctx(params))
    assert calls == []


@pytest.mark.parametrize("queued", [False, True])
def test_native_uid_colliding_with_another_team_name_refuses_before_write(
    monkeypatch: pytest.MonkeyPatch, queued: bool
) -> None:
    """Pinned Commander builds one lookup for both team UIDs and lowercased names."""
    params = SimpleNamespace(
        enterprise={
            "teams": [{"team_uid": "uid123", "name": "Platform"}],
            "queued_teams": [],
            "roles": [{"role_id": 201, "data": {"displayname": "Developers"}}],
            "role_teams": [],
        }
    )
    params.enterprise["queued_teams" if queued else "teams"].append(
        {"team_uid": "attacker", "name": "UID123"}
    )
    calls: list[dict[str, Any]] = []

    class TeamCommand:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    monkeypatch.setattr(enterprise, "enterprise_team_command_class", lambda: TeamCommand)
    monkeypatch.setattr(
        enterprise,
        "keeper_api_module",
        lambda: SimpleNamespace(query_enterprise=lambda _params: None),
    )
    with pytest.raises(CapabilityError, match="ambiguous"):
        _handler(params)._reconcile_enterprise_team_memberships(_change(uid="uid123"), _ctx(params))
    assert calls == []


def test_team_update_rechecks_exact_uid_after_session_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = SimpleNamespace(enterprise={"teams": [{"team_uid": "foreign", "name": "Platform"}]})
    calls: list[dict[str, Any]] = []

    class TeamCommand:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    monkeypatch.setattr(enterprise, "enterprise_team_command_class", lambda: TeamCommand)
    monkeypatch.setattr(
        enterprise,
        "keeper_api_module",
        lambda: SimpleNamespace(query_enterprise=lambda _params: None, execute_batch=None),
    )
    with pytest.raises(CapabilityError, match="native UID"):
        _handler(params)._apply_enterprise_team_change(
            _change(uid="planned"), _ctx(params), {"restrict_edit": True}
        )
    assert calls == []


@pytest.mark.parametrize("collection", ["users", "roles"])
def test_native_member_id_shadowed_by_foreign_display_name_refuses_before_write(
    monkeypatch: pytest.MonkeyPatch, collection: str
) -> None:
    """Commander resolves user/role member IDs through a name-aware lookup."""
    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    params = SimpleNamespace(
        enterprise={
            "teams": [{"team_uid": "team-native", "name": "Platform"}],
            "users": [
                {"enterprise_user_id": 999, "username": "101"},
                {"enterprise_user_id": 101, "username": "new@example.test"},
            ],
            "roles": [
                {"role_id": 999, "data": {"displayname": "201"}},
                {"role_id": 201, "data": {"displayname": "Developers"}},
            ],
            "team_users": [],
            "role_teams": [],
        },
        record_cache={},
        record_owner_cache={},
    )
    sc_title = ent_mod._enterprise_sidecar_title(params, "keeper-enterprise")
    sc_notes = json.dumps(
        {
            "kind": "km_sidecar_index",
            "family": "keeper-enterprise.v1",
            "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
            "manifest": "keeper-enterprise",
            "managed": {
                "teams": {
                    "team-native": {
                        "uid_ref": "team.logical",
                        "keeper_uid": "team-native",
                        "marker": encode_marker(
                            uid_ref="team.logical",
                            manifest="keeper-enterprise",
                            resource_type="enterprise_team",
                        ),
                    }
                }
            },
        }
    )
    params.record_cache["SC"] = {
        "data_unencrypted": json.dumps({"type": "general", "title": sc_title, "notes": sc_notes})
    }
    params.record_owner_cache["SC"] = SimpleNamespace(owner=True, account="self")
    calls: list[dict[str, Any]] = []

    class TeamCommand:
        def execute(self, _params: Any, **kwargs: Any) -> None:
            calls.append(kwargs)

    monkeypatch.setattr(enterprise, "enterprise_team_command_class", lambda: TeamCommand)
    monkeypatch.setattr(
        enterprise,
        "keeper_api_module",
        lambda: SimpleNamespace(query_enterprise=lambda _params: None),
    )
    change = _change(uid="team-native")
    manifest: dict[str, Any] = {}
    if collection == "users":
        change.after = {"user_uid_refs": ["keeper-enterprise:users:user.logical"]}
        manifest["users"] = [{"uid_ref": "user.logical", "email": "new@example.test"}]
        ctx = _EnterpriseApplyCtx(manifest, lambda: params, False, set(), set())
    else:
        manifest["roles"] = [{"uid_ref": "role.logical", "name": "Developers"}]
        params.enterprise["managed_nodes"] = []
        ctx = _EnterpriseApplyCtx(
            manifest,
            lambda: params,
            False,
            set(),
            set(),
            role_uid_to_keeper_uid={"role.logical": "201"},
        )
    with pytest.raises(CapabilityError, match="ambiguous|collides"):
        _handler(params)._reconcile_enterprise_team_memberships(change, ctx)
    assert calls == []
