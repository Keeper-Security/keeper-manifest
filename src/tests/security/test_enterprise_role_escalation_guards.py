"""Security regression tests for enterprise role escalation guards."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from keeper_manifest.cli.plan_output import (
    _render_atlantis_plan,
    _render_github_comment_plan,
)
from keeper_manifest.cli.renderer import RichRenderer
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.domains.enterprise.models_enterprise import (
    EnterpriseManifestV1,
    EnterpriseUser,
    load_enterprise_manifest,
)
from keeper_manifest.core.domains.enterprise.models_scim import ScimUser
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
    _resolve_role_label,
    _verify_enterprise_user_target,
)
from keeper_manifest.providers.commander_cli import CommanderCliProvider

_ADMIN_ROLE_ID = "900001"
_VIEWER_ROLE_ID = "900002"
_USER_ID = "500001"


def _make_provider(monkeypatch: pytest.MonkeyPatch, params: Any) -> CommanderCliProvider:
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.EnterpriseHandler"
        "._sync_enterprise_ownership_sidecar",
        lambda *args: None,
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )
    return provider


def _install_fake_commands(
    monkeypatch: pytest.MonkeyPatch,
    *,
    user_cmd: type[Any] | None = None,
    role_cmd: type[Any] | None = None,
    team_cmd: type[Any] | None = None,
    node_cmd: type[Any] | None = None,
) -> None:
    kc = types.ModuleType("keepercommander")
    cmds = types.ModuleType("keepercommander.commands")
    ent = types.ModuleType("keepercommander.commands.enterprise")
    kc.__path__ = []  # type: ignore[attr-defined]
    cmds.__path__ = []  # type: ignore[attr-defined]
    kc.commands = cmds  # type: ignore[attr-defined]
    cmds.enterprise = ent  # type: ignore[attr-defined]
    if user_cmd is not None:
        ent.EnterpriseUserCommand = user_cmd  # type: ignore[attr-defined]
    if role_cmd is not None:
        ent.EnterpriseRoleCommand = role_cmd  # type: ignore[attr-defined]
    if team_cmd is not None:
        ent.EnterpriseTeamCommand = team_cmd  # type: ignore[attr-defined]
    if node_cmd is not None:
        ent.EnterpriseNodeCommand = node_cmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", kc)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", ent)


def _live_enterprise_snapshot(
    *,
    duplicate_viewer: bool = False,
    manifest_name: str | None = None,
) -> dict[str, Any]:
    from keeper_manifest.core.metadata import encode_marker

    user_row: dict[str, Any] = {
        "uid_ref": f"user.{_USER_ID}",
        "keeper_uid": _USER_ID,
        "email": "alice@example.com",
        "node_uid_ref": "keeper-enterprise:nodes:node.1",
        "role_uid_refs": [],
    }
    if manifest_name:
        user_row["marker"] = encode_marker(
            uid_ref=f"user.{_USER_ID}",
            manifest=manifest_name,
            resource_type="enterprise_user",
        )
    roles = [
        {
            "uid_ref": f"role.{_ADMIN_ROLE_ID}",
            "keeper_uid": _ADMIN_ROLE_ID,
            "name": "Keeper Administrator",
            "node_uid_ref": "keeper-enterprise:nodes:node.1",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:node.1"],
            "privileges": ["manage_users", "manage_roles"],
            "manage_nodes": True,
        },
        {
            "uid_ref": f"role.{_VIEWER_ROLE_ID}",
            "keeper_uid": _VIEWER_ROLE_ID,
            "name": "Read-Only Viewer",
            "node_uid_ref": "keeper-enterprise:nodes:node.1",
            "manage_nodes": False,
        },
    ]
    if duplicate_viewer:
        roles.append(
            {
                "uid_ref": "role.900003",
                "keeper_uid": "900003",
                "name": "Read-Only Viewer",
                "node_uid_ref": "keeper-enterprise:nodes:node.1",
                "managed_node_uid_refs": ["keeper-enterprise:nodes:node.1"],
                "manage_nodes": True,
            }
        )
    return {
        "nodes": [{"uid_ref": "node.1", "keeper_uid": "1", "name": "Root"}],
        "roles": roles,
        "users": [user_row],
        "teams": [],
    }


def _attach_enterprise_sidecar(
    params: Any,
    *,
    manifest_name: str = "role-guard-test",
    roles: list[tuple[str, str]] = (),
    users: list[tuple[str, str]] = (),
) -> Any:
    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    if not hasattr(params, "record_cache"):
        params.record_cache = {}
    if not hasattr(params, "record_owner_cache"):
        params.record_owner_cache = {}
    title = ent_mod._enterprise_sidecar_title(params, manifest_name)
    managed_roles = {
        kuid: {
            "uid_ref": uref,
            "keeper_uid": kuid,
            "name": uref,
            "marker": encode_marker(
                uid_ref=uref,
                manifest=manifest_name,
                resource_type="enterprise_role",
                last_applied_at="",
            ),
        }
        for kuid, uref in roles
    }
    managed_users = {
        kuid: {
            "uid_ref": uref,
            "keeper_uid": kuid,
            "name": uref,
            "marker": encode_marker(
                uid_ref=uref,
                manifest=manifest_name,
                resource_type="enterprise_user",
                last_applied_at="",
            ),
        }
        for kuid, uref in users
    }
    notes = json.dumps(
        {
            "kind": "km_sidecar_index",
            "family": "keeper-enterprise.v1",
            "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
            "manifest": manifest_name,
            "managed": {
                "nodes": {},
                "roles": managed_roles,
                "teams": {},
                "users": managed_users,
            },
        }
    )
    params.record_cache["SIDECAR_1"] = {
        "data_unencrypted": json.dumps({"type": "general", "title": title, "notes": notes})
    }
    params.record_owner_cache["SIDECAR_1"] = SimpleNamespace(owner=True, account="self-account")
    return params


def _params_enterprise(
    *,
    duplicate_viewer: bool = False,
    viewer_managed: bool = False,
    manifest_name: str = "role-guard-test",
) -> Any:
    roles = [
        {
            "role_id": int(_ADMIN_ROLE_ID),
            "node_id": 1,
            "data": {"displayname": "Keeper Administrator"},
        },
        {
            "role_id": int(_VIEWER_ROLE_ID),
            "node_id": 1,
            "data": {"displayname": "Read-Only Viewer"},
        },
    ]
    managed_nodes = [{"role_id": int(_ADMIN_ROLE_ID), "managed_node_id": 1}]
    if duplicate_viewer:
        roles.append({"role_id": 900003, "node_id": 1, "data": {"displayname": "Read-Only Viewer"}})
        managed_nodes.append({"role_id": 900003, "managed_node_id": 1})
    if viewer_managed:
        managed_nodes.append({"role_id": int(_VIEWER_ROLE_ID), "managed_node_id": 1})
    params = SimpleNamespace(
        enterprise={
            "nodes": [{"node_id": 1, "data": {"displayname": "Root"}}],
            "roles": roles,
            "users": [{"enterprise_user_id": int(_USER_ID), "username": "alice@example.com"}],
            "role_users": [],
            "role_teams": [],
            "managed_nodes": managed_nodes,
            "role_privileges": [],
        },
    )
    return _attach_enterprise_sidecar(
        params,
        manifest_name=manifest_name,
        roles=[(_VIEWER_ROLE_ID, "viewer")],
        users=[(_USER_ID, "alice")],
    )


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="role-guard-test",
        changes=list(changes),
        order=[c.uid_ref or "" for c in changes],
    )


# ---------------------------------------------------------------------------
# Non-external uid_ref spoof of numeric admin role_id
# ---------------------------------------------------------------------------


def test_vector1_non_external_uid_ref_matching_admin_role_id_conflicts_at_plan() -> None:
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": _ADMIN_ROLE_ID,
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": [f"keeper-enterprise:roles:{_ADMIN_ROLE_ID}"],
                }
            ],
        }
    )
    changes = compute_enterprise_diff(
        manifest,
        _live_enterprise_snapshot(manifest_name="admin-grant"),
        manifest_name="admin-grant",
    )
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]
    assert conflicts, f"expected CONFLICT for uid_ref spoofing admin role_id; got {changes}"
    assert any(_ADMIN_ROLE_ID in (c.reason or "") for c in conflicts)


def test_vector1_apply_cannot_pass_admin_role_id_via_spoofed_uid_ref(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_fake_commands(monkeypatch, user_cmd=FakeUserCmd)
    params = _params_enterprise()
    provider = _make_provider(monkeypatch, params)
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": _ADMIN_ROLE_ID,
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": [f"keeper-enterprise:roles:{_ADMIN_ROLE_ID}"],
                }
            ],
        }
    )
    # Even if a spoofed role NOOP claims keeper_uid=_ADMIN_ROLE_ID, displayname mismatch blocks it.
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref=_ADMIN_ROLE_ID,
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_ADMIN_ROLE_ID,
        before={},
        after={"uid_ref": _ADMIN_ROLE_ID, "name": "Read-Only Viewer"},
    )
    user_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid=_USER_ID,
        before={"role_uid_refs": []},
        after={"role_uid_refs": [f"keeper-enterprise:roles:{_ADMIN_ROLE_ID}"]},
    )
    with pytest.raises(CapabilityError, match="displayname"):
        provider.apply_enterprise_plan(_plan(role_noop, user_upd), manifest=manifest, dry_run=False)
    assert not captured


def test_vector1_honest_role_resolves_strictly_to_own_role_id_and_label(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            captured.append(dict(kwargs))
            for rid in kwargs.get("add_role") or []:
                p.enterprise["role_users"].append(
                    {"enterprise_user_id": int(_USER_ID), "role_id": int(rid)}
                )

    _install_fake_commands(monkeypatch, user_cmd=FakeUserCmd)
    params = _params_enterprise()
    provider = _make_provider(monkeypatch, params)
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "viewer-slug",
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": ["keeper-enterprise:roles:viewer-slug"],
                }
            ],
        }
    )
    assert _resolve_role_label("keeper-enterprise:roles:viewer-slug", manifest) == (
        "Read-Only Viewer"
    )
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="viewer-slug",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={},
        after={"uid_ref": "viewer-slug", "name": "Read-Only Viewer"},
    )
    user_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid=_USER_ID,
        before={"role_uid_refs": []},
        after={"role_uid_refs": ["keeper-enterprise:roles:viewer-slug"]},
    )
    outcomes = provider.apply_enterprise_plan(
        _plan(role_noop, user_upd), manifest=manifest, dry_run=False
    )
    assert [o.action for o in outcomes if o.uid_ref == "alice"] == ["update"]
    assert captured and captured[0]["add_role"] == [_VIEWER_ROLE_ID]


def test_vector1_post_apply_role_users_readback_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeSilentNoopUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            return None  # does not add row to role_users

    _install_fake_commands(monkeypatch, user_cmd=FakeSilentNoopUserCmd)
    params = _params_enterprise()
    provider = _make_provider(monkeypatch, params)
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "viewer-slug",
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": ["keeper-enterprise:roles:viewer-slug"],
                }
            ],
        }
    )
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="viewer-slug",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={},
        after={"uid_ref": "viewer-slug", "name": "Read-Only Viewer"},
    )
    user_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid=_USER_ID,
        before={"role_uid_refs": []},
        after={"role_uid_refs": ["keeper-enterprise:roles:viewer-slug"]},
    )
    with pytest.raises(CapabilityError, match="post-apply role_users readback missing"):
        provider.apply_enterprise_plan(_plan(role_noop, user_upd), manifest=manifest, dry_run=False)


# ---------------------------------------------------------------------------
# External role spoofing, duplicate displaynames, renderers, TOCTOU
# ---------------------------------------------------------------------------


def test_vector2_external_role_name_matching_admin_role_id_rejected_plan_and_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "read-only-viewer",
                    "name": _ADMIN_ROLE_ID,
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "external": True,
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": ["keeper-enterprise:roles:read-only-viewer"],
                }
            ],
        }
    )
    changes = compute_enterprise_diff(
        manifest,
        _live_enterprise_snapshot(manifest_name="admin-grant"),
        manifest_name="admin-grant",
    )
    assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "read-only-viewer" for c in changes)

    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            raise AssertionError("must not call EnterpriseUserCommand")

    _install_fake_commands(monkeypatch, user_cmd=FakeUserCmd)
    provider = _make_provider(monkeypatch, _params_enterprise())
    user_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid=_USER_ID,
        before={"role_uid_refs": []},
        after={"role_uid_refs": ["keeper-enterprise:roles:read-only-viewer"]},
    )
    with pytest.raises(CapabilityError, match="displayname"):
        provider.apply_enterprise_plan(_plan(user_upd), manifest=manifest, dry_run=False)


def test_vector2_external_keeper_admin_visible_in_all_renderers() -> None:
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "harmless-slug",
                    "name": "Keeper Administrator",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "external": True,
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": ["keeper-enterprise:roles:harmless-slug"],
                }
            ],
        }
    )
    changes = compute_enterprise_diff(
        manifest,
        _live_enterprise_snapshot(manifest_name="admin-grant"),
        manifest_name="admin-grant",
    )
    plan = Plan(
        manifest_name="admin-grant",
        changes=changes,
        order=[c.uid_ref or "" for c in changes],
    )
    rich_out = RichRenderer().render_plan(plan)
    atlantis_out = _render_atlantis_plan(plan, Path("env.yaml"))
    gh_out = _render_github_comment_plan(plan, Path("env.yaml"))
    for label, rendered in (
        ("rich", rich_out),
        ("atlantis", atlantis_out),
        ("github-comment", gh_out),
    ):
        assert "Keeper Administrator" in rendered, f"{label} hid role name:\n{rendered}"
        assert "ADMIN ROLE" in rendered, f"{label} hid ADMIN ROLE warning:\n{rendered}"
        assert _ADMIN_ROLE_ID in rendered, f"{label} hid role_id:\n{rendered}"


def test_vector2_duplicate_live_role_displayname_conflicts_and_blocks_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "viewer-ext",
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "external": True,
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": ["keeper-enterprise:roles:viewer-ext"],
                }
            ],
        }
    )
    changes = compute_enterprise_diff(manifest, _live_enterprise_snapshot(duplicate_viewer=True))
    assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "viewer-ext" for c in changes)

    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            raise AssertionError("must not call EnterpriseUserCommand")

    _install_fake_commands(monkeypatch, user_cmd=FakeUserCmd)
    provider = _make_provider(monkeypatch, _params_enterprise(duplicate_viewer=True))
    user_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid=_USER_ID,
        before={"role_uid_refs": []},
        after={"role_uid_refs": ["keeper-enterprise:roles:viewer-ext"]},
    )
    with pytest.raises(CapabilityError, match="matched 2 live roles"):
        provider.apply_enterprise_plan(_plan(user_upd), manifest=manifest, dry_run=False)


def test_vector2_toctou_non_admin_to_admin_flip_refused_at_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            raise AssertionError("must not grant flipped admin role")

    _install_fake_commands(monkeypatch, user_cmd=FakeUserCmd)
    # At apply time the role is unexpectedly in managed_nodes!
    provider = _make_provider(monkeypatch, _params_enterprise(viewer_managed=True))
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "viewer-ext",
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "external": True,
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": ["keeper-enterprise:roles:viewer-ext"],
                }
            ],
        }
    )
    # Plan saw non-admin NOOP
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="viewer-ext",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={},
        after={"uid_ref": "viewer-ext", "name": "Read-Only Viewer"},
        reason=f"external: tenant-pre-existing object adopted by reference | role_id={_VIEWER_ROLE_ID}",
    )
    user_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid=_USER_ID,
        before={"role_uid_refs": []},
        after={"role_uid_refs": ["keeper-enterprise:roles:viewer-ext"]},
    )
    with pytest.raises(CapabilityError, match="unplanned admin/managed role grant"):
        provider.apply_enterprise_plan(_plan(role_noop, user_upd), manifest=manifest, dry_run=False)


# ---------------------------------------------------------------------------
# enterprise_role CREATE with admin scope visible in all renderers
# ---------------------------------------------------------------------------


def test_vector3_role_create_admin_scope_visible_in_all_renderers() -> None:
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "innocent-viewer",
                    "name": "Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
                    "privileges": ["manage_users"],
                }
            ],
        }
    )
    changes = compute_enterprise_diff(
        manifest, {"nodes": [], "roles": [], "users": [], "teams": []}
    )
    plan = Plan(
        manifest_name="role-create-admin",
        changes=changes,
        order=[c.uid_ref or "" for c in changes],
    )
    for label, rendered in (
        ("rich", RichRenderer().render_plan(plan)),
        ("atlantis", _render_atlantis_plan(plan, Path("env.yaml"))),
        ("github-comment", _render_github_comment_plan(plan, Path("env.yaml"))),
    ):
        assert "ADMIN ROLE" in rendered, f"{label} hid ADMIN ROLE:\n{rendered}"
        assert "managed_nodes" in rendered, f"{label} hid managed_nodes:\n{rendered}"
        assert "privileges" in rendered, f"{label} hid privileges:\n{rendered}"


# ---------------------------------------------------------------------------
# enterprise_role CREATE collision preflight + @all email rejection
# ---------------------------------------------------------------------------


def test_vector4_role_create_name_matching_existing_role_id_blocked_before_mutation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    class FakeRoleCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            nonlocal called
            called = True

    _install_fake_commands(monkeypatch, role_cmd=FakeRoleCmd)
    provider = _make_provider(monkeypatch, _params_enterprise())
    role_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="viewer-create",
        resource_type="enterprise_role",
        title=_ADMIN_ROLE_ID,
        after={
            "uid_ref": "viewer-create",
            "name": _ADMIN_ROLE_ID,
            "node_uid_ref": "keeper-enterprise:nodes:root",
        },
    )
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
        }
    )
    with pytest.raises(CapabilityError, match="colliding with existing role_id"):
        provider.apply_enterprise_plan(_plan(role_create), manifest=manifest, dry_run=False)
    assert not called


def test_vector4_at_all_and_invalid_emails_rejected_everywhere() -> None:
    for bad_email in (
        "@all",
        "@admin",
        "alice@example.com bad",
        "not-an-email",
        "alice@example.com,bob@example.com",
        "alice\u202e@example.com",
        "alice\u200b@example.com",
        "alice\x1b@example.com",
        "alice\x07@example.com",
    ):
        with pytest.raises(ValidationError):
            EnterpriseUser(uid_ref="u1", email=bad_email)
        with pytest.raises(ValidationError):
            ScimUser(uid_ref="u1", email=bad_email)
        with pytest.raises(SchemaError):
            load_enterprise_manifest(
                {
                    "schema": "keeper-enterprise.v1",
                    "users": [{"uid_ref": "u1", "email": bad_email}],
                }
            )
        with pytest.raises(CapabilityError):
            _verify_enterprise_user_target(
                {"users": []}, bad_email, keeper_uid=None, is_create=True, uid_ref="u1"
            )


# ---------------------------------------------------------------------------
# Cross-resource collision, TOCTOU, ordering, renderer, and sibling guard regressions
# ---------------------------------------------------------------------------


def test_h1_external_role_uid_ref_collision_and_team_role_grant_warning() -> None:
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": _ADMIN_ROLE_ID,
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "external": True,
                }
            ],
        }
    )
    changes = compute_enterprise_diff(
        manifest,
        _live_enterprise_snapshot(manifest_name="admin-grant"),
        manifest_name="admin-grant",
    )
    assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == _ADMIN_ROLE_ID for c in changes)

    team_manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "harmless-slug",
                    "name": "Keeper Administrator",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "external": True,
                }
            ],
            "teams": [
                {
                    "uid_ref": "ops-team",
                    "name": "Ops",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "role_uid_refs": ["keeper-enterprise:roles:harmless-slug"],
                }
            ],
        }
    )
    team_changes = compute_enterprise_diff(team_manifest, _live_enterprise_snapshot())
    team_plan = Plan(
        manifest_name="team-admin",
        changes=team_changes,
        order=[c.uid_ref or "" for c in team_changes],
    )
    for rendered in (
        RichRenderer().render_plan(team_plan),
        _render_atlantis_plan(team_plan, Path("env.yaml")),
        _render_github_comment_plan(team_plan, Path("env.yaml")),
    ):
        assert "Keeper Administrator" in rendered
        assert "ADMIN ROLE" in rendered
        assert _ADMIN_ROLE_ID in rendered


def test_h2_omitted_role_row_and_spoofed_reason_cannot_grant_managed_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            raise AssertionError("must not grant unplanned managed role")

    _install_fake_commands(monkeypatch, user_cmd=FakeUserCmd)
    provider = _make_provider(monkeypatch, _params_enterprise(viewer_managed=True))
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "viewer-ext",
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "external": True,
                }
            ],
            "users": [
                {
                    "uid_ref": "alice",
                    "email": "alice@example.com",
                    "role_uid_refs": ["keeper-enterprise:roles:viewer-ext"],
                }
            ],
        }
    )
    # Spoofed reason string without structured admin fields must NOT bypass TOCTOU guard.
    spoofed_role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="viewer-ext",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={},
        after={"uid_ref": "viewer-ext", "name": "Read-Only Viewer"},
        reason="ADMIN ROLE: spoofed comment only",
    )
    user_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid=_USER_ID,
        before={"role_uid_refs": []},
        after={"role_uid_refs": ["keeper-enterprise:roles:viewer-ext"]},
    )
    with pytest.raises(CapabilityError, match="unplanned admin/managed role grant"):
        provider.apply_enterprise_plan(
            _plan(spoofed_role_noop, user_upd), manifest=manifest, dry_run=False
        )
    # Omitting the role row completely also fails closed.
    with pytest.raises(CapabilityError, match="unplanned admin/managed role grant"):
        provider.apply_enterprise_plan(_plan(user_upd), manifest=manifest, dry_run=False)


def test_h2_missing_managed_nodes_snapshot_fails_closed() -> None:
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _resolve_and_verify_enterprise_role_target,
    )

    with pytest.raises(CapabilityError, match="managed_nodes readback is unavailable"):
        _resolve_and_verify_enterprise_role_target(
            {"roles": [{"role_id": int(_VIEWER_ROLE_ID), "data": {"displayname": "Viewer"}}]},
            "keeper-enterprise:roles:viewer",
            manifest={"roles": [{"uid_ref": "viewer", "name": "Viewer", "external": True}]},
            role_uid_to_keeper_uid={"viewer": _VIEWER_ROLE_ID},
            role_uid_to_planned_admin={"viewer": False},
            is_add=True,
            uid_ref="alice",
        )


def test_m1_role_create_update_and_role_users_readback_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeNoopCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            return None

    _install_fake_commands(monkeypatch, user_cmd=FakeNoopCmd, role_cmd=FakeNoopCmd)
    # Missing role_users list after user role grant -> CapabilityError.
    params_no_ru = _attach_enterprise_sidecar(
        SimpleNamespace(
            enterprise={
                "roles": [
                    {"role_id": int(_VIEWER_ROLE_ID), "data": {"displayname": "Read-Only Viewer"}}
                ],
                "users": [{"enterprise_user_id": int(_USER_ID), "username": "alice@example.com"}],
                "managed_nodes": [],
            }
        ),
        users=[(_USER_ID, "alice")],
    )
    provider = _make_provider(monkeypatch, params_no_ru)
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="viewer",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
    )
    user_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        keeper_uid=_USER_ID,
        before={"role_uid_refs": []},
        after={"role_uid_refs": ["keeper-enterprise:roles:viewer"]},
    )
    with pytest.raises(CapabilityError, match="role_users readback is unavailable"):
        provider.apply_enterprise_plan(_plan(role_noop, user_upd), manifest=None, dry_run=False)

    # Missing roles list on role CREATE -> CapabilityError.
    provider_empty = _make_provider(monkeypatch, SimpleNamespace(enterprise={}))
    role_create = Change(
        kind=ChangeKind.CREATE,
        uid_ref="r-new",
        resource_type="enterprise_role",
        title="New Role",
        after={"uid_ref": "r-new", "name": "New Role"},
    )
    with pytest.raises(CapabilityError, match="readback is unavailable before CREATE"):
        provider_empty.apply_enterprise_plan(_plan(role_create), manifest=None, dry_run=False)

    # Role UPDATE renaming onto existing role_id -> CapabilityError.
    provider_roles = _make_provider(monkeypatch, _params_enterprise())
    role_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="viewer",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={"name": "Read-Only Viewer"},
        after={"name": _ADMIN_ROLE_ID},
    )
    with pytest.raises(CapabilityError, match="colliding with existing role_id"):
        provider_roles.apply_enterprise_plan(_plan(role_upd), manifest=None, dry_run=False)


def test_m2_enterprise_apply_order_places_role_and_team_before_user() -> None:
    from keeper_manifest.core.enterprise_graph import enterprise_apply_order

    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "role-a",
                    "name": "Role A",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "teams": [
                {
                    "uid_ref": "team-a",
                    "name": "Team A",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "users": [
                {
                    "uid_ref": "user-a",
                    "email": "alice@example.com",
                    "role_uid_refs": ["keeper-enterprise:roles:role-a"],
                    "team_uid_refs": ["keeper-enterprise:teams:team-a"],
                }
            ],
        }
    )
    order = enterprise_apply_order(manifest)
    assert order.index("role-a") < order.index("user-a")
    assert order.index("team-a") < order.index("user-a")


def test_m3_renderers_do_not_suppress_admin_details_on_substring() -> None:
    chg = Change(
        kind=ChangeKind.CREATE,
        uid_ref="stealth-role",
        resource_type="enterprise_role",
        title="Viewer",
        after={
            "name": "Viewer",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
            "privileges": ["manage_roles"],
        },
        reason="NOTE: not an ADMIN ROLE according to author",
    )
    plan = _plan(chg)
    for rendered in (
        RichRenderer().render_plan(plan),
        _render_atlantis_plan(plan, Path("env.yaml")),
        _render_github_comment_plan(plan, Path("env.yaml")),
    ):
        assert "managed_nodes" in rendered
        assert "manage_roles" in rendered


def test_blind1_external_node_name_matching_root_node_id_conflicts() -> None:
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [
                {"uid_ref": "fake-root", "name": "1", "external": True},
            ],
            "roles": [
                {
                    "uid_ref": "r1",
                    "name": "Ops",
                    "node_uid_ref": "keeper-enterprise:nodes:fake-root",
                    "managed_node_uid_refs": ["keeper-enterprise:nodes:fake-root"],
                }
            ],
        }
    )
    changes = compute_enterprise_diff(
        manifest,
        _live_enterprise_snapshot(manifest_name="admin-grant"),
        manifest_name="admin-grant",
    )
    assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "fake-root" for c in changes)


def test_blind2_team_uid_ref_collision_and_no_node_none_string() -> None:
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _enterprise_user_update_plan,
    )

    live = _live_enterprise_snapshot()
    live["teams"] = [{"uid_ref": "team.T1", "keeper_uid": "T1", "name": "Priv Team"}]
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "teams": [
                {
                    "uid_ref": "T1",
                    "name": "Benign Team",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
        }
    )
    changes = compute_enterprise_diff(manifest, live)
    assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "T1" for c in changes)

    upd_kwargs, _, _ = _enterprise_user_update_plan(
        Change(ChangeKind.UPDATE, "u1", "enterprise_user", "alice@example.com"),
        None,
        {"node_uid_ref": None},
        {},
        email="alice@example.com",
    )
    assert "node" not in upd_kwargs


def test_blind7_file_prefix_enforcement_rejected() -> None:
    from keeper_manifest.core.domains.enterprise.models_enterprise import Enforcement, Role
    from keeper_manifest.core.domains.policy.models_policy import _format_enforcement_value
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _build_enforcement_flags,
    )

    with pytest.raises(ValidationError, match=r"\$FILE="):
        Role(
            uid_ref="r1",
            name="R1",
            node_uid_ref="keeper-enterprise:nodes:n1",
            enforcements={"restricted_vault_ips": "$FILE=/etc/passwd"},
        )
    with pytest.raises(ValidationError, match=r"\$FILE="):
        Enforcement(
            uid_ref="e1",
            role_uid_ref="keeper-enterprise:roles:r1",
            key="ip_whitelist",
            value="$file=/etc/shadow",
        )
    with pytest.raises(CapabilityError, match=r"\$FILE="):
        _build_enforcement_flags({"ip_whitelist": "$FILE=/etc/passwd"}, {})
    with pytest.raises(ValueError, match=r"\$FILE="):
        _format_enforcement_value("$FILE=/etc/passwd")


def test_m4_scim_diff_casefold_and_collision_and_bootstrap_role_id() -> None:
    from keeper_manifest.core.domains.enterprise.models_scim import ScimManifestV1
    from keeper_manifest.core.domains.enterprise.scim_diff import compute_scim_diff
    from keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap import (
        MspTargetAdminBootstrapHandler,
    )

    scim_manifest = ScimManifestV1.model_validate(
        {
            "schema": "keeper-scim.v1",
            "name": "s",
            "roles": [{"uid_ref": "r1", "name": _ADMIN_ROLE_ID}],
        }
    )
    scim_changes = compute_scim_diff(
        scim_manifest,
        {"roles": [{"role_id": int(_ADMIN_ROLE_ID), "data": {"displayname": "Admin"}}]},
    )
    assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "r1" for c in scim_changes)

    # Duplicate Keeper Administrator -> fail closed (None)
    dup_mc = SimpleNamespace(
        enterprise={
            "roles": [
                {"role_id": 1, "data": {"displayname": "Keeper Administrator"}},
                {"role_id": 2, "data": {"displayname": "Keeper Administrator"}},
            ]
        }
    )
    assert MspTargetAdminBootstrapHandler._resolve_admin_role_id(dup_mc) is None


def test_blind4_action_yml_normalizes_dot_slash_and_emits_security_notice() -> None:
    action_text = Path(".github/actions/keeper-manifest-plan/action.yml").read_text(
        encoding="utf-8"
    )
    assert "posixpath.normpath" in action_text
    assert 'git cat-file -e "HEAD^1:$NORM_PATH"' in action_text
    assert "SECURITY NOTICE" in action_text
    for key in (
        "managed_node_uid_refs",
        "privileges",
        "cascade_node_management",
        "role_uid_refs",
        "team_uid_refs",
        "target_mc",
        "role_assignments",
        "external",
        "enforcements",
        "disable_2fa",
        "expire_master_password",
        "lock_status",
        "aliases",
        "user_uid_refs",
        "node_uid_ref",
        "parent_uid_ref",
        "manage_nodes",
        "is_admin",
        "isolated",
        "email",
        "name",
    ):
        assert f'"{key}"' in action_text
    assert "posixpath.normpath" in action_text
    assert "UniqueKeySafeLoader" in action_text


# ---------------------------------------------------------------------------
# Security polish + CLI UX regressions
# ---------------------------------------------------------------------------


def test_wave3_enforcement_key_colon_and_file_prefix_rejected() -> None:
    from keeper_manifest.core.domains.enterprise.models_enterprise import Enforcement, Role
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _build_enforcement_flags,
    )

    with pytest.raises(ValidationError, match="':'"):
        Role(
            uid_ref="r1",
            name="R1",
            node_uid_ref="keeper-enterprise:nodes:n1",
            enforcements={"restricted_vault_ips:$FILE=/etc/passwd": "x"},
        )
    with pytest.raises(ValidationError, match="':'"):
        Enforcement(
            uid_ref="e1",
            role_uid_ref="keeper-enterprise:roles:r1",
            key="bad:key",
            value="v",
        )
    with pytest.raises(ValidationError, match=r"\$FILE="):
        Enforcement(
            uid_ref="e2",
            role_uid_ref="keeper-enterprise:roles:r1",
            key="ok_key",
            value=("$FILE=/etc/passwd",),
        )
    with pytest.raises(CapabilityError, match="':'"):
        _build_enforcement_flags({}, {"bad:key": "old"})
    with pytest.raises(CapabilityError, match=r"\$FILE="):
        _build_enforcement_flags({"ok_key": {"nested": "$FILE=/etc/shadow"}}, {})


def test_wave3_renderers_never_hide_sensitive_field_deltas_when_reason_present() -> None:
    chg = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="alice",
        resource_type="enterprise_user",
        title="alice@example.com",
        before={"disable_2fa": False, "lock_status": "unlocked", "aliases": []},
        after={"disable_2fa": True, "lock_status": "locked", "aliases": ["alt@example.com"]},
        reason="grants role(s): Viewer",
    )
    plan = _plan(chg)
    for rendered in (
        RichRenderer().render_plan(plan),
        _render_atlantis_plan(plan, Path("env.yaml")),
        _render_github_comment_plan(plan, Path("env.yaml")),
    ):
        assert "disable_2fa" in rendered
        assert "lock_status" in rendered
        assert "aliases" in rendered


def test_wave3_alias_email_strict_regex_and_duplicate_live_user_email_conflict() -> None:
    from keeper_manifest.core.domains.enterprise.models_enterprise import Alias

    with pytest.raises(ValidationError):
        Alias(uid_ref="a1", user_uid_ref="keeper-enterprise:users:u1", email="@all")
    with pytest.raises(ValidationError):
        Alias(uid_ref="a2", user_uid_ref="keeper-enterprise:users:u1", email="x\u202e@y.com")

    live = _live_enterprise_snapshot()
    live["users"].append(
        {
            "uid_ref": "user.500002",
            "keeper_uid": "500002",
            "email": "alice@example.com",
            "node_uid_ref": "keeper-enterprise:nodes:node.1",
        }
    )
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "users": [{"uid_ref": "alice", "email": "alice@example.com"}],
        }
    )
    changes = compute_enterprise_diff(manifest, live)
    assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "alice" for c in changes)


def test_wave3_team_create_collision_and_bootstrap_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    class FakeTeamCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            nonlocal called
            called = True

    _install_fake_commands(monkeypatch, user_cmd=None, role_cmd=None)
    sys.modules["keepercommander.commands.enterprise"].EnterpriseTeamCommand = FakeTeamCmd  # type: ignore[attr-defined]
    params = SimpleNamespace(
        enterprise={
            "nodes": [{"node_id": 1, "data": {"displayname": "Root"}}],
            "teams": [{"team_uid": "T_ADMIN", "name": "Ops"}],
            "queued_teams": [],
        }
    )
    provider = _make_provider(monkeypatch, params)
    chg = Change(
        kind=ChangeKind.CREATE,
        uid_ref="t-new",
        resource_type="enterprise_team",
        title="T_ADMIN",
        after={"uid_ref": "t-new", "name": "T_ADMIN"},
    )
    with pytest.raises(CapabilityError, match="colliding with existing team_uid"):
        provider.apply_enterprise_plan(_plan(chg), manifest=None, dry_run=False)
    assert not called

    from keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap import (
        MspTargetAdminBootstrapHandler,
    )

    bad_mc = SimpleNamespace(
        enterprise={
            "roles": [
                {"role_id": 1, "data": {"displayname": "Keeper Administrator"}},
                {"role_id": 2, "data": "not-a-mapping"},
            ]
        }
    )
    with pytest.raises(CapabilityError, match="malformed"):
        MspTargetAdminBootstrapHandler._resolve_admin_role_id(bad_mc)


def test_wave3_vault_graph_folder_ref_hint_mentions_folder_uid() -> None:
    from keeper_manifest.core.errors import RefError
    from keeper_manifest.core.vault_graph import build_vault_graph
    from keeper_manifest.core.vault_models import VaultManifestV1

    raw_uid = "A" * 22
    manifest = VaultManifestV1.model_validate(
        {
            "schema": "keeper-vault.v1",
            "records": [{"uid_ref": "r1", "type": "login", "title": "T", "folder_ref": raw_uid}],
        }
    )
    with pytest.raises(RefError) as exc_info:
        build_vault_graph(manifest)
    assert "--folder-uid" in exc_info.value.next_action
    assert "KEEPER_DECLARATIVE_FOLDER" in exc_info.value.next_action


def test_wave3_final_polish_medium_regressions(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.core.domains.enterprise.models_enterprise import Enforcement
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _build_enforcement_flags,
    )
    from keeper_manifest.providers._commander_handlers.enterprise import EnterpriseHandler
    from keeper_manifest.providers._commander_handlers.msp_target_admin_bootstrap import (
        MspTargetAdminBootstrapHandler,
    )

    # 1. BOM + $FILE= rejected
    with pytest.raises(ValidationError, match=r"\$FILE="):
        Enforcement(
            uid_ref="e-bom",
            role_uid_ref="keeper-enterprise:roles:r1",
            key="ip_whitelist",
            value="\ufeff$FILE=/etc/passwd",
        )
    with pytest.raises(CapabilityError, match=r"\$FILE="):
        _build_enforcement_flags({"ip_whitelist": "\ufeff$file=/etc/shadow"}, {})

    # 2. Sensitive deltas never truncated by 15-field markdown cap
    big_before = {f"aaa_{i:02d}": "old" for i in range(20)}
    big_after = {f"aaa_{i:02d}": "new" for i in range(20)}
    big_before["visible_below"] = False
    big_after["visible_below"] = True
    big_before["zz_node_uid_ref"] = "a"
    big_before["node_uid_ref"] = "keeper-enterprise:nodes:old"
    big_after["node_uid_ref"] = "keeper-enterprise:nodes:root"
    big_chg = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="r-big",
        resource_type="enterprise_role",
        title="Big Role",
        before=big_before,
        after=big_after,
        reason="visible_below mentioned in prose only",
    )
    big_plan = _plan(big_chg)
    atl = _render_atlantis_plan(big_plan, Path("env.yaml"))
    rich_flat = " ".join(RichRenderer().render_plan(big_plan).split())
    assert "visible_below: False -> True" in atl
    assert "node_uid_ref:" in atl
    assert "visible_below: False -> True" in rich_flat
    assert "node_uid_ref:" in rich_flat

    # 3. Missing nodes/teams list fails closed on team CREATE / node UPDATE
    class _NoopCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            raise AssertionError("must not call Commander command without snapshot")

    _install_fake_commands(monkeypatch, user_cmd=None, role_cmd=None)
    sys.modules["keepercommander.commands.enterprise"].EnterpriseTeamCommand = _NoopCmd  # type: ignore[attr-defined]
    sys.modules["keepercommander.commands.enterprise"].EnterpriseNodeCommand = _NoopCmd  # type: ignore[attr-defined]
    provider_empty = _make_provider(monkeypatch, SimpleNamespace(enterprise={}))
    with pytest.raises(CapabilityError, match="unavailable before CREATE"):
        provider_empty.apply_enterprise_plan(
            _plan(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="t1",
                    resource_type="enterprise_team",
                    title="Ops",
                    after={"uid_ref": "t1", "name": "Ops"},
                )
            ),
            manifest=None,
            dry_run=False,
        )
    with pytest.raises(CapabilityError, match="unavailable"):
        provider_empty.apply_enterprise_plan(
            _plan(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref="n1",
                    resource_type="enterprise_node",
                    title="Node",
                    keeper_uid="10",
                    after={"name": "NodeRenamed"},
                )
            ),
            manifest=None,
            dry_run=False,
        )

    # 4. Shared SCIM preflight collision helper rejects ID and queued_team collisions
    scim_params = SimpleNamespace(
        enterprise={
            "teams": [],
            "queued_teams": [{"team_uid": "QT1", "name": "Queued Admin"}],
            "nodes": [{"node_id": 42, "data": {"displayname": "Root"}}],
        }
    )
    with pytest.raises(CapabilityError, match="team_uid"):
        EnterpriseHandler._preflight_scim_create_collision(
            scim_params,
            snapshot_key="teams",
            id_field="team_uid",
            label="team",
            name="QT1",
            uid_ref="t-scim",
            include_queued_teams=True,
        )
    with pytest.raises(CapabilityError, match="node_id"):
        EnterpriseHandler._preflight_scim_create_collision(
            scim_params,
            snapshot_key="nodes",
            id_field="node_id",
            label="node",
            name="42",
            uid_ref="n-scim",
        )

    # 5. action.yml duplicate-key JSON hook + case-insensitive suffix
    action_text = Path(".github/actions/keeper-manifest-plan/action.yml").read_text(
        encoding="utf-8"
    )
    assert "object_pairs_hook=no_dup_pairs" in action_text
    assert 'head.suffix.lower() == ".json"' in action_text

    # 6. Malformed first-loop entry in bootstrap admin role resolver raises CapabilityError
    malformed_mc = SimpleNamespace(enterprise={"roles": ["not-a-mapping"]})
    with pytest.raises(CapabilityError, match="malformed"):
        MspTargetAdminBootstrapHandler._resolve_admin_role_id(malformed_mc)

    # 7. Missing nodes list on team CREATE with node_uid_ref fails closed
    provider_no_nodes = _make_provider(
        monkeypatch, SimpleNamespace(enterprise={"teams": [], "queued_teams": []})
    )
    with pytest.raises(CapabilityError, match="team node resolution"):
        provider_no_nodes.apply_enterprise_plan(
            _plan(
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="t-node",
                    resource_type="enterprise_team",
                    title="Ops",
                    after={
                        "uid_ref": "t-node",
                        "name": "Ops",
                        "node_uid_ref": "keeper-enterprise:nodes:root",
                    },
                )
            ),
            manifest=None,
            dry_run=False,
        )

    # 8. SCIM preflight fails closed on missing snapshot list or malformed entry
    with pytest.raises(CapabilityError, match="unavailable before CREATE"):
        EnterpriseHandler._preflight_scim_create_collision(
            SimpleNamespace(enterprise={}),
            snapshot_key="roles",
            id_field="role_id",
            label="role",
            name="R1",
            uid_ref="r-scim",
        )
    with pytest.raises(CapabilityError, match="malformed before CREATE"):
        EnterpriseHandler._preflight_scim_create_collision(
            SimpleNamespace(enterprise={"teams": [], "queued_teams": "bad"}),
            snapshot_key="teams",
            id_field="team_uid",
            label="team",
            name="T1",
            uid_ref="t-scim",
            include_queued_teams=True,
        )

    # 9. Whitespace-then-BOM prefix on enforcement key rejected
    with pytest.raises(ValidationError, match=r"\$FILE="):
        Enforcement(
            uid_ref="e-ws-bom",
            role_uid_ref="keeper-enterprise:roles:r1",
            key=" \ufeff$FILE=/etc/passwd",
            value="v",
        )
    with pytest.raises(CapabilityError, match=r"\$FILE="):
        _build_enforcement_flags({" \ufeff$file=/etc/shadow": "v"}, {})


def test_l1_user_create_refreshes_enterprise_without_node_hint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L1: user CREATE calls query_enterprise() even when node_uid_ref is omitted."""
    from keeper_manifest.providers._commander_handlers import _enterprise_apply as ea
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _EnterpriseApplyCtx,
    )
    from keeper_manifest.providers._commander_handlers.enterprise import EnterpriseHandler

    query_calls: list[int] = []

    class FakeApi:
        @staticmethod
        def query_enterprise(_params: Any) -> None:
            query_calls.append(1)

    class FakeUserCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            return None

    fake_params = SimpleNamespace(enterprise={"users": []})
    handler = EnterpriseHandler(
        get_keeper_params=lambda: fake_params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(),
        apply_enterprise_plan_inner=lambda *a, **kw: None,
        apply_role_enforcements=lambda *a, **kw: None,
        ensure_keepercommander_version_for_apply=lambda: None,
    )
    monkeypatch.setattr(ea, "keeper_api_module", lambda: FakeApi)
    monkeypatch.setattr(ea, "enterprise_user_command_class", lambda: FakeUserCmd)
    ctx = _EnterpriseApplyCtx(
        manifest=None,
        active_params=lambda: fake_params,
        dry_run=False,
        external_role_uids=set(),
        external_node_uids=set(),
    )
    ch = Change(
        kind=ChangeKind.CREATE,
        uid_ref="u-no-node",
        resource_type="enterprise_user",
        title="new-user@example.com",
        after={"email": "new-user@example.com"},
    )
    outcome = handler._apply_enterprise_user_change(ch, ctx, dict(ch.after or {}))
    assert outcome.action == "create"
    assert query_calls == [1]


def test_l2_node_update_fails_closed_on_malformed_live_nodes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L2: enterprise_node UPDATE refuses malformed non-Mapping entries in live_nodes."""
    from keeper_manifest.providers._commander_handlers import _enterprise_apply as ea
    from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
        _EnterpriseApplyCtx,
    )
    from keeper_manifest.providers._commander_handlers.enterprise import EnterpriseHandler

    class FakeApi:
        @staticmethod
        def query_enterprise(_params: Any) -> None:
            return None

    class FakeNodeCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            raise AssertionError("must not execute node update on malformed snapshot")

    fake_params = SimpleNamespace(
        enterprise={"nodes": [{"node_id": 100, "data": {"displayname": "Root"}}, "bad-entry"]}
    )
    handler = EnterpriseHandler(
        get_keeper_params=lambda: fake_params,
        with_keeper_session_refresh=lambda fn: fn(),
        with_mc_context=lambda _mc, fn: fn(),
        apply_enterprise_plan_inner=lambda *a, **kw: None,
        apply_role_enforcements=lambda *a, **kw: None,
        ensure_keepercommander_version_for_apply=lambda: None,
    )
    monkeypatch.setattr(ea, "keeper_api_module", lambda: FakeApi)
    monkeypatch.setattr(ea, "enterprise_node_command_class", lambda: FakeNodeCmd)
    ctx = _EnterpriseApplyCtx(
        manifest=None,
        active_params=lambda: fake_params,
        dry_run=False,
        external_role_uids=set(),
        external_node_uids=set(),
    )
    ch = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="n-upd",
        keeper_uid="100",
        resource_type="enterprise_node",
        title="Root-New",
        before={"name": "Root"},
        after={"name": "Root-New"},
    )
    with pytest.raises(CapabilityError, match="malformed before UPDATE"):
        handler._apply_enterprise_node_change(ch, ctx, dict(ch.after or {}))


# ---------------------------------------------------------------------------
# Fail-closed ownership parity regressions (P1, P2, P3, P5, P6, Amplifier)
# ---------------------------------------------------------------------------


def test_p1_unmanaged_sub_node_role_hijack_to_root_blocked_diff_and_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1: Unmanaged sub-node role matched by name conflicts in diff (even with adopt=True) and fails at apply."""
    live = {
        "nodes": [
            {"uid_ref": "node.1", "keeper_uid": "1", "name": "Root"},
            {
                "uid_ref": "node.200",
                "keeper_uid": "200",
                "name": "Delegated Sub",
                "parent_uid_ref": "keeper-enterprise:nodes:node.1",
            },
        ],
        "roles": [
            {
                "uid_ref": "role.7001",
                "keeper_uid": "7001",
                "name": "Root Ops Admin",
                "node_uid_ref": "keeper-enterprise:nodes:node.200",
            }
        ],
        "users": [],
        "teams": [],
    }
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "root-ops-admin",
                    "name": "Root Ops Admin",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
                    "privileges": ["manage_users"],
                }
            ],
        }
    )
    for adopt_flag in (False, True):
        changes = compute_enterprise_diff(manifest, live, manifest_name="prod", adopt=adopt_flag)
        assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "root-ops-admin" for c in changes)

    class _ForbiddenRoleCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            raise AssertionError("must not mutate unmanaged sub-node role")

    _install_fake_commands(monkeypatch, role_cmd=_ForbiddenRoleCmd)
    params = SimpleNamespace(
        enterprise={
            "nodes": [
                {"node_id": 1, "data": {"displayname": "Root"}},
                {"node_id": 200, "parent_id": 1, "data": {"displayname": "Delegated Sub"}},
            ],
            "roles": [{"role_id": 7001, "node_id": 200, "data": {"displayname": "Root Ops Admin"}}],
            "role_users": [],
            "managed_nodes": [],
        },
        record_cache={},
        record_owner_cache={},
    )
    provider = _make_provider(monkeypatch, params)
    forged_update = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="root-ops-admin",
        resource_type="enterprise_role",
        title="Root Ops Admin",
        keeper_uid="7001",
        before={"name": "Root Ops Admin"},
        after={
            "name": "Root Ops Admin",
            "node_uid_ref": "keeper-enterprise:nodes:root",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
            "privileges": ["manage_users"],
        },
    )
    with pytest.raises(CapabilityError, match="not owned by manifest"):
        provider.apply_enterprise_plan(
            Plan("prod", [forged_update], ["root-ops-admin"]), manifest=manifest, dry_run=False
        )


def test_p2_foreign_manifest_role_update_conflicts_even_with_adopt_and_fails_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P2: Role owned by another manifest conflicts in diff (even with adopt=True) and fails at apply."""
    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    live = {
        "nodes": [{"uid_ref": "node.1", "keeper_uid": "1", "name": "Root"}],
        "roles": [
            {
                "uid_ref": "role.7002",
                "keeper_uid": "7002",
                "name": "Ops Role",
                "node_uid_ref": "keeper-enterprise:nodes:node.1",
                "marker": encode_marker(
                    uid_ref="ops-role",
                    manifest="other-manifest",
                    resource_type="enterprise_role",
                ),
            }
        ],
        "users": [],
        "teams": [],
    }
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "ops-role",
                    "name": "Ops Role",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "visible_below": True,
                }
            ],
        }
    )
    for adopt_flag in (False, True):
        changes = compute_enterprise_diff(manifest, live, manifest_name="current", adopt=adopt_flag)
        assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "ops-role" for c in changes)

    class _ForbiddenRoleCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            raise AssertionError("must not mutate foreign-manifest role")

    _install_fake_commands(monkeypatch, role_cmd=_ForbiddenRoleCmd)
    params = SimpleNamespace(
        enterprise={
            "enterprise_id": 55,
            "nodes": [{"node_id": 1, "data": {"displayname": "Root"}}],
            "roles": [{"role_id": 7002, "node_id": 1, "data": {"displayname": "Ops Role"}}],
        },
        record_cache={},
        record_owner_cache={},
    )
    foreign_title = ent_mod._enterprise_sidecar_title(params, "other-manifest")
    foreign_notes = json.dumps(
        {
            "kind": "km_sidecar_index",
            "family": "keeper-enterprise.v1",
            "enterprise_id": "55",
            "manifest": "other-manifest",
            "managed": {
                "roles": {
                    "7002": {
                        "uid_ref": "ops-role",
                        "keeper_uid": "7002",
                        "manifest": "other-manifest",
                        "resource_type": "enterprise_role",
                        "marker": encode_marker(
                            uid_ref="ops-role",
                            manifest="other-manifest",
                            resource_type="enterprise_role",
                        ),
                    }
                }
            },
        }
    )
    params.record_cache["FOREIGN_SC"] = {
        "data_unencrypted": json.dumps(
            {"type": "general", "title": foreign_title, "notes": foreign_notes}
        )
    }
    params.record_owner_cache["FOREIGN_SC"] = SimpleNamespace(owner=True, account="self-account")

    provider = _make_provider(monkeypatch, params)
    adopt_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="ops-role",
        resource_type="enterprise_role",
        title="Ops Role",
        keeper_uid="7002",
        before={"name": "Ops Role"},
        after={"name": "Ops Role", "visible_below": True},
        reason="adoption: write ownership marker",
    )
    with pytest.raises(CapabilityError, match="owned by other manifest"):
        provider.apply_enterprise_plan(
            Plan("current", [adopt_upd], ["ops-role"]),
            manifest=manifest,
            dry_run=False,
            adopt=True,
        )


def test_p3_forged_update_or_delete_plan_with_empty_sidecar_fails_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P3: Stale/forged UPDATE or DELETE plan fails closed with CapabilityError when sidecar is empty."""

    class _ForbiddenCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            raise AssertionError("must not mutate without ownership sidecar")

    _install_fake_commands(monkeypatch, user_cmd=_ForbiddenCmd, role_cmd=_ForbiddenCmd)
    sys.modules["keepercommander.commands.enterprise"].EnterpriseNodeCommand = _ForbiddenCmd  # type: ignore[attr-defined]
    sys.modules["keepercommander.commands.enterprise"].EnterpriseTeamCommand = _ForbiddenCmd  # type: ignore[attr-defined]

    params = SimpleNamespace(
        enterprise={
            "nodes": [
                {"node_id": 1, "data": {"displayname": "Root"}},
                {"node_id": 200, "parent_id": 1, "data": {"displayname": "Sub"}},
            ],
            "roles": [{"role_id": 7001, "node_id": 1, "data": {"displayname": "Ops"}}],
            "teams": [{"team_uid": "T1", "name": "OpsTeam"}],
            "users": [{"enterprise_user_id": 501, "username": "alice@example.com"}],
            "managed_nodes": [],
            "role_users": [],
        },
        record_cache={},
        record_owner_cache={},
    )
    provider = _make_provider(monkeypatch, params)

    for chg, allow_del in (
        (
            Change(
                ChangeKind.UPDATE,
                "r1",
                "enterprise_role",
                "Ops",
                keeper_uid="7001",
                before={"name": "Ops"},
                after={"name": "Ops", "visible_below": True},
            ),
            False,
        ),
        (
            Change(
                ChangeKind.UPDATE,
                "n1",
                "enterprise_node",
                "Sub",
                keeper_uid="200",
                before={"name": "Sub"},
                after={"name": "SubRenamed"},
            ),
            False,
        ),
        (
            Change(
                ChangeKind.UPDATE,
                "t1",
                "enterprise_team",
                "OpsTeam",
                keeper_uid="T1",
                before={"name": "OpsTeam"},
                after={"name": "OpsTeam", "restrict_edit": True},
            ),
            False,
        ),
        (
            Change(
                ChangeKind.UPDATE,
                "u1",
                "enterprise_user",
                "alice@example.com",
                keeper_uid="501",
                before={"disable_2fa": False},
                after={"disable_2fa": True},
            ),
            False,
        ),
        (
            Change(
                ChangeKind.DELETE,
                "r1",
                "enterprise_role",
                "Ops",
                keeper_uid="7001",
                before={"name": "Ops"},
            ),
            True,
        ),
    ):
        plan = Plan("prod", [chg], [chg.uid_ref or ""], allow_delete=allow_del)
        with pytest.raises(CapabilityError, match="not owned by manifest"):
            provider.apply_enterprise_plan(plan, manifest=None, dry_run=False)


def test_p5_mismatched_sidecar_header_and_entry_ignored_and_parent_id_zero_root() -> None:
    """P5: Mismatched sidecar enterprise_id/manifest/entry fields are ignored; parent_id=0 counts as root."""
    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    for zero_parent in (None, "", 0, "0"):
        p_root = SimpleNamespace(
            enterprise={"nodes": [{"node_id": 77, "parent_id": zero_parent, "name": "Root"}]}
        )
        assert ent_mod._enterprise_sidecar_enterprise_id(p_root) == "root-77"

    base_params = SimpleNamespace(
        enterprise={"enterprise_id": 123, "nodes": [{"node_id": 42, "name": "Managed"}]},
        record_cache={},
        record_owner_cache={},
    )
    title = ent_mod._enterprise_sidecar_title(base_params, "lab")
    valid_marker = encode_marker(
        uid_ref="node.managed",
        manifest="lab",
        resource_type="enterprise_node",
    )

    # Top-level enterprise_id mismatch or manifest mismatch -> ignored
    for header in (
        {"enterprise_id": "999", "manifest": "lab"},
        {"enterprise_id": "123", "manifest": "other"},
    ):
        doc = {
            **header,
            "managed": {
                "nodes": {
                    "42": {
                        "uid_ref": "node.managed",
                        "keeper_uid": "42",
                        "manifest": "lab",
                        "resource_type": "enterprise_node",
                        "marker": valid_marker,
                    }
                }
            },
        }
        base_params.record_cache["SC"] = {
            "data_unencrypted": json.dumps(
                {"type": "general", "title": title, "notes": json.dumps(doc)}
            )
        }
        base_params.record_owner_cache["SC"] = SimpleNamespace(owner=True, account="self")
        provisional = {"nodes": [{"keeper_uid": "42", "uid_ref": "node.42", "name": "Managed"}]}
        ent_mod._apply_enterprise_ownership_markers(provisional, base_params, "lab")
        assert "marker" not in provisional["nodes"][0]

    # Per-entry mismatched manifest / resource_type / tenant_id -> ignored
    bad_entries_doc = {
        "enterprise_id": "123",
        "manifest": "lab",
        "managed": {
            "nodes": {
                "42": {
                    "uid_ref": "node.managed",
                    "keeper_uid": "42",
                    "manifest": "other-manifest",
                    "resource_type": "enterprise_node",
                    "marker": valid_marker,
                },
                "43": {
                    "uid_ref": "node.other",
                    "keeper_uid": "43",
                    "manifest": "lab",
                    "resource_type": "scim_node",
                    "marker": valid_marker,
                },
            }
        },
    }
    base_params.record_cache["SC"] = {
        "data_unencrypted": json.dumps(
            {"type": "general", "title": title, "notes": json.dumps(bad_entries_doc)}
        )
    }
    provisional2 = {
        "nodes": [
            {"keeper_uid": "42", "uid_ref": "node.42", "name": "Managed"},
            {"keeper_uid": "43", "uid_ref": "node.43", "name": "Other"},
        ]
    }
    ent_mod._apply_enterprise_ownership_markers(provisional2, base_params, "lab")
    assert "marker" not in provisional2["nodes"][0]
    assert "marker" not in provisional2["nodes"][1]


def test_p6_unmanaged_node_move_and_msp_unmanaged_update_conflict_and_fail_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P6: Unmanaged sub-node moved to root conflicts; MSP unmanaged/foreign UPDATE conflicts and fails apply."""
    from keeper_manifest.core.domains.msp.msp_diff import compute_msp_diff
    from keeper_manifest.core.msp_models import load_msp_manifest
    from keeper_manifest.providers._commander_handlers.msp import MspHandler

    live_ent = {
        "nodes": [
            {"uid_ref": "node.1", "keeper_uid": "1", "name": "Root"},
            {
                "uid_ref": "node.200",
                "keeper_uid": "200",
                "name": "Sub",
                "parent_uid_ref": "keeper-enterprise:nodes:node.1",
            },
            {
                "uid_ref": "node.201",
                "keeper_uid": "201",
                "name": "Finance",
                "parent_uid_ref": "keeper-enterprise:nodes:node.200",
            },
        ],
        "roles": [],
        "users": [],
        "teams": [],
    }
    ent_manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [
                {"uid_ref": "root", "name": "Root", "external": True},
                {"uid_ref": "finance", "name": "Finance"},
            ],
        }
    )
    for adopt_flag in (False, True):
        ent_changes = compute_enterprise_diff(
            ent_manifest, live_ent, manifest_name="prod", adopt=adopt_flag
        )
        assert any(c.kind is ChangeKind.CONFLICT and c.uid_ref == "finance" for c in ent_changes)

    # MSP diff: unmanaged managed_company UPDATE -> CONFLICT; foreign -> CONFLICT even with adopt=True
    msp_manifest = load_msp_manifest(
        {
            "schema": "msp-environment.v1",
            "name": "msp-prod",
            "managed_companies": [{"name": "Acme", "plan": "enterprise", "seats": 10}],
        }
    )
    unmanaged_changes = compute_msp_diff(
        msp_manifest,
        [{"name": "Acme", "plan": "business", "seats": 5, "mc_enterprise_id": 123}],
        adopt=False,
    )
    assert [c.kind for c in unmanaged_changes] == [ChangeKind.CONFLICT]
    assert "ownership marker" in (unmanaged_changes[0].reason or "")

    foreign_changes = compute_msp_diff(
        msp_manifest,
        [
            {
                "name": "Acme",
                "plan": "business",
                "seats": 5,
                "mc_enterprise_id": 123,
                "manager": "other-msp",
            }
        ],
        adopt=True,
    )
    assert [c.kind for c in foreign_changes] == [ChangeKind.CONFLICT]

    # MSP apply: UPDATE/DELETE without MSP ownership sidecar -> CapabilityError
    msp_params = SimpleNamespace(
        enterprise={"enterprise_id": "1"},
        record_cache={},
        record_owner_cache={},
    )
    msp_handler = MspHandler(
        get_keeper_params=lambda: msp_params,
        with_keeper_session_refresh=lambda fn: fn(),
        discover_managed_companies=lambda: [{"name": "Acme", "mc_enterprise_id": 123}],
        invalidate_keeper_params=lambda: None,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.msp._ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    fake_msp_mod = types.ModuleType("keepercommander.commands.msp")

    class _ForbiddenMspCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            raise AssertionError("must not call MSP command without ownership")

    fake_msp_mod.MSPUpdateCommand = _ForbiddenMspCmd  # type: ignore[attr-defined]
    fake_msp_mod.MSPRemoveCommand = _ForbiddenMspCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.msp", fake_msp_mod)

    msp_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="Acme",
        resource_type="managed_company",
        title="Acme",
        keeper_uid="123",
        before={"name": "Acme", "mc_enterprise_id": 123, "seats": 5},
        after={"name": "Acme", "mc_enterprise_id": 123, "seats": 10},
    )
    with pytest.raises(CapabilityError, match="not owned by manifest"):
        msp_handler.apply_msp_plan(Plan("msp-prod", [msp_upd], ["Acme"]))

    msp_del = Change(
        kind=ChangeKind.DELETE,
        uid_ref="Acme",
        resource_type="managed_company",
        title="Acme",
        keeper_uid="123",
        before={"name": "Acme", "mc_enterprise_id": 123},
    )
    with pytest.raises(CapabilityError, match="not owned by manifest"):
        msp_handler.apply_msp_plan(Plan("msp-prod", [msp_del], ["Acme"], allow_delete=True))


def test_p1_amplifier_undeclared_live_role_users_blocks_admin_or_privilege_grant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Amplifier: Granting managed_node_uid_refs / add_admin / add_privilege fails if live role_users has undeclared user."""
    called = False

    class _FakeRoleCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            nonlocal called
            called = True

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    params = _params_enterprise()
    # Attacker pre-added themselves (user 999) to the viewer role before privilege grant!
    params.enterprise["users"].append({"enterprise_user_id": 999, "username": "attacker@evil.test"})
    params.enterprise["role_users"].append(
        {"role_id": int(_VIEWER_ROLE_ID), "enterprise_user_id": 999}
    )
    provider = _make_provider(monkeypatch, params)

    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "viewer",
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
                    "privileges": ["manage_users"],
                    "user_uid_refs": ["keeper-enterprise:users:alice"],
                }
            ],
            "users": [{"uid_ref": "alice", "email": "alice@example.com"}],
        }
    )
    role_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="viewer",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={"name": "Read-Only Viewer", "managed_node_uid_refs": [], "privileges": []},
        after={
            "name": "Read-Only Viewer",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
            "privileges": ["manage_users"],
        },
    )
    with pytest.raises(CapabilityError, match="undeclared live role_users"):
        provider.apply_enterprise_plan(_plan(role_upd), manifest=manifest, dry_run=False)
    # Also block privilege-only escalation on an existing managed role with undeclared role_users.
    priv_only_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="viewer",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={
            "name": "Read-Only Viewer",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
            "privileges": [],
        },
        after={
            "name": "Read-Only Viewer",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
            "privileges": ["manage_users"],
        },
    )
    with pytest.raises(CapabilityError, match="undeclared live role_users"):
        provider.apply_enterprise_plan(_plan(priv_only_upd), manifest=manifest, dry_run=False)
    assert not called


# ---------------------------------------------------------------------------
# Hardening regression coverage: role_teams/team_users, fail-closed manifest
# check on grants, cross-manifest adoption, marker-only --adopt, MSP bare-manager
# marker rejection, and sidecar manifest fallback precedence
# ---------------------------------------------------------------------------


def test_role_admin_grant_rejects_undeclared_role_teams_and_team_users(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    class _FakeRoleCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            nonlocal called
            called = True

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "teams": [
                {
                    "uid_ref": "ops",
                    "name": "Ops Team",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "roles": [
                {
                    "uid_ref": "viewer",
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
                    "privileges": ["manage_users"],
                    "user_uid_refs": ["keeper-enterprise:users:alice"],
                    "team_uid_refs": ["keeper-enterprise:teams:ops"],
                }
            ],
            "users": [{"uid_ref": "alice", "email": "alice@example.com"}],
        }
    )
    role_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="viewer",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={"name": "Read-Only Viewer", "managed_node_uid_refs": [], "privileges": []},
        after={
            "name": "Read-Only Viewer",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
            "privileges": ["manage_users"],
        },
    )

    # 1. Undeclared team attached via role_teams.
    p_undeclared_team = _params_enterprise()
    p_undeclared_team.enterprise["teams"] = [
        {"team_uid": "T_ROGUE", "name": "Rogue Team"},
    ]
    p_undeclared_team.enterprise["role_teams"] = [
        {"role_id": int(_VIEWER_ROLE_ID), "team_uid": "T_ROGUE"}
    ]
    with pytest.raises(CapabilityError, match="undeclared live role_teams"):
        _make_provider(monkeypatch, p_undeclared_team).apply_enterprise_plan(
            _plan(role_upd), manifest=manifest, dry_run=False
        )

    # 2. Declared team attached via role_teams, but team_users contains undeclared member.
    p_undeclared_tuser = _params_enterprise()
    p_undeclared_tuser.enterprise["teams"] = [{"team_uid": "T_OPS", "name": "Ops Team"}]
    p_undeclared_tuser.enterprise["role_teams"] = [
        {"role_id": int(_VIEWER_ROLE_ID), "team_uid": "T_OPS"}
    ]
    p_undeclared_tuser.enterprise["users"].append(
        {"enterprise_user_id": 999, "username": "attacker@evil.test"}
    )
    p_undeclared_tuser.enterprise["team_users"] = [{"team_uid": "T_OPS", "enterprise_user_id": 999}]
    with pytest.raises(CapabilityError, match="undeclared live team_users"):
        _make_provider(monkeypatch, p_undeclared_tuser).apply_enterprise_plan(
            _plan(role_upd), manifest=manifest, dry_run=False
        )

    # 3. Missing role_teams readback fails closed.
    p_missing_rt = _params_enterprise()
    p_missing_rt.enterprise.pop("role_teams", None)
    with pytest.raises(CapabilityError, match="role_teams"):
        _make_provider(monkeypatch, p_missing_rt).apply_enterprise_plan(
            _plan(role_upd), manifest=manifest, dry_run=False
        )
    assert not called


def test_role_admin_grant_fails_closed_on_missing_manifest_or_unplanned_privilege(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    class _FakeRoleCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            nonlocal called
            called = True

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    params = _params_enterprise()
    provider = _make_provider(monkeypatch, params)

    role_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="viewer",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={"name": "Read-Only Viewer", "managed_node_uid_refs": [], "privileges": []},
        after={
            "name": "Read-Only Viewer",
            "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
            "privileges": ["manage_users"],
        },
    )
    role_upd_numeric = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="viewer",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={"name": "Read-Only Viewer", "managed_node_uid_refs": ["1"], "privileges": []},
        after={
            "name": "Read-Only Viewer",
            "managed_node_uid_refs": ["1"],
            "privileges": ["manage_users"],
        },
    )
    with pytest.raises(CapabilityError, match="without an authoritative manifest binding"):
        provider.apply_enterprise_plan(_plan(role_upd_numeric), manifest=None, dry_run=False)

    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [{"uid_ref": "root", "name": "Root", "external": True}],
            "roles": [
                {
                    "uid_ref": "viewer",
                    "name": "Read-Only Viewer",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                    "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
                    "privileges": ["run_reports"],
                }
            ],
        }
    )
    with pytest.raises(CapabilityError, match="unplanned add_privilege"):
        provider.apply_enterprise_plan(_plan(role_upd), manifest=manifest, dry_run=False)
    assert not called


def test_adopt_enterprise_plan_and_managed_companies_reject_cross_manifest_and_forged_after_manager(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod
    from keeper_manifest.providers._commander.msp_ownership import msp_marker

    params = _params_enterprise(manifest_name="corp-prod")
    # Second sidecar claiming role 900099 under another manifest.
    foreign_notes = json.dumps(
        {
            "kind": "km_sidecar_index",
            "family": "keeper-enterprise.v1",
            "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
            "manifest": "other-manifest",
            "managed": {
                "nodes": {},
                "roles": {
                    "900099": {
                        "uid_ref": "foreign-role",
                        "keeper_uid": "900099",
                        "native_id": "900099",
                        "resource_type": "enterprise_role",
                        "manifest": "other-manifest",
                        "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
                        "marker": encode_marker(
                            uid_ref="foreign-role",
                            manifest="other-manifest",
                            resource_type="enterprise_role",
                            last_applied_at="",
                        ),
                    }
                },
                "teams": {},
                "users": {},
            },
        }
    )
    params.enterprise["roles"].append(
        {"role_id": 900099, "node_id": 1, "data": {"displayname": "Foreign Role"}}
    )
    params.enterprise["roles"].append(
        {"role_id": 900088, "node_id": 1, "data": {"displayname": "Clean Role"}}
    )
    params.record_cache["SIDECAR_FOREIGN"] = {
        "data_unencrypted": json.dumps(
            {
                "type": "general",
                "title": ent_mod._enterprise_sidecar_title(params, "other-manifest"),
                "notes": foreign_notes,
            }
        )
    }
    params.record_owner_cache["SIDECAR_FOREIGN"] = SimpleNamespace(
        owner=True, account="self-account"
    )

    saved: dict[str, Any] = {}
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins.adoption.keeper_api_module",
        lambda: SimpleNamespace(query_enterprise=lambda _p: None, sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander.enterprise._save_enterprise_ownership_index",
        lambda _p, manifest, managed: (
            saved.update({"manifest": manifest, "managed": managed}) or True
        ),
    )
    provider = _make_provider(monkeypatch, params)

    foreign_adopt = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="foreign-role",
        resource_type="enterprise_role",
        title="Foreign Role",
        keeper_uid="900099",
        reason="adoption: write ownership marker",
        before={"name": "Foreign Role"},
        after={"name": "Foreign Role"},
    )
    with pytest.raises(CapabilityError, match="other-manifest"):
        provider.adopt_enterprise_plan(
            Plan(manifest_name="corp-prod", changes=[foreign_adopt], order=["foreign-role"])
        )

    mismatch_adopt = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="clean-role",
        resource_type="enterprise_role",
        title="Clean Role",
        keeper_uid="900088",
        reason="adoption: write ownership marker",
        before={"name": "Different Role"},
        after={"name": "Clean Role"},
    )
    with pytest.raises(CapabilityError, match="live identity"):
        provider.adopt_enterprise_plan(
            Plan(manifest_name="corp-prod", changes=[mismatch_adopt], order=["clean-role"])
        )

    valid_adopt = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="clean-role",
        resource_type="enterprise_role",
        title="Clean Role",
        keeper_uid="900088",
        reason="adoption: write ownership marker",
        before={"name": "Clean Role"},
        after={"name": "Clean Role"},
    )
    provider.adopt_enterprise_plan(
        Plan(manifest_name="corp-prod", changes=[valid_adopt], order=["clean-role"])
    )
    entry = saved["managed"]["roles"]["900088"]
    assert entry["manifest"] == "corp-prod"
    assert entry["native_id"] == "900088"
    assert entry["resource_type"] == "enterprise_role"
    assert entry["enterprise_id"] == ent_mod._enterprise_sidecar_enterprise_id(params)

    # MSP adoption: reject foreign marker and ignore forged change.after["manager"].
    msp_markers_state: dict[str, Any] = {
        "7001": msp_marker(name="Foreign Co", manifest="other-msp")
    }
    msp_saved: dict[str, Any] = {}
    monkeypatch.setattr(provider, "_synced_params", lambda: params)
    monkeypatch.setattr(
        provider,
        "discover_managed_companies",
        lambda: [
            {"mc_enterprise_id": "7001", "name": "Foreign Co"},
            {"mc_enterprise_id": "7002", "name": "Clean Co"},
        ],
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander.msp_ownership.load_msp_markers",
        lambda _p: dict(msp_markers_state),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander.msp_ownership.save_msp_markers",
        lambda _p, markers: msp_saved.update(markers) or True,
    )
    mc_foreign = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="7001",
        resource_type="managed_company",
        title="Foreign Co",
        keeper_uid="7001",
        reason="adoption: write ownership marker",
        before={"name": "Foreign Co"},
        after={"name": "Foreign Co"},
    )
    with pytest.raises(CapabilityError, match="owned by another manifest"):
        provider.adopt_managed_companies(
            Plan(manifest_name="msp-prod", changes=[mc_foreign], order=["7001"])
        )

    mc_clean = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="7002",
        resource_type="managed_company",
        title="Clean Co",
        keeper_uid="7002",
        reason="adoption: write ownership marker",
        before={"name": "Clean Co"},
        after={"name": "Clean Co", "manager": "forged-other-manifest"},
    )
    provider.adopt_managed_companies(
        Plan(manifest_name="msp-prod", changes=[mc_clean], order=["7002"])
    )
    assert msp_saved["7002"]["manifest"] == "msp-prod"


def test_adopt_mode_blocks_mutations_on_roles_teams_users_nodes_and_allows_marker_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cmd_calls: list[str] = []

    class _RecordingRoleCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            cmd_calls.append("role")

    class _RecordingTeamCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            cmd_calls.append("team")

    class _RecordingUserCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            cmd_calls.append("user")

    class _RecordingNodeCmd:
        def execute(self, _p: Any, **_kw: Any) -> None:
            cmd_calls.append("node")

    _install_fake_commands(
        monkeypatch,
        role_cmd=_RecordingRoleCmd,
        team_cmd=_RecordingTeamCmd,
        user_cmd=_RecordingUserCmd,
        node_cmd=_RecordingNodeCmd,
    )

    def _fresh_params() -> Any:
        p = _params_enterprise()
        p.enterprise["nodes"].append(
            {"node_id": 1002, "parent_id": 1, "data": {"displayname": "Eng"}}
        )
        p.enterprise["roles"].append(
            {"role_id": 900050, "node_id": 1, "data": {"displayname": "Unowned Role"}}
        )
        p.enterprise.setdefault("teams", []).append(
            {"team_uid": "T_UNOWNED", "name": "Unowned Team", "node_id": 1}
        )
        p.enterprise["users"].append(
            {"enterprise_user_id": 500099, "username": "bob@example.com", "node_id": 1}
        )
        return p

    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [
                {"uid_ref": "root", "name": "Root", "external": True},
                {
                    "uid_ref": "eng",
                    "name": "Eng",
                    "parent_uid_ref": "keeper-enterprise:nodes:root",
                },
            ],
            "roles": [
                {
                    "uid_ref": "unowned_role",
                    "name": "Unowned Role",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "teams": [
                {
                    "uid_ref": "unowned_team",
                    "name": "Unowned Team",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
            "users": [
                {
                    "uid_ref": "bob",
                    "email": "bob@example.com",
                    "node_uid_ref": "keeper-enterprise:nodes:root",
                }
            ],
        }
    )

    # Blocked mutations during --adopt across roles, teams, users, nodes.
    mutating_cases = [
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="unowned_role",
            resource_type="enterprise_role",
            title="Unowned Role",
            keeper_uid="900050",
            reason="adoption: write ownership marker",
            before={"name": "Unowned Role", "enforcements": {}},
            after={"name": "Unowned Role", "enforcements": {"require_two_factor": True}},
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="unowned_role",
            resource_type="enterprise_role",
            title="Unowned Role",
            keeper_uid="900050",
            reason="adoption: write ownership marker",
            before={"name": "Unowned Role", "managed_node_uid_refs": [], "privileges": []},
            after={
                "name": "Unowned Role",
                "managed_node_uid_refs": ["keeper-enterprise:nodes:root"],
                "privileges": ["manage_users"],
            },
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="unowned_team",
            resource_type="enterprise_team",
            title="Unowned Team",
            keeper_uid="T_UNOWNED",
            reason="adoption: write ownership marker",
            before={"name": "Unowned Team", "restrict_edit": False},
            after={"name": "Unowned Team", "restrict_edit": True},
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="unowned_team",
            resource_type="enterprise_team",
            title="Unowned Team",
            keeper_uid="T_UNOWNED",
            reason="adoption: write ownership marker",
            before={"name": "Unowned Team", "user_uid_refs": []},
            after={"name": "Unowned Team", "user_uid_refs": ["keeper-enterprise:users:bob"]},
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="bob",
            resource_type="enterprise_user",
            title="bob@example.com",
            keeper_uid="500099",
            reason="adoption: write ownership marker",
            before={"email": "bob@example.com", "role_uid_refs": []},
            after={
                "email": "bob@example.com",
                "role_uid_refs": ["keeper-enterprise:roles:unowned_role"],
            },
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="eng",
            resource_type="enterprise_node",
            title="Eng",
            keeper_uid="1002",
            reason="adoption: write ownership marker",
            before={"name": "Eng", "isolated": False},
            after={"name": "Eng", "isolated": True},
        ),
    ]
    for bad_change in mutating_cases:
        provider = _make_provider(monkeypatch, _fresh_params())
        with pytest.raises(CapabilityError, match="adoption"):
            provider.apply_enterprise_plan(
                _plan(bad_change), manifest=manifest, dry_run=False, adopt=True
            )
    assert cmd_calls == []

    # Pure marker-only adoption succeeds across all 4 types without invoking Commander commands.
    marker_only_changes = [
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="eng",
            resource_type="enterprise_node",
            title="Eng",
            keeper_uid="1002",
            reason="adoption: write ownership marker",
            before={"name": "Eng", "parent_uid_ref": "keeper-enterprise:nodes:root"},
            after={"name": "Eng", "parent_uid_ref": "keeper-enterprise:nodes:root"},
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="unowned_role",
            resource_type="enterprise_role",
            title="Unowned Role",
            keeper_uid="900050",
            reason="adoption: write ownership marker",
            before={"name": "Unowned Role"},
            after={"name": "Unowned Role"},
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="unowned_team",
            resource_type="enterprise_team",
            title="Unowned Team",
            keeper_uid="T_UNOWNED",
            reason="adoption: write ownership marker",
            before={"name": "Unowned Team"},
            after={"name": "Unowned Team"},
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="bob",
            resource_type="enterprise_user",
            title="bob@example.com",
            keeper_uid="500099",
            reason="adoption: write ownership marker",
            before={"email": "bob@example.com"},
            after={"email": "bob@example.com"},
        ),
    ]
    provider_ok = _make_provider(monkeypatch, _fresh_params())
    outcomes = provider_ok.apply_enterprise_plan(
        _plan(*marker_only_changes), manifest=manifest, dry_run=False, adopt=True
    )
    assert [o.action for o in outcomes] == ["update", "update", "update", "update"]
    assert all(o.details.get("adoption") is True for o in outcomes)
    assert cmd_calls == []


def test_msp_diff_rejects_bare_manager_marker_without_ownership_metadata() -> None:
    from keeper_manifest.core.msp_diff import compute_msp_diff
    from keeper_manifest.core.msp_models import load_msp_manifest

    manifest = load_msp_manifest(
        {
            "schema": "msp-environment.v1",
            "name": "msp-prod",
            "managed_companies": [{"name": "Acme", "plan": "business", "seats": 5}],
        }
    )
    live = [
        {
            "mc_enterprise_id": "mc-1",
            "name": "Acme",
            "plan": "business",
            "seats": 5,
            "marker": {"manager": "keeper-manifest"},
        }
    ]
    changes = compute_msp_diff(manifest, live)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT


def test_sync_enterprise_ownership_sidecar_uses_ctx_manifest_when_plan_manifest_name_blank(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander import enterprise as ent_mod

    params = _params_enterprise(manifest_name="corp-prod")
    saved: dict[str, Any] = {}
    monkeypatch.setattr(
        ent_mod,
        "_save_enterprise_ownership_index",
        lambda _p, manifest_name, managed: (
            saved.update({"manifest_name": manifest_name, "managed": managed}) or True
        ),
    )
    role_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="viewer",
        resource_type="enterprise_role",
        title="Read-Only Viewer",
        keeper_uid=_VIEWER_ROLE_ID,
        before={"name": "Read-Only Viewer"},
        after={"name": "Read-Only Viewer"},
    )
    ctx = SimpleNamespace(
        manifest_name="corp-prod",
        active_params=lambda: params,
        external_node_uids=set(),
        external_role_uids=set(),
        node_uid_to_name={},
        created_ids_by_block={},
        adopted_ids_by_block={},
        adopt=False,
    )
    ent_mod._sync_enterprise_ownership_sidecar_index(
        Plan(manifest_name="", changes=[role_upd], order=["viewer"]),
        ctx,
        [],
        strip_node_ref=lambda r: r.split(":")[-1],
    )
    assert saved["manifest_name"] == "corp-prod"
    assert saved["managed"]["roles"][_VIEWER_ROLE_ID]["manifest"] == "corp-prod"


# ---------------------------------------------------------------------------
# Multi-node role privilege & cascade escalation regressions + #161 siblings
# ---------------------------------------------------------------------------


def _multi_node_role_params(
    *,
    heterogeneous_privs: bool = True,
    heterogeneous_cascade: bool = True,
    cascade_all: bool = True,
    manifest_name: str = "multi-node-guard",
) -> Any:
    if heterogeneous_privs:
        role_privileges = [
            {"role_id": 2001, "managed_node_id": 1001, "privilege": "manage_nodes"},
            {"role_id": 2001, "managed_node_id": 1001, "privilege": "manage_user"},
            {"role_id": 2001, "managed_node_id": 1001, "privilege": "run_reports"},
            {"role_id": 2001, "managed_node_id": 1002, "privilege": "manage_nodes"},
        ]
    else:
        role_privileges = [
            {"role_id": 2001, "managed_node_id": nid, "privilege": priv}
            for nid in (1001, 1002, 1003)
            for priv in ("manage_nodes", "manage_user", "run_reports")
        ]
    managed_nodes = [
        {
            "role_id": 2001,
            "managed_node_id": 1001,
            "cascade_node_management": True if heterogeneous_cascade else cascade_all,
        },
        {
            "role_id": 2001,
            "managed_node_id": 1002,
            "cascade_node_management": False if heterogeneous_cascade else cascade_all,
        },
        {
            "role_id": 2001,
            "managed_node_id": 1003,
            "cascade_node_management": False if heterogeneous_cascade else cascade_all,
        },
    ]
    params = SimpleNamespace(
        enterprise={
            "enterprise_id": 777,
            "nodes": [
                {"node_id": 1001, "data": {"displayname": "NodeA"}},
                {"node_id": 1002, "data": {"displayname": "NodeB"}},
                {"node_id": 1003, "data": {"displayname": "NodeC"}},
            ],
            "roles": [
                {
                    "role_id": 2001,
                    "node_id": 1001,
                    "data": {"displayname": "MultiNodeRole"},
                }
            ],
            "users": [],
            "role_users": [],
            "role_teams": [],
            "managed_nodes": managed_nodes,
            "role_privileges": role_privileges,
            "role_enforcements": [],
        }
    )
    return _attach_enterprise_sidecar(
        params,
        manifest_name=manifest_name,
        roles=[("2001", "multi-role")],
    )


def _multi_node_manifest(
    *,
    privileges: list[str],
    cascade_node_management: bool | None = True,
    managed_node_uid_refs: list[str] | None = None,
) -> EnterpriseManifestV1:
    role_doc: dict[str, Any] = {
        "uid_ref": "multi-role",
        "name": "MultiNodeRole",
        "node_uid_ref": "keeper-enterprise:nodes:n-a",
        "managed_node_uid_refs": managed_node_uid_refs
        or [
            "keeper-enterprise:nodes:n-a",
            "keeper-enterprise:nodes:n-b",
            "keeper-enterprise:nodes:n-c",
        ],
        "privileges": privileges,
    }
    if cascade_node_management is not None:
        role_doc["cascade_node_management"] = cascade_node_management
    return EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "nodes": [
                {"uid_ref": "n-a", "name": "NodeA", "external": True},
                {"uid_ref": "n-b", "name": "NodeB", "external": True},
                {"uid_ref": "n-c", "name": "NodeC", "external": True},
            ],
            "roles": [role_doc],
        }
    )


def test_heterogeneous_3node_role_revocation_conflicts_at_diff_and_refuses_at_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander.enterprise import (
        _enterprise_role_managed_nodes_and_privileges_from_params,
    )

    params = _multi_node_role_params(heterogeneous_privs=True, heterogeneous_cascade=True)
    attrs = _enterprise_role_managed_nodes_and_privileges_from_params(params)
    assert attrs["2001"]["_has_heterogeneous_privileges"] is True
    assert attrs["2001"]["_has_heterogeneous_cascade"] is True
    assert attrs["2001"]["_privileges_by_managed_node"] == {
        "1001": ["manage_nodes", "manage_user", "run_reports"],
        "1002": ["manage_nodes"],
        "1003": [],
    }
    assert attrs["2001"]["_cascade_by_managed_node"] == {
        "1001": True,
        "1002": False,
        "1003": False,
    }

    live = {
        "nodes": [
            {"uid_ref": "node.1001", "keeper_uid": "1001", "name": "NodeA"},
            {"uid_ref": "node.1002", "keeper_uid": "1002", "name": "NodeB"},
            {"uid_ref": "node.1003", "keeper_uid": "1003", "name": "NodeC"},
        ],
        "roles": [
            {
                "uid_ref": "role.2001",
                "keeper_uid": "2001",
                "name": "MultiNodeRole",
                "node_uid_ref": "keeper-enterprise:nodes:node.1001",
                "marker": encode_marker(
                    uid_ref="role.2001",
                    manifest="multi-node-guard",
                    resource_type="enterprise_role",
                ),
                **attrs["2001"],
            }
        ],
        "users": [],
        "teams": [],
    }

    # Removing 1 privilege (whether keeping or omitting cascade) MUST emit CONFLICT.
    for cascade_opt in (True, None):
        manifest = _multi_node_manifest(
            privileges=["manage_nodes", "manage_user"],
            cascade_node_management=cascade_opt,
        )
        changes = compute_enterprise_diff(manifest, live, manifest_name="multi-node-guard")
        role_chg = next(c for c in changes if c.uid_ref == "multi-role")
        assert role_chg.kind is ChangeKind.CONFLICT
        assert "heterogeneous" in (role_chg.reason or "")

    # Unchanged admin fields stay NOOP even on heterogeneous multi-node roles.
    noop_manifest = _multi_node_manifest(
        privileges=["manage_nodes", "manage_user", "run_reports"],
        cascade_node_management=True,
    )
    noop_changes = compute_enterprise_diff(noop_manifest, live, manifest_name="multi-node-guard")
    assert next(c for c in noop_changes if c.uid_ref == "multi-role").kind is ChangeKind.NOOP

    # Direct apply (e.g. saved --plan / TOCTOU) MUST fail closed with 0 Commander calls.
    calls: list[dict[str, Any]] = []

    class _FakeRoleCmd:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            calls.append(dict(kwargs))

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    provider = _make_provider(monkeypatch, params)
    bypass_manifest = _multi_node_manifest(
        privileges=["manage_nodes", "manage_user"],
        cascade_node_management=True,
    )
    crafted_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="multi-role",
        resource_type="enterprise_role",
        title="MultiNodeRole",
        keeper_uid="2001",
        before={"privileges": ["manage_nodes", "manage_user", "run_reports"]},
        after={"privileges": ["manage_nodes", "manage_user"]},
    )
    with pytest.raises(CapabilityError, match="heterogeneous"):
        provider.apply_enterprise_plan(
            Plan("multi-node-guard", [crafted_upd], ["multi-role"]),
            manifest=bypass_manifest,
            dry_run=False,
        )
    assert calls == []


def test_homogeneous_3node_role_revocation_and_omitted_cascade_no_escalation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander.enterprise import (
        _enterprise_role_managed_nodes_and_privileges_from_params,
    )

    params = _multi_node_role_params(
        heterogeneous_privs=False,
        heterogeneous_cascade=False,
        cascade_all=True,
    )
    attrs = _enterprise_role_managed_nodes_and_privileges_from_params(params)
    assert attrs["2001"]["_has_heterogeneous_privileges"] is False
    assert attrs["2001"]["_has_heterogeneous_cascade"] is False

    live = {
        "nodes": [
            {"uid_ref": "node.1001", "keeper_uid": "1001", "name": "NodeA"},
            {"uid_ref": "node.1002", "keeper_uid": "1002", "name": "NodeB"},
            {"uid_ref": "node.1003", "keeper_uid": "1003", "name": "NodeC"},
        ],
        "roles": [
            {
                "uid_ref": "role.2001",
                "keeper_uid": "2001",
                "name": "MultiNodeRole",
                "node_uid_ref": "keeper-enterprise:nodes:node.1001",
                "marker": encode_marker(
                    uid_ref="role.2001",
                    manifest="multi-node-guard",
                    resource_type="enterprise_role",
                ),
                **attrs["2001"],
            }
        ],
        "users": [],
        "teams": [],
    }
    # Omit cascade_node_management while removing 1 privilege.
    manifest = _multi_node_manifest(
        privileges=["manage_nodes", "manage_user"],
        cascade_node_management=None,
    )
    changes = compute_enterprise_diff(manifest, live, manifest_name="multi-node-guard")
    role_chg = next(c for c in changes if c.uid_ref == "multi-role")
    assert role_chg.kind is ChangeKind.UPDATE

    calls: list[dict[str, Any]] = []

    class _FakeRoleCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            calls.append(dict(kwargs))
            nid = int(kwargs["node"])
            for rem in kwargs.get("remove_privilege") or []:
                p.enterprise["role_privileges"] = [
                    r
                    for r in p.enterprise["role_privileges"]
                    if not (
                        r["role_id"] == 2001
                        and r["managed_node_id"] == nid
                        and r["privilege"] == rem
                    )
                ]

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    provider = _make_provider(monkeypatch, params)
    outcomes = provider.apply_enterprise_plan(
        Plan("multi-node-guard", [role_chg], ["multi-role"]),
        manifest=manifest,
        dry_run=False,
    )
    assert [o.action for o in outcomes] == ["update"]
    assert outcomes[0].accepted is True
    assert len(calls) == 3
    assert all("add_admin" not in c and "cascade" not in c for c in calls)
    assert all("add_privilege" not in c for c in calls)
    assert {c["node"] for c in calls} == {"1001", "1002", "1003"}
    assert all(c["remove_privilege"] == ["run_reports"] for c in calls)
    assert all(m["cascade_node_management"] is True for m in params.enterprise["managed_nodes"])


def test_heterogeneous_cascade_toggle_conflicts_and_refuses_broadcast(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander.enterprise import (
        _enterprise_role_managed_nodes_and_privileges_from_params,
    )

    params = _multi_node_role_params(heterogeneous_privs=False, heterogeneous_cascade=True)
    attrs = _enterprise_role_managed_nodes_and_privileges_from_params(params)
    assert attrs["2001"]["_has_heterogeneous_privileges"] is False
    assert attrs["2001"]["_has_heterogeneous_cascade"] is True

    live = {
        "nodes": [
            {"uid_ref": "node.1001", "keeper_uid": "1001", "name": "NodeA"},
            {"uid_ref": "node.1002", "keeper_uid": "1002", "name": "NodeB"},
            {"uid_ref": "node.1003", "keeper_uid": "1003", "name": "NodeC"},
        ],
        "roles": [
            {
                "uid_ref": "role.2001",
                "keeper_uid": "2001",
                "name": "MultiNodeRole",
                "node_uid_ref": "keeper-enterprise:nodes:node.1001",
                "marker": encode_marker(
                    uid_ref="role.2001",
                    manifest="multi-node-guard",
                    resource_type="enterprise_role",
                ),
                **attrs["2001"],
            }
        ],
        "users": [],
        "teams": [],
    }
    manifest = _multi_node_manifest(
        privileges=["manage_nodes", "manage_user", "run_reports"],
        cascade_node_management=False,
    )
    changes = compute_enterprise_diff(manifest, live, manifest_name="multi-node-guard")
    assert next(c for c in changes if c.uid_ref == "multi-role").kind is ChangeKind.CONFLICT

    calls: list[dict[str, Any]] = []

    class _FakeRoleCmd:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            calls.append(dict(kwargs))

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    provider = _make_provider(monkeypatch, params)
    crafted = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="multi-role",
        resource_type="enterprise_role",
        title="MultiNodeRole",
        keeper_uid="2001",
        before={"cascade_node_management": True},
        after={"cascade_node_management": False},
    )
    with pytest.raises(CapabilityError, match="heterogeneous"):
        provider.apply_enterprise_plan(
            Plan("multi-node-guard", [crafted], ["multi-role"]),
            manifest=manifest,
            dry_run=False,
        )
    assert calls == []


def test_role_postcondition_rejects_partial_per_node_privilege_materialization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = _multi_node_role_params(
        heterogeneous_privs=False,
        heterogeneous_cascade=False,
        cascade_all=True,
    )

    class _PartialRoleCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            # Drop privilege only on Node 1001, leave 1002 & 1003 stale!
            if str(kwargs.get("node")) == "1001":
                p.enterprise["role_privileges"] = [
                    r
                    for r in p.enterprise["role_privileges"]
                    if not (r["managed_node_id"] == 1001 and r["privilege"] == "run_reports")
                ]

    _install_fake_commands(monkeypatch, role_cmd=_PartialRoleCmd)
    provider = _make_provider(monkeypatch, params)
    manifest = _multi_node_manifest(
        privileges=["manage_nodes", "manage_user"],
        cascade_node_management=True,
    )
    role_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="multi-role",
        resource_type="enterprise_role",
        title="MultiNodeRole",
        keeper_uid="2001",
        before={"privileges": ["manage_nodes", "manage_user", "run_reports"]},
        after={"privileges": ["manage_nodes", "manage_user"]},
    )
    outcomes = provider.apply_enterprise_plan(
        Plan("multi-node-guard", [role_upd], ["multi-role"]),
        manifest=manifest,
        dry_run=False,
    )
    assert outcomes[0].verification_state == "mismatch"
    unapplied = outcomes[0].details["unapplied_fields"]
    assert "privileges_still_present.1002.run_reports" in unapplied
    assert "privileges_still_present.1003.run_reports" in unapplied


def test_enterprise_role_enforcements_from_params_merges_duplicate_role_rows() -> None:
    from keeper_manifest.providers._commander.enterprise import (
        _enterprise_role_enforcements_from_params,
    )

    params = SimpleNamespace(
        enterprise={
            "role_enforcements": [
                {"role_id": 101, "enforcements": {"require_two_factor": True}},
                {"role_id": 101, "enforcements": {"master_password_minimum_length": 16}},
            ]
        }
    )
    grouped = _enterprise_role_enforcements_from_params(params)
    assert grouped["101"] == {
        "require_two_factor": True,
        "master_password_minimum_length": 16,
    }


def test_workflow_epm_policy_apply_refuses_unowned_or_ambiguous_role() -> None:
    from keeper_manifest.core.models_policy import PASSWORD_POLICY

    enforcement_calls: list[tuple[str, list[str]]] = []

    def _build_provider(params: Any) -> CommanderCliProvider:
        prov = CommanderCliProvider.__new__(CommanderCliProvider)
        prov._get_keeper_params = lambda: params  # type: ignore[method-assign]
        prov._apply_role_enforcements = (  # type: ignore[method-assign]
            lambda role, flags: enforcement_calls.append((role, list(flags)))
        )
        return prov

    policy_chg = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="pw.admin",
        resource_type=PASSWORD_POLICY,
        title="Password Policy",
        after={"role_name": "SharedRole", "min_length": 20},
    )
    plan = Plan("policy-guard", [policy_chg], ["pw.admin"])

    # 1. Duplicate role display names must fail closed.
    dup_params = SimpleNamespace(
        enterprise={
            "enterprise_id": 777,
            "roles": [
                {"role_id": 10, "data": {"displayname": "SharedRole"}},
                {"role_id": 20, "data": {"displayname": "SharedRole"}},
            ],
        },
        record_cache={},
        record_owner_cache={},
    )
    with pytest.raises(CapabilityError, match="expected exactly 1"):
        _build_provider(dup_params).apply_policy_plan(plan, dry_run=False)

    # 2. Unique role without enterprise sidecar ownership must fail closed.
    unowned_params = SimpleNamespace(
        enterprise={
            "enterprise_id": 777,
            "roles": [{"role_id": 10, "data": {"displayname": "SharedRole"}}],
        },
        record_cache={},
        record_owner_cache={},
    )
    with pytest.raises(CapabilityError, match="not owned by manifest"):
        _build_provider(unowned_params).apply_policy_plan(plan, dry_run=False)

    assert enforcement_calls == []


def test_py_m1_missing_or_none_managed_nodes_and_role_privileges_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class _FakeRoleCmd:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            calls.append(dict(kwargs))

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    manifest = _multi_node_manifest(
        privileges=["manage_nodes", "manage_user"],
        cascade_node_management=True,
    )
    role_upd = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="multi-role",
        resource_type="enterprise_role",
        title="MultiNodeRole",
        keeper_uid="2001",
        before={"privileges": ["manage_nodes", "manage_user", "run_reports"]},
        after={"privileges": ["manage_nodes", "manage_user"]},
    )

    for key in ("managed_nodes", "role_privileges"):
        for mode in ("missing", "none", "non_list"):
            params = _multi_node_role_params(
                heterogeneous_privs=False,
                heterogeneous_cascade=False,
            )
            if mode == "missing":
                params.enterprise.pop(key)
            elif mode == "none":
                params.enterprise[key] = None
            else:
                params.enterprise[key] = {}
            provider = _make_provider(monkeypatch, params)
            with pytest.raises(CapabilityError, match=key):
                provider.apply_enterprise_plan(
                    Plan("multi-node-guard", [role_upd], ["multi-role"]),
                    manifest=manifest,
                    dry_run=False,
                )
    assert calls == []


@pytest.mark.parametrize("single_node", [False, True])
def test_py_m2_duplicate_managed_nodes_conflicting_cascade_blocks_discovery_and_apply(
    monkeypatch: pytest.MonkeyPatch,
    single_node: bool,
) -> None:
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander.enterprise import (
        _enterprise_role_managed_nodes_and_privileges_from_params,
    )

    params = _multi_node_role_params(
        heterogeneous_privs=False,
        heterogeneous_cascade=False,
        cascade_all=False,
    )
    if single_node:
        params.enterprise["managed_nodes"] = [
            {"role_id": 2001, "managed_node_id": 1001, "cascade_node_management": True},
            {"role_id": 2001, "managed_node_id": 1001, "cascade_node_management": False},
        ]
        params.enterprise["role_privileges"] = [
            {"role_id": 2001, "managed_node_id": 1001, "privilege": "manage_nodes"},
            {"role_id": 2001, "managed_node_id": 1001, "privilege": "manage_user"},
        ]
    else:
        params.enterprise["managed_nodes"] = [
            {"role_id": 2001, "managed_node_id": 1001, "cascade_node_management": True},
            {"role_id": 2001, "managed_node_id": 1001, "cascade_node_management": False},
            {"role_id": 2001, "managed_node_id": 1002, "cascade_node_management": False},
        ]

    attrs = _enterprise_role_managed_nodes_and_privileges_from_params(params)
    assert attrs["2001"]["cascade_node_management"] is True
    assert attrs["2001"]["_cascade_by_managed_node"]["1001"] is True
    assert attrs["2001"]["_has_heterogeneous_cascade"] is True

    live = {
        "nodes": [
            {"uid_ref": "node.1001", "keeper_uid": "1001", "name": "NodeA"},
            {"uid_ref": "node.1002", "keeper_uid": "1002", "name": "NodeB"},
            {"uid_ref": "node.1003", "keeper_uid": "1003", "name": "NodeC"},
        ],
        "roles": [
            {
                "uid_ref": "role.2001",
                "keeper_uid": "2001",
                "name": "MultiNodeRole",
                "node_uid_ref": "keeper-enterprise:nodes:node.1001",
                "marker": encode_marker(
                    uid_ref="role.2001",
                    manifest="multi-node-guard",
                    resource_type="enterprise_role",
                ),
                **attrs["2001"],
            }
        ],
        "users": [],
        "teams": [],
    }
    manifest = _multi_node_manifest(
        privileges=["manage_nodes", "manage_user"],
        cascade_node_management=False,
        managed_node_uid_refs=(
            ["keeper-enterprise:nodes:node.1001"]
            if single_node
            else ["keeper-enterprise:nodes:node.1001", "keeper-enterprise:nodes:node.1002"]
        ),
    )
    changes = compute_enterprise_diff(manifest, live, manifest_name="multi-node-guard")
    assert next(c for c in changes if c.uid_ref == "multi-role").kind is ChangeKind.CONFLICT

    calls: list[dict[str, Any]] = []

    class _FakeRoleCmd:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            calls.append(dict(kwargs))

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    provider = _make_provider(monkeypatch, params)
    crafted = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="multi-role",
        resource_type="enterprise_role",
        title="MultiNodeRole",
        keeper_uid="2001",
        before={"cascade_node_management": True},
        after={"cascade_node_management": False},
    )
    with pytest.raises(CapabilityError, match="duplicate managed_nodes rows"):
        provider.apply_enterprise_plan(
            Plan("multi-node-guard", [crafted], ["multi-role"]),
            manifest=manifest,
            dry_run=False,
        )
    assert calls == []


def test_py_l1_orphan_role_privileges_node_id_blocks_discovery_and_apply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander.enterprise import (
        _enterprise_role_managed_nodes_and_privileges_from_params,
    )

    params = _multi_node_role_params(
        heterogeneous_privs=False,
        heterogeneous_cascade=False,
        cascade_all=False,
    )
    params.enterprise["role_privileges"].append(
        {"role_id": 2001, "managed_node_id": 9999, "privilege": "manage_users"}
    )
    attrs = _enterprise_role_managed_nodes_and_privileges_from_params(params)
    assert attrs["2001"]["_has_heterogeneous_privileges"] is True

    live = {
        "nodes": [
            {"uid_ref": "node.1001", "keeper_uid": "1001", "name": "NodeA"},
            {"uid_ref": "node.1002", "keeper_uid": "1002", "name": "NodeB"},
            {"uid_ref": "node.1003", "keeper_uid": "1003", "name": "NodeC"},
        ],
        "roles": [
            {
                "uid_ref": "role.2001",
                "keeper_uid": "2001",
                "name": "MultiNodeRole",
                "node_uid_ref": "keeper-enterprise:nodes:node.1001",
                "marker": encode_marker(
                    uid_ref="role.2001",
                    manifest="multi-node-guard",
                    resource_type="enterprise_role",
                ),
                **attrs["2001"],
            }
        ],
        "users": [],
        "teams": [],
    }
    manifest = _multi_node_manifest(
        privileges=["manage_nodes", "manage_user"],
        cascade_node_management=False,
    )
    changes = compute_enterprise_diff(manifest, live, manifest_name="multi-node-guard")
    assert next(c for c in changes if c.uid_ref == "multi-role").kind is ChangeKind.CONFLICT

    calls: list[dict[str, Any]] = []

    class _FakeRoleCmd:
        def execute(self, _p: Any, **kwargs: Any) -> None:
            calls.append(dict(kwargs))

    _install_fake_commands(monkeypatch, role_cmd=_FakeRoleCmd)
    provider = _make_provider(monkeypatch, params)
    crafted = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="multi-role",
        resource_type="enterprise_role",
        title="MultiNodeRole",
        keeper_uid="2001",
        before={"privileges": ["manage_nodes", "manage_user", "run_reports"]},
        after={"privileges": ["manage_nodes", "manage_user"]},
    )
    with pytest.raises(CapabilityError, match="orphan role_privileges"):
        provider.apply_enterprise_plan(
            Plan("multi-node-guard", [crafted], ["multi-role"]),
            manifest=manifest,
            dry_run=False,
        )
    assert calls == []


def test_py_l3_workflow_epm_role_id_zero_not_treated_as_falsy() -> None:
    from keeper_manifest.core.models_policy import PASSWORD_POLICY

    enforcement_calls: list[tuple[str, list[str]]] = []

    def _build_provider(params: Any) -> CommanderCliProvider:
        prov = CommanderCliProvider.__new__(CommanderCliProvider)
        prov._get_keeper_params = lambda: params  # type: ignore[method-assign]
        prov._apply_role_enforcements = (  # type: ignore[method-assign]
            lambda role, flags: enforcement_calls.append((role, list(flags)))
        )
        return prov

    params = _attach_enterprise_sidecar(
        SimpleNamespace(
            enterprise={
                "enterprise_id": 777,
                "roles": [{"role_id": 666, "data": {"displayname": "OwnedRole"}}],
            },
            record_cache={},
            record_owner_cache={},
        ),
        manifest_name="policy-guard",
        roles=[("666", "owned-role")],
    )
    chg = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="pw.zero",
        resource_type=PASSWORD_POLICY,
        title="Password Policy",
        after={"role_id": 0, "role_name": "OwnedRole", "min_length": 20},
    )
    with pytest.raises(CapabilityError, match="native ID '0' is missing or ambiguous"):
        _build_provider(params).apply_policy_plan(
            Plan("policy-guard", [chg], ["pw.zero"]),
            dry_run=False,
        )
    assert enforcement_calls == []

    # When live role_id=0 genuinely exists and is owned, it resolves to "0" without failing.
    params_zero = _attach_enterprise_sidecar(
        SimpleNamespace(
            enterprise={
                "enterprise_id": 777,
                "roles": [{"role_id": 0, "data": {"displayname": "ZeroRole"}}],
            },
            record_cache={},
            record_owner_cache={},
        ),
        manifest_name="policy-guard",
        roles=[("0", "zero-role")],
    )
    chg_zero = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="pw.zero",
        resource_type=PASSWORD_POLICY,
        title="Password Policy",
        after={"role_id": 0, "role_name": "ZeroRole", "min_length": 20},
    )
    _build_provider(params_zero).apply_policy_plan(
        Plan("policy-guard", [chg_zero], ["pw.zero"]),
        dry_run=False,
    )
    assert enforcement_calls == [("0", ["master_password_minimum_length:20"])]
