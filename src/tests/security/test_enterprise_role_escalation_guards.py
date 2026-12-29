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
    monkeypatch.setitem(sys.modules, "keepercommander", kc)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", ent)


def _live_enterprise_snapshot(*, duplicate_viewer: bool = False) -> dict[str, Any]:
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
        "users": [
            {
                "uid_ref": f"user.{_USER_ID}",
                "keeper_uid": _USER_ID,
                "email": "alice@example.com",
                "node_uid_ref": "keeper-enterprise:nodes:node.1",
                "role_uid_refs": [],
            }
        ],
        "teams": [],
    }


def _params_enterprise(*, duplicate_viewer: bool = False, viewer_managed: bool = False) -> Any:
    roles = [
        {"role_id": int(_ADMIN_ROLE_ID), "data": {"displayname": "Keeper Administrator"}},
        {"role_id": int(_VIEWER_ROLE_ID), "data": {"displayname": "Read-Only Viewer"}},
    ]
    managed_nodes = [{"role_id": int(_ADMIN_ROLE_ID), "managed_node_id": 1}]
    if duplicate_viewer:
        roles.append({"role_id": 900003, "data": {"displayname": "Read-Only Viewer"}})
        managed_nodes.append({"role_id": 900003, "managed_node_id": 1})
    if viewer_managed:
        managed_nodes.append({"role_id": int(_VIEWER_ROLE_ID), "managed_node_id": 1})
    return SimpleNamespace(
        enterprise={
            "nodes": [{"node_id": 1, "data": {"displayname": "Root"}}],
            "roles": roles,
            "users": [{"enterprise_user_id": int(_USER_ID), "username": "alice@example.com"}],
            "role_users": [],
            "managed_nodes": managed_nodes,
        }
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
    changes = compute_enterprise_diff(manifest, _live_enterprise_snapshot())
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
    changes = compute_enterprise_diff(manifest, _live_enterprise_snapshot())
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
    changes = compute_enterprise_diff(manifest, _live_enterprise_snapshot())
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
    changes = compute_enterprise_diff(manifest, _live_enterprise_snapshot())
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
    params_no_ru = SimpleNamespace(
        enterprise={
            "roles": [
                {"role_id": int(_VIEWER_ROLE_ID), "data": {"displayname": "Read-Only Viewer"}}
            ],
            "users": [{"enterprise_user_id": int(_USER_ID), "username": "alice@example.com"}],
            "managed_nodes": [],
        }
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
    changes = compute_enterprise_diff(manifest, _live_enterprise_snapshot())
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
