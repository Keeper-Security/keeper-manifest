"""``apply_enterprise_plan`` ``enterprise_user`` CREATE/UPDATE wiring tests.

Block 2 (CREATE) - mirrors the SCIM invite pattern at
``_commander_mixins/enterprise.py:499-548``: ``EnterpriseUserCommand(add=True,
invite=True, email=[...], force=True, displayname=..., node=..., jobtitle=...)``.

Block 3 (UPDATE) - wires post-invite role/team attach + lock/unlock/expire/2fa
transitions as described in ``DESIGN.md`` §2.4. Refs are stripped of their
``keeper-enterprise:roles:`` / ``keeper-enterprise:teams:`` prefix before being
forwarded to Commander.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _with_user_sidecar(params: Any, *, user_id: str = "1001", uid_ref: str = "1001") -> Any:
    import json

    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.providers._commander import enterprise as ent_mod

    if not hasattr(params, "record_cache"):
        params.record_cache = {}
    if not hasattr(params, "record_owner_cache"):
        params.record_owner_cache = {}
    mname = "enterprise-user-apply-test"
    title = ent_mod._enterprise_sidecar_title(params, mname)
    notes = json.dumps(
        {
            "kind": "km_sidecar_index",
            "family": "keeper-enterprise.v1",
            "enterprise_id": ent_mod._enterprise_sidecar_enterprise_id(params),
            "manifest": mname,
            "managed": {
                "users": {
                    user_id: {
                        "uid_ref": uid_ref,
                        "keeper_uid": user_id,
                        "marker": encode_marker(
                            uid_ref=uid_ref,
                            manifest=mname,
                            resource_type="enterprise_user",
                        ),
                    }
                }
            },
        }
    )
    params.record_cache["SC_1"] = {
        "data_unencrypted": json.dumps({"type": "general", "title": title, "notes": notes})
    }
    params.record_owner_cache["SC_1"] = types.SimpleNamespace(owner=True, account="self")
    return params


def _plan(*changes: Change) -> Plan:
    plan = Plan(
        manifest_name="enterprise-user-apply-test",
        changes=list(changes),
        order=[change.uid_ref or "" for change in changes],
    )
    return plan


def _provider(monkeypatch: pytest.MonkeyPatch, msp_params: object) -> CommanderCliProvider:
    # Command-wire tests deliberately have no vault/native readback transport.
    # Sidecar authorization is exercised in test_enterprise_sidecar_safety.py.
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.EnterpriseHandler"
        "._sync_enterprise_ownership_sidecar",
        lambda *args: None,
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: msp_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider


def _install_enterprise_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    user_command: type[Any] | None = None,
) -> types.ModuleType:
    """Install a fake ``keepercommander.commands.enterprise`` with EnterpriseUserCommand."""
    keepercommander_module = types.ModuleType("keepercommander")
    commands_module = types.ModuleType("keepercommander.commands")
    enterprise_module = types.ModuleType("keepercommander.commands.enterprise")
    keepercommander_module.__path__ = []  # type: ignore[attr-defined]
    commands_module.__path__ = []  # type: ignore[attr-defined]
    keepercommander_module.commands = commands_module  # type: ignore[attr-defined]
    commands_module.enterprise = enterprise_module  # type: ignore[attr-defined]

    if user_command is not None:
        enterprise_module.EnterpriseUserCommand = user_command  # type: ignore[attr-defined]

    api_module = types.ModuleType("keepercommander.api")
    api_module.execute_batch = None  # type: ignore[attr-defined]
    api_module.query_enterprise = lambda _p: None  # type: ignore[attr-defined]
    keepercommander_module.api = api_module  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", enterprise_module)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_module)
    return enterprise_module


def _create_change(after: dict[str, Any]) -> Change:
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref=after.get("uid_ref") or after.get("email"),
        resource_type="enterprise_user",
        title=after.get("email", ""),
        keeper_uid="",
        before=None,
        after=after,
    )


def _update_change(before: dict[str, Any], after: dict[str, Any]) -> Change:
    return Change(
        kind=ChangeKind.UPDATE,
        uid_ref=after.get("uid_ref") or before.get("uid_ref") or after.get("email"),
        resource_type="enterprise_user",
        title=after.get("email", ""),
        keeper_uid=before.get("uid_ref", ""),
        before=before,
        after=after,
    )


# ------------------------------------------------------------------
# Block 2 - enterprise_user CREATE wire
# ------------------------------------------------------------------


def test_create_user_invite_calls_enterprise_user_command_with_add_invite_email(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    msp_params = object()
    provider = _provider(monkeypatch, msp_params)

    captured: list[tuple[object, dict[str, Any]]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append((params, dict(kwargs)))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    change = _create_change({"uid_ref": "u1", "email": "alice@example.com"})

    outcomes = provider.apply_enterprise_plan(_plan(change), manifest=None, dry_run=False)

    assert [o.action for o in outcomes] == ["create"]
    assert captured and captured[0][0] is msp_params
    kwargs = captured[0][1]
    assert kwargs.get("add") is True
    assert kwargs.get("invite") is True
    assert kwargs.get("email") == ["alice@example.com"]
    assert kwargs.get("force") is True
    # No display_name / node / jobtitle were declared, so Commander shouldn't see them.
    assert "displayname" not in kwargs
    assert "node" not in kwargs
    assert "jobtitle" not in kwargs


def test_create_user_with_display_name_passes_displayname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch, object())
    change = _create_change({"uid_ref": "u1", "email": "alice@example.com", "name": "Alice Admin"})

    provider.apply_enterprise_plan(_plan(change), manifest=None, dry_run=False)

    assert captured and captured[0].get("displayname") == "Alice Admin"


def test_create_user_with_node_uid_ref_passes_node(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: types.SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )
    provider = _provider(
        monkeypatch,
        types.SimpleNamespace(
            enterprise={
                "nodes": [{"node_id": 401, "data": {"displayname": "Engineering"}}],
                "users": [],
            }
        ),
    )
    node_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="engineering",
        resource_type="enterprise_node",
        title="Engineering",
        keeper_uid="401",
    )
    change = _create_change(
        {
            "uid_ref": "u1",
            "email": "alice@example.com",
            "node_uid_ref": "keeper-enterprise:nodes:engineering",
        }
    )

    provider.apply_enterprise_plan(_plan(node_noop, change), manifest=None, dry_run=False)

    assert captured and captured[0].get("node") == "401"


def test_create_user_with_job_title_passes_jobtitle(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch, object())
    change = _create_change(
        {
            "uid_ref": "u1",
            "email": "alice@example.com",
            "job_title": "MSP Admin",
        }
    )

    provider.apply_enterprise_plan(_plan(change), manifest=None, dry_run=False)

    assert captured and captured[0].get("jobtitle") == "MSP Admin"


def test_create_user_with_role_or_team_uid_refs_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Commander's invite flow cannot atomically attach roles/teams (see SCIM lines 473-486)."""

    class _NeverCalled:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            raise AssertionError("EnterpriseUserCommand must not run when refs are present")

    _install_enterprise_module(monkeypatch, user_command=_NeverCalled)
    provider = _provider(monkeypatch, object())
    change = _create_change(
        {
            "uid_ref": "u1",
            "email": "alice@example.com",
            "role_uid_refs": ["keeper-enterprise:roles:admin"],
        }
    )

    with pytest.raises(CapabilityError) as excinfo:
        provider.apply_enterprise_plan(_plan(change), manifest=None, dry_run=False)
    assert "role" in str(excinfo.value).lower() or "team" in str(excinfo.value).lower()

    change_team = _create_change(
        {
            "uid_ref": "u2",
            "email": "bob@example.com",
            "team_uid_refs": ["keeper-enterprise:teams:eng"],
        }
    )
    with pytest.raises(CapabilityError):
        provider.apply_enterprise_plan(_plan(change_team), manifest=None, dry_run=False)


def test_create_user_dry_run_does_not_invoke_command(monkeypatch: pytest.MonkeyPatch) -> None:
    class _NeverCalled:
        def execute(self, *_a: Any, **_kw: Any) -> None:
            raise AssertionError("EnterpriseUserCommand must not run in dry_run")

    _install_enterprise_module(monkeypatch, user_command=_NeverCalled)
    provider = _provider(monkeypatch, object())
    change = _create_change({"uid_ref": "u1", "email": "alice@example.com"})

    outcomes = provider.apply_enterprise_plan(_plan(change), manifest=None, dry_run=True)

    assert [o.action for o in outcomes] == ["create"]
    assert outcomes[0].details.get("dry_run") is True
    assert outcomes[0].details.get("email") == "alice@example.com"


# ------------------------------------------------------------------
# Block 3 - enterprise_user UPDATE wire
# ------------------------------------------------------------------


def test_update_user_adds_roles_from_diff(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []
    params = _with_user_sidecar(
        types.SimpleNamespace(
            enterprise={
                "users": [{"enterprise_user_id": 1001, "username": "alice@example.com"}],
                "roles": [
                    {"role_id": 2001, "data": {"displayname": "Base"}},
                    {"role_id": 2002, "data": {"displayname": "MSP Admin"}},
                ],
                "role_users": [{"enterprise_user_id": 1001, "role_id": 2001}],
                "managed_nodes": [],
            }
        )
    )

    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            captured.append(dict(kwargs))
            for rid in kwargs.get("add_role") or []:
                p.enterprise["role_users"].append({"enterprise_user_id": 1001, "role_id": int(rid)})

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: types.SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )
    provider = _provider(monkeypatch, params)
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="msp-admin",
        resource_type="enterprise_role",
        title="MSP Admin",
        keeper_uid="2002",
        before={},
        after={"uid_ref": "msp-admin", "name": "MSP Admin"},
    )
    change = _update_change(
        before={
            "uid_ref": "1001",
            "email": "alice@example.com",
            "role_uid_refs": ["keeper-enterprise:roles:base"],
        },
        after={
            "uid_ref": "1001",
            "email": "alice@example.com",
            "role_uid_refs": [
                "keeper-enterprise:roles:base",
                "keeper-enterprise:roles:msp-admin",
            ],
        },
    )

    outcomes = provider.apply_enterprise_plan(
        _plan(role_noop, change), manifest=None, dry_run=False
    )

    assert [o.action for o in outcomes if o.uid_ref == "1001"] == ["update"]
    assert captured
    kwargs = captured[0]
    assert kwargs.get("email") == ["alice@example.com"]
    assert kwargs.get("add_role") == ["2002"]
    assert "remove_role" not in kwargs


def test_update_user_removes_roles_from_diff(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []
    params = _with_user_sidecar(
        types.SimpleNamespace(
            enterprise={
                "users": [{"enterprise_user_id": 1001, "username": "alice@example.com"}],
                "roles": [
                    {"role_id": 2001, "data": {"displayname": "Base"}},
                    {"role_id": 2002, "data": {"displayname": "MSP Admin"}},
                ],
                "role_users": [
                    {"enterprise_user_id": 1001, "role_id": 2001},
                    {"enterprise_user_id": 1001, "role_id": 2002},
                ],
                "managed_nodes": [],
            }
        )
    )

    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            captured.append(dict(kwargs))
            removed = {str(rid) for rid in (kwargs.get("remove_role") or [])}
            p.enterprise["role_users"] = [
                ru
                for ru in p.enterprise["role_users"]
                if not (ru["enterprise_user_id"] == 1001 and str(ru["role_id"]) in removed)
            ]

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: types.SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )
    provider = _provider(monkeypatch, params)
    role_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="msp-admin",
        resource_type="enterprise_role",
        title="MSP Admin",
        keeper_uid="2002",
        before={},
        after={"uid_ref": "msp-admin", "name": "MSP Admin"},
    )
    change = _update_change(
        before={
            "uid_ref": "1001",
            "email": "alice@example.com",
            "role_uid_refs": [
                "keeper-enterprise:roles:base",
                "keeper-enterprise:roles:msp-admin",
            ],
        },
        after={
            "uid_ref": "1001",
            "email": "alice@example.com",
            "role_uid_refs": ["keeper-enterprise:roles:base"],
        },
    )

    provider.apply_enterprise_plan(_plan(role_noop, change), manifest=None, dry_run=False)

    assert captured and captured[0].get("remove_role") == ["2002"]
    assert "add_role" not in captured[0]


def test_update_user_adds_and_removes_teams(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []
    params = _with_user_sidecar(
        types.SimpleNamespace(
            enterprise={
                "users": [{"enterprise_user_id": 1001, "username": "alice@example.com"}],
                "teams": [
                    {"team_uid": "TEAM_ENG", "name": "Eng"},
                    {"team_uid": "TEAM_PLAT", "name": "Platform"},
                    {"team_uid": "TEAM_SEC", "name": "Security"},
                ],
                "team_users": [{"enterprise_user_id": 1001, "team_uid": "TEAM_ENG"}],
            }
        )
    )

    class FakeUserCmd:
        def execute(self, p: Any, **kwargs: Any) -> None:
            captured.append(dict(kwargs))
            for tid in kwargs.get("add_team") or []:
                p.enterprise["team_users"].append({"enterprise_user_id": 1001, "team_uid": tid})
            removed = set(kwargs.get("remove_team") or [])
            p.enterprise["team_users"] = [
                tu
                for tu in p.enterprise["team_users"]
                if not (tu["enterprise_user_id"] == 1001 and tu["team_uid"] in removed)
            ]

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: types.SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )
    provider = _provider(monkeypatch, params)
    team_noops = [
        Change(
            kind=ChangeKind.NOOP,
            uid_ref="eng",
            resource_type="enterprise_team",
            title="Eng",
            keeper_uid="TEAM_ENG",
        ),
        Change(
            kind=ChangeKind.NOOP,
            uid_ref="platform",
            resource_type="enterprise_team",
            title="Platform",
            keeper_uid="TEAM_PLAT",
        ),
        Change(
            kind=ChangeKind.NOOP,
            uid_ref="security",
            resource_type="enterprise_team",
            title="Security",
            keeper_uid="TEAM_SEC",
        ),
    ]
    change = _update_change(
        before={
            "uid_ref": "1001",
            "email": "alice@example.com",
            "team_uid_refs": ["keeper-enterprise:teams:eng"],
        },
        after={
            "uid_ref": "1001",
            "email": "alice@example.com",
            "team_uid_refs": [
                "keeper-enterprise:teams:platform",
                "keeper-enterprise:teams:security",
            ],
        },
    )

    provider.apply_enterprise_plan(_plan(*team_noops, change), manifest=None, dry_run=False)

    assert captured
    kwargs = captured[0]
    assert sorted(kwargs.get("add_team", [])) == ["TEAM_PLAT", "TEAM_SEC"]
    assert kwargs.get("remove_team") == ["TEAM_ENG"]


def test_update_user_lock_unlock_transitions(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(
        monkeypatch,
        _with_user_sidecar(types.SimpleNamespace(enterprise={}), user_id="u1", uid_ref="u1"),
    )

    lock_change = _update_change(
        before={
            "uid_ref": "u1",
            "email": "alice@example.com",
            "lock_status": "unlocked",
        },
        after={
            "uid_ref": "u1",
            "email": "alice@example.com",
            "lock_status": "locked",
        },
    )
    provider.apply_enterprise_plan(_plan(lock_change), manifest=None, dry_run=False)
    assert captured and captured[-1].get("lock") is True
    assert "unlock" not in captured[-1]

    unlock_change = _update_change(
        before={
            "uid_ref": "u1",
            "email": "alice@example.com",
            "lock_status": "locked",
        },
        after={
            "uid_ref": "u1",
            "email": "alice@example.com",
            "lock_status": "unlocked",
        },
    )
    provider.apply_enterprise_plan(_plan(unlock_change), manifest=None, dry_run=False)
    assert captured[-1].get("unlock") is True
    assert "lock" not in captured[-1]


def test_update_user_expire_master_password(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(
        monkeypatch,
        _with_user_sidecar(types.SimpleNamespace(enterprise={}), user_id="u1", uid_ref="u1"),
    )
    change = _update_change(
        before={"uid_ref": "u1", "email": "alice@example.com", "expire_master_password": False},
        after={"uid_ref": "u1", "email": "alice@example.com", "expire_master_password": True},
    )

    provider.apply_enterprise_plan(_plan(change), manifest=None, dry_run=False)

    assert captured and captured[0].get("expire") is True


def test_update_user_disable_2fa(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(
        monkeypatch,
        _with_user_sidecar(types.SimpleNamespace(enterprise={}), user_id="u1", uid_ref="u1"),
    )
    change = _update_change(
        before={"uid_ref": "u1", "email": "alice@example.com", "disable_2fa": False},
        after={"uid_ref": "u1", "email": "alice@example.com", "disable_2fa": True},
    )

    provider.apply_enterprise_plan(_plan(change), manifest=None, dry_run=False)

    assert captured and captured[0].get("disable_2fa") is True


# ------------------------------------------------------------------
# enterprise_alias + users[].aliases wiring
# ------------------------------------------------------------------


def test_enterprise_alias_create_calls_add_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch, object())
    manifest = types.SimpleNamespace(
        users=[
            types.SimpleNamespace(
                uid_ref="u1",
                email="alice@example.com",
            )
        ]
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="alias.alice.alt",
        resource_type="enterprise_alias",
        title="alice.alt@example.com",
        after={
            "uid_ref": "alias.alice.alt",
            "user_uid_ref": "keeper-enterprise:users:u1",
            "email": "alice.alt@example.com",
        },
    )

    outcomes = provider.apply_enterprise_plan(_plan(change), manifest=manifest, dry_run=False)

    assert [o.action for o in outcomes] == ["create"]
    assert captured == [
        {
            "email": ["alice@example.com"],
            "force": True,
            "add_alias": "alice.alt@example.com",
        }
    ]


def test_enterprise_alias_delete_calls_delete_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    provider = _provider(monkeypatch, object())
    manifest = types.SimpleNamespace(
        users=[types.SimpleNamespace(uid_ref="u1", email="alice@example.com")]
    )
    change = Change(
        kind=ChangeKind.DELETE,
        uid_ref="alias.alice.alt",
        resource_type="enterprise_alias",
        title="alice.alt@example.com",
        before={
            "uid_ref": "alias.alice.alt",
            "user_uid_ref": "keeper-enterprise:users:u1",
            "email": "alice.alt@example.com",
        },
    )

    plan = _plan(change)
    plan.allow_delete = True
    outcomes = provider.apply_enterprise_plan(plan, manifest=manifest, dry_run=False)

    assert [o.action for o in outcomes] == ["delete"]
    assert captured == [
        {
            "email": ["alice@example.com"],
            "force": True,
            "delete_alias": "alice.alt@example.com",
        }
    ]


def test_update_user_aliases_calls_add_and_delete_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    class FakeUserCmd:
        def execute(self, params: object, **kwargs: Any) -> None:
            captured.append(dict(kwargs))

    _install_enterprise_module(monkeypatch, user_command=FakeUserCmd)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.enterprise.keeper_api_module",
        lambda: types.SimpleNamespace(execute_batch=None, query_enterprise=lambda _p: None),
    )
    provider = _provider(
        monkeypatch,
        _with_user_sidecar(
            types.SimpleNamespace(
                enterprise={
                    "users": [{"enterprise_user_id": 1001, "username": "alice@example.com"}],
                    "user_aliases": [],
                }
            )
        ),
    )
    change = _update_change(
        before={
            "uid_ref": "1001",
            "email": "alice@example.com",
            "aliases": ["old@example.com"],
        },
        after={
            "uid_ref": "1001",
            "email": "alice@example.com",
            "aliases": ["new@example.com"],
        },
    )

    provider.apply_enterprise_plan(_plan(change), manifest=None, dry_run=False)

    assert {"email": ["alice@example.com"], "force": True} in captured
    assert {
        "email": ["alice@example.com"],
        "force": True,
        "delete_alias": "old@example.com",
    } in captured
    assert {
        "email": ["alice@example.com"],
        "force": True,
        "add_alias": "new@example.com",
    } in captured
