"""keeper-scim.v1 structural apply (nodes/roles/teams/users) Commander wiring tests."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="scim-struct-test",
        changes=list(changes),
        order=[c.uid_ref or "" for c in changes],
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = types.SimpleNamespace(
        enterprise=None,
        record_cache={},
        record_owner_cache={},
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider


def _install_fake_enterprise_commands(
    monkeypatch: pytest.MonkeyPatch,
    *,
    node_calls: list[dict[str, Any]],
    team_calls: list[dict[str, Any]],
    role_calls: list[dict[str, Any]],
    user_calls: list[dict[str, Any]],
) -> None:
    """Registers stub Commander enterprise command classes (only those under test import paths)."""

    def _stub(name: str, sink: list[dict[str, Any]]) -> type[Any]:
        class _Cmd:
            def execute(self, _params: object, **kwargs: Any) -> None:
                sink.append(dict(kwargs))
                ent_state = getattr(_params, "enterprise", None)
                if not isinstance(ent_state, dict) or not kwargs.get("add"):
                    return
                idx = len(sink)
                if name == "EnterpriseNodeCommand":
                    parent_val = kwargs.get("parent") or 100
                    ent_state.setdefault("nodes", []).append(
                        {
                            "node_id": 1000 + idx,
                            "parent_id": parent_val,
                            "data": {"displayname": kwargs.get("name", "")},
                        }
                    )
                elif name == "EnterpriseRoleCommand":
                    parent_val = kwargs.get("node") or 100
                    roles_arg = kwargs.get("role") or []
                    role_name = roles_arg[0] if roles_arg else ""
                    ent_state.setdefault("roles", []).append(
                        {
                            "role_id": 2000 + idx,
                            "node_id": parent_val,
                            "data": {"displayname": role_name},
                        }
                    )
                elif name == "EnterpriseTeamCommand":
                    parent_val = kwargs.get("node") or 100
                    teams_arg = kwargs.get("team") or []
                    team_name = teams_arg[0] if teams_arg else ""
                    ent_state.setdefault("teams", []).append(
                        {
                            "team_uid": f"TEAM-{3000 + idx}",
                            "node_id": parent_val,
                            "name": team_name,
                        }
                    )
                elif name == "EnterpriseUserCommand":
                    parent_val = kwargs.get("node") or 100
                    emails_arg = kwargs.get("email") or []
                    email_val = emails_arg[0] if emails_arg else ""
                    ent_state.setdefault("users", []).append(
                        {
                            "enterprise_user_id": 4000 + idx,
                            "node_id": parent_val,
                            "username": email_val,
                        }
                    )

        _Cmd.__name__ = name
        return _Cmd

    ent = types.ModuleType("keepercommander.commands.enterprise")
    ent.EnterpriseNodeCommand = _stub("EnterpriseNodeCommand", node_calls)
    ent.EnterpriseTeamCommand = _stub("EnterpriseTeamCommand", team_calls)
    ent.EnterpriseRoleCommand = _stub("EnterpriseRoleCommand", role_calls)
    ent.EnterpriseUserCommand = _stub("EnterpriseUserCommand", user_calls)

    cmds_pkg = types.ModuleType("keepercommander.commands")
    setattr(cmds_pkg, "__path__", [])
    cmds_pkg.enterprise = ent  # type: ignore[attr-defined]

    from keepercommander.params import RecordOwner as _RecordOwner

    root = sys.modules.get("keepercommander")
    if root is None:
        root = types.ModuleType("keepercommander")
        setattr(root, "__path__", [])
        monkeypatch.setitem(sys.modules, "keepercommander", root)
    # Use monkeypatch.setattr so teardown restores original values on the
    # real keepercommander package (if it was already loaded by an earlier test).
    monkeypatch.setattr(root, "commands", cmds_pkg, raising=False)

    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", ent)

    api_mod = types.ModuleType("keepercommander.api")
    enterprise_store: dict[str, Any] = {
        "nodes": [{"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}}],
        "roles": [],
        "teams": [],
        "users": [],
        "scims": [{"scim_id": 777, "node_id": 99, "status": "ACTIVE"}],
        "enterprise_name": "TestOrg",
    }

    def _fake_query_enterprise(params: object) -> None:
        if isinstance(getattr(params, "enterprise", None), dict):
            for key in ("nodes", "roles", "teams", "users"):
                enterprise_store[key] = list(params.enterprise.get(key, []))
        setattr(params, "enterprise", enterprise_store)

    api_mod.query_enterprise = _fake_query_enterprise
    vault_store: dict[str, dict[str, Any]] = {}
    sidecar_counter = [0]

    def _fake_sync_down(params: Any) -> None:
        if hasattr(params, "record_cache") and isinstance(params.record_cache, dict):
            params.record_cache.clear()
            params.record_cache.update({k: dict(v) for k, v in vault_store.items()})

    api_mod.sync_down = _fake_sync_down

    import json as _json

    class _FakeTypedRecord:
        def __init__(self) -> None:
            self.record_uid = ""
            self.type_name = ""
            self.title = ""
            self.notes = ""

    class _FakeKeeperRecord:
        @staticmethod
        def load(_params: Any, uid: str) -> Any:
            row = vault_store.get(uid)
            if row is None:
                return None
            data = _json.loads(row["data_unencrypted"])
            rec = _FakeTypedRecord()
            rec.record_uid = uid
            rec.type_name = data.get("type", "")
            rec.title = data.get("title", "")
            rec.notes = data.get("notes", "")
            return rec

    rm_mod = types.ModuleType("keepercommander.record_management")

    def _fake_add_record(params: Any, rec: Any) -> None:
        sidecar_counter[0] += 1
        uid = f"SIDECAR_UID_{sidecar_counter[0]:04d}"
        rec.record_uid = uid
        vault_store[uid] = {
            "data_unencrypted": _json.dumps(
                {"type": rec.type_name, "title": rec.title, "notes": rec.notes}
            )
        }
        params.record_cache[uid] = dict(vault_store[uid])
        params.record_owner_cache[uid] = _RecordOwner(True, "self-account")

    def _fake_update_record(params: Any, rec: Any) -> None:
        uid = rec.record_uid
        vault_store[uid] = {
            "data_unencrypted": _json.dumps(
                {"type": rec.type_name, "title": rec.title, "notes": rec.notes}
            )
        }
        params.record_cache[uid] = dict(vault_store[uid])

    rm_mod.add_record_to_folder = _fake_add_record
    rm_mod.update_record = _fake_update_record

    vault_mod = types.ModuleType("keepercommander.vault")
    vault_mod.TypedRecord = _FakeTypedRecord
    vault_mod.KeeperRecord = _FakeKeeperRecord

    monkeypatch.setattr(root, "api", api_mod, raising=False)
    monkeypatch.setattr(root, "record_management", rm_mod, raising=False)
    monkeypatch.setattr(root, "vault", vault_mod, raising=False)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.record_management", rm_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.vault", vault_mod)


def _install_scim_push_command(monkeypatch: pytest.MonkeyPatch, sink: list[dict[str, Any]]) -> None:
    class _Push:
        def execute(self, _params: object, **kwargs: Any) -> None:
            sink.append(dict(kwargs))

    scim_mod = types.ModuleType("keepercommander.commands.scim")
    scim_mod.ScimPushCommand = _Push

    root = sys.modules.get("keepercommander")
    if root is None:
        root = types.ModuleType("keepercommander")
        setattr(root, "__path__", [])
        monkeypatch.setitem(sys.modules, "keepercommander", root)

    cmds_pkg = sys.modules.get("keepercommander.commands")
    if cmds_pkg is None:
        cmds_pkg = types.ModuleType("keepercommander.commands")
        setattr(cmds_pkg, "__path__", [])
        monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds_pkg)
        monkeypatch.setattr(root, "commands", cmds_pkg, raising=False)

    setattr(cmds_pkg, "scim", scim_mod)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.scim", scim_mod)


def test_scim_apply_nodes_skips_when_no_node_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="t1",
            resource_type="scim_team",
            title="solo",
            before={},
            after={"name": "solo"},
            manifest_name="m",
        ),
    )
    provider.apply_scim_plan(plan, dry_run=False)
    assert node_calls == []
    assert len(team_calls) == 1


def test_scim_apply_two_nodes_calls_enterprise_node_command_twice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="n1",
            resource_type="scim_node",
            title="east",
            before={},
            after={"name": "east", "parent_uid_ref": "root-node"},
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="n2",
            resource_type="scim_node",
            title="west",
            before={},
            after={"name": "west"},
            manifest_name="m",
        ),
    )
    outs = provider.apply_scim_plan(plan, dry_run=False)
    assert len(node_calls) == 2
    assert node_calls[0]["node"] == ["east"]
    assert node_calls[0]["parent"] == "root-node"
    assert node_calls[1]["node"] == ["west"]
    assert {o.details.get("commander") for o in outs} == {"enterprise-node"}


def test_scim_apply_roles_skips_when_no_role_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="u1",
            resource_type="scim_user",
            title="a@acme.com",
            before={},
            after={"email": "a@acme.com"},
            manifest_name="m",
        ),
    )
    provider.apply_scim_plan(plan, dry_run=False)
    assert role_calls == []
    assert len(user_calls) == 1


def test_scim_apply_two_roles_calls_enterprise_role_command_twice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="r1",
            resource_type="scim_role",
            title="Admins",
            before={},
            after={"name": "Admins", "node_uid_ref": "east"},
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="r2",
            resource_type="scim_role",
            title="Operators",
            before={},
            after={"name": "Operators"},
            manifest_name="m",
        ),
    )
    outs = provider.apply_scim_plan(plan, dry_run=False)
    assert len(role_calls) == 2
    assert role_calls[0]["role"] == ["Admins"]
    assert role_calls[0]["node"] == "east"
    assert role_calls[1]["role"] == ["Operators"]
    assert {o.details.get("commander") for o in outs} == {"enterprise-role"}


def test_scim_apply_teams_skips_when_no_team_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="n-only",
            resource_type="scim_node",
            title="solo-node",
            before={},
            after={"name": "solo-node"},
            manifest_name="m",
        ),
    )
    provider.apply_scim_plan(plan, dry_run=False)
    assert team_calls == []
    assert len(node_calls) == 1


def test_scim_apply_two_teams_calls_enterprise_team_command_twice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="t1",
            resource_type="scim_team",
            title="Red",
            before={},
            after={"name": "Red", "restrict_edit": True},
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="t2",
            resource_type="scim_team",
            title="Blue",
            before={},
            after={"name": "Blue"},
            manifest_name="m",
        ),
    )
    outs = provider.apply_scim_plan(plan, dry_run=False)
    assert len(team_calls) == 2
    assert team_calls[0]["team"] == ["Red"]
    assert team_calls[1]["team"] == ["Blue"]
    assert {o.details.get("commander") for o in outs} == {"enterprise-team"}


def test_scim_apply_users_skips_when_no_user_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="r1",
            resource_type="scim_role",
            title="OnlyRole",
            before={},
            after={"name": "OnlyRole"},
            manifest_name="m",
        ),
    )
    provider.apply_scim_plan(plan, dry_run=False)
    assert user_calls == []
    assert len(role_calls) == 1


def test_scim_apply_two_users_calls_enterprise_user_command_twice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="u1",
            resource_type="scim_user",
            title="alice@acme.com",
            before={},
            after={
                "email": "alice@acme.com",
                "display_name": "Alice Example",
                "node_uid_ref": "east",
            },
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="u2",
            resource_type="scim_user",
            title="bob@acme.com",
            before={},
            after={"email": "bob@acme.com"},
            manifest_name="m",
        ),
    )
    outs = provider.apply_scim_plan(plan, dry_run=False)
    assert len(user_calls) == 2
    assert user_calls[0]["email"] == ["alice@acme.com"]
    assert user_calls[0]["displayname"] == "Alice Example"
    assert user_calls[0]["node"] == "east"
    assert user_calls[1]["email"] == ["bob@acme.com"]
    assert {o.details.get("commander") for o in outs} == {"enterprise-user"}


def test_scim_apply_mixed_structural_and_record_push_calls_both_surfaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    push_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )
    _install_scim_push_command(monkeypatch, push_calls)

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="n1",
            resource_type="scim_node",
            title="edge",
            before={},
            after={"name": "edge"},
            manifest_name="m",
        ),
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="push1",
            resource_type="scim_push",
            title="push",
            keeper_uid="777",
            before={},
            after={"node_id": "99", "source": "record", "push_type": "all"},
            manifest_name="m",
        ),
    )
    provider.apply_scim_plan(plan, dry_run=False)
    assert len(node_calls) == 1
    assert len(push_calls) == 1
    assert push_calls[0]["target"] == "777"


def test_scim_apply_node_maps_node_root_parent_sentinel(monkeypatch: pytest.MonkeyPatch) -> None:
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="n-root-sentinel",
            resource_type="scim_node",
            title="child",
            before={},
            after={"name": "child", "parent_uid_ref": "node.root"},
            manifest_name="m",
        ),
    )
    provider.apply_scim_plan(plan, dry_run=False)
    assert len(node_calls) == 1
    assert "parent" not in node_calls[0]


def test_scim_node_apply_calls_query_enterprise_before_enterprise_node_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Commander EnterpriseNodeCommand assumes params.enterprise; avoid NoneType 'in' ops."""
    call_order: list[str] = []
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []

    def _stub(name: str, sink: list[dict[str, Any]]) -> type[Any]:
        class _Cmd:
            def execute(self, _params: object, **kwargs: Any) -> None:
                call_order.append("enterprise_node_execute")
                sink.append(dict(kwargs))
                if name == "EnterpriseNodeCommand" and kwargs.get("add"):
                    ent_state = getattr(_params, "enterprise", None)
                    if isinstance(ent_state, dict):
                        ent_state.setdefault("nodes", []).append(
                            {
                                "node_id": 5001,
                                "parent_id": 100,
                                "data": {"displayname": kwargs.get("name", "")},
                            }
                        )

        _Cmd.__name__ = name
        return _Cmd

    ent = types.ModuleType("keepercommander.commands.enterprise")
    ent.EnterpriseNodeCommand = _stub("EnterpriseNodeCommand", node_calls)
    ent.EnterpriseTeamCommand = _stub("EnterpriseTeamCommand", team_calls)
    ent.EnterpriseRoleCommand = _stub("EnterpriseRoleCommand", role_calls)
    ent.EnterpriseUserCommand = _stub("EnterpriseUserCommand", user_calls)

    cmds_pkg = types.ModuleType("keepercommander.commands")
    setattr(cmds_pkg, "__path__", [])
    cmds_pkg.enterprise = ent  # type: ignore[attr-defined]

    from keepercommander.params import RecordOwner as _RecordOwner

    root = sys.modules.get("keepercommander")
    if root is None:
        root = types.ModuleType("keepercommander")
        setattr(root, "__path__", [])
        monkeypatch.setitem(sys.modules, "keepercommander", root)
    else:
        monkeypatch.setattr(root, "__path__", [], raising=False)
    monkeypatch.setattr(root, "commands", cmds_pkg, raising=False)

    api_mod = types.ModuleType("keepercommander.api")
    ent_store: dict[str, Any] = {
        "nodes": [{"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}}],
        "enterprise_name": "TestOrg",
    }

    def _qe(_params: object) -> None:
        call_order.append("query_enterprise")
        if isinstance(getattr(_params, "enterprise", None), dict):
            ent_store["nodes"] = list(_params.enterprise.get("nodes", []))
        setattr(_params, "enterprise", ent_store)

    api_mod.query_enterprise = _qe
    import json as _json

    vault_store: dict[str, dict[str, Any]] = {}

    def _qe_sync(params: Any) -> None:
        if hasattr(params, "record_cache") and isinstance(params.record_cache, dict):
            params.record_cache.clear()
            params.record_cache.update({k: dict(v) for k, v in vault_store.items()})

    api_mod.sync_down = _qe_sync

    class _FakeTypedRec:
        def __init__(self) -> None:
            self.record_uid = ""
            self.type_name = ""
            self.title = ""
            self.notes = ""

    class _FakeKeeperRec:
        @staticmethod
        def load(_params: Any, uid: str) -> Any:
            row = vault_store.get(uid)
            if row is None:
                return None
            data = _json.loads(row["data_unencrypted"])
            rec = _FakeTypedRec()
            rec.record_uid = uid
            rec.type_name = data.get("type", "")
            rec.title = data.get("title", "")
            rec.notes = data.get("notes", "")
            return rec

    rm_mod = types.ModuleType("keepercommander.record_management")

    def _qe_add(params: Any, rec: Any) -> None:
        rec.record_uid = "QE_SIDECAR_0001"
        vault_store[rec.record_uid] = {
            "data_unencrypted": _json.dumps(
                {"type": rec.type_name, "title": rec.title, "notes": rec.notes}
            )
        }
        params.record_cache[rec.record_uid] = dict(vault_store[rec.record_uid])
        params.record_owner_cache[rec.record_uid] = _RecordOwner(True, "self-account")

    rm_mod.add_record_to_folder = _qe_add
    rm_mod.update_record = lambda params, rec: None
    vault_mod = types.ModuleType("keepercommander.vault")
    vault_mod.TypedRecord = _FakeTypedRec
    vault_mod.KeeperRecord = _FakeKeeperRec

    monkeypatch.setattr(root, "api", api_mod, raising=False)
    monkeypatch.setattr(root, "record_management", rm_mod, raising=False)
    monkeypatch.setattr(root, "vault", vault_mod, raising=False)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", ent)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.record_management", rm_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.vault", vault_mod)

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="n-qe-order",
            resource_type="scim_node",
            title="edge",
            before={},
            after={"name": "edge"},
            manifest_name="m",
        ),
    )
    outs = provider.apply_scim_plan(plan, dry_run=False)
    assert call_order == ["query_enterprise", "enterprise_node_execute", "query_enterprise"]
    assert len(node_calls) == 1
    assert outs[0].action == "create"
    assert outs[0].keeper_uid == "5001"


def test_c328_scim_diff_all_four_types_noop_and_wrong_parent_conflict() -> None:
    """C328: all four structural SCIM types verify ID + parent (NOOP vs CONFLICT)."""
    from keeper_manifest.core.domains.enterprise.models_scim import ScimManifestV1
    from keeper_manifest.core.domains.enterprise.scim_diff import compute_scim_diff

    manifest = ScimManifestV1.model_validate(
        {
            "schema": "keeper-scim.v1",
            "name": "scim-c328",
            "nodes": [{"uid_ref": "node.edge", "name": "Edge", "parent_uid_ref": "node.root"}],
            "roles": [{"uid_ref": "role.ops", "name": "Ops", "node_uid_ref": "100"}],
            "teams": [{"uid_ref": "team.red", "name": "Red", "node_uid_ref": "100"}],
            "users": [{"uid_ref": "user.a", "email": "a@example.test", "node_uid_ref": "100"}],
        }
    )
    matching = {
        "nodes": [
            {"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}},
            {
                "node_id": 200,
                "parent_id": 100,
                "uid_ref": "node.edge",
                "data": {"displayname": "Edge"},
            },
        ],
        "roles": [
            {
                "role_id": 300,
                "node_id": 100,
                "uid_ref": "role.ops",
                "data": {"displayname": "Ops"},
            }
        ],
        "teams": [
            {
                "team_uid": "TEAM300",
                "node_id": 100,
                "uid_ref": "team.red",
                "name": "Red",
            }
        ],
        "users": [
            {
                "enterprise_user_id": 400,
                "node_id": 100,
                "uid_ref": "user.a",
                "username": "A@Example.Test",
            }
        ],
    }
    noop_changes = compute_scim_diff(manifest, matching)
    assert [(c.resource_type, c.kind, c.keeper_uid) for c in noop_changes] == [
        ("scim_node", ChangeKind.NOOP, "200"),
        ("scim_role", ChangeKind.NOOP, "300"),
        ("scim_team", ChangeKind.NOOP, "TEAM300"),
        ("scim_user", ChangeKind.NOOP, "400"),
    ]

    # Codex 343: matching name + parent WITHOUT uid_ref binding MUST be CONFLICT, not NOOP.
    unbound_same_parent = {
        "nodes": [
            {"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}},
            {"node_id": 200, "parent_id": 100, "data": {"displayname": "Edge"}},
        ],
        "roles": [{"role_id": 300, "node_id": 100, "data": {"displayname": "Ops"}}],
        "teams": [{"team_uid": "TEAM300", "node_id": 100, "name": "Red"}],
        "users": [{"enterprise_user_id": 400, "node_id": 100, "username": "a@example.test"}],
    }
    unbound_changes = compute_scim_diff(manifest, unbound_same_parent)
    assert [(c.resource_type, c.kind) for c in unbound_changes] == [
        ("scim_node", ChangeKind.CONFLICT),
        ("scim_role", ChangeKind.CONFLICT),
        ("scim_team", ChangeKind.CONFLICT),
        ("scim_user", ChangeKind.CONFLICT),
    ]
    assert all("no uid_ref binding" in (c.reason or "") for c in unbound_changes)

    wrong_parent = {
        "nodes": [
            {"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}},
            {"node_id": 150, "parent_id": 100, "data": {"displayname": "Other"}},
            {"node_id": 200, "parent_id": 150, "data": {"displayname": "Edge"}},
        ],
        "roles": [{"role_id": 300, "node_id": 150, "data": {"displayname": "Ops"}}],
        "teams": [{"team_uid": "TEAM300", "node_id": 150, "name": "Red"}],
        "users": [{"enterprise_user_id": 400, "node_id": 150, "username": "a@example.test"}],
    }
    conflict_changes = compute_scim_diff(manifest, wrong_parent)
    assert [(c.resource_type, c.kind) for c in conflict_changes] == [
        ("scim_node", ChangeKind.CONFLICT),
        ("scim_role", ChangeKind.CONFLICT),
        ("scim_team", ChangeKind.CONFLICT),
        ("scim_user", ChangeKind.CONFLICT),
    ]
    assert all("wrong parent" in (c.reason or "") for c in conflict_changes)


def test_codex343_scim_node_name_and_parent_without_uid_ref_is_conflict() -> None:
    """Codex 343 exact regression: preexisting same-name child under root without marker is CONFLICT."""
    from keeper_manifest.core.domains.enterprise.models_scim import ScimManifestV1
    from keeper_manifest.core.domains.enterprise.scim_diff import compute_scim_diff

    manifest = ScimManifestV1.model_validate(
        {
            "schema": "keeper-scim.v1",
            "name": "codex343",
            "nodes": [{"uid_ref": "desired.node", "name": "same", "parent_uid_ref": "node.root"}],
        }
    )
    live = {
        "nodes": [
            {"node_id": 1, "parent_id": 0, "data": {"displayname": "Root"}},
            {"node_id": 2, "parent_id": 1, "data": {"displayname": "same"}},
        ]
    }
    changes = compute_scim_diff(manifest, live)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert "no uid_ref binding" in (changes[0].reason or "")


def test_codex344_cli_plan_wires_scim_structural_readback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Codex 344: real CLI plan path feeds fresh query_enterprise + scim list into compute_scim_diff."""
    import importlib
    import json

    import click

    import keeper_manifest.providers._commander_mixins.enterprise as enterprise_mixin
    from keeper_manifest.providers.mock import MockProvider

    cli_main = importlib.import_module("keeper_manifest.cli.main")

    # Install fake scim list command and fake api.query_enterprise.
    qe_calls = 0
    current_snap: dict[str, Any] = {}

    class FakeScimListCommand:
        def execute(self, _params: object, **_kwargs: Any) -> str:
            return json.dumps([{"scim_id": 123, "node_id": "1", "prefix": "acme-"}])

    scim_mod = types.ModuleType("keepercommander.commands.scim")
    scim_mod.ScimListCommand = FakeScimListCommand  # type: ignore[attr-defined]
    cmds_pkg = types.ModuleType("keepercommander.commands")
    setattr(cmds_pkg, "__path__", [])
    cmds_pkg.scim = scim_mod  # type: ignore[attr-defined]
    api_mod = types.ModuleType("keepercommander.api")

    def _fake_qe(p: object) -> None:
        nonlocal qe_calls
        qe_calls += 1
        setattr(p, "enterprise", current_snap)

    api_mod.query_enterprise = _fake_qe  # type: ignore[attr-defined]
    root = sys.modules.get("keepercommander")
    if root is None:
        root = types.ModuleType("keepercommander")
        setattr(root, "__path__", [])
        monkeypatch.setitem(sys.modules, "keepercommander", root)
    monkeypatch.setattr(root, "commands", cmds_pkg, raising=False)
    monkeypatch.setattr(root, "api", api_mod, raising=False)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.scim", scim_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setattr(enterprise_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)

    provider = _provider(monkeypatch)
    manifest_text = """
schema: keeper-scim.v1
name: scim-codex344
nodes:
  - uid_ref: node.edge
    name: Edge
    parent_uid_ref: node.root
roles:
  - uid_ref: role.ops
    name: Ops
    node_uid_ref: "1"
teams:
  - uid_ref: team.red
    name: Red
    node_uid_ref: "1"
users:
  - uid_ref: user.a
    email: a@example.test
    node_uid_ref: "1"
endpoints:
  - uid_ref: ep.root
    node_id: "1"
    prefix: acme-
"""
    manifest_path = tmp_path / "scim.yaml"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    monkeypatch.setattr(cli_main, "_make_provider", lambda *args, **kwargs: provider)

    def _run_plan() -> Any:
        with click.Context(cli_main.main) as ctx:
            cli_main.dispatch_main(ctx, "commander", None)
            return cli_main._build_plan(ctx, manifest_path, allow_delete=False)

    # 1. Pre-existing wrong-parent objects -> CONFLICT for all 4 structural items; endpoint NOOP.
    current_snap = {
        "nodes": [
            {"node_id": 1, "parent_id": 0, "data": {"displayname": "Root"}},
            {"node_id": 9, "parent_id": 1, "data": {"displayname": "Other"}},
            {"node_id": 2, "parent_id": 9, "data": {"displayname": "Edge"}},
        ],
        "roles": [{"role_id": 3, "node_id": 9, "data": {"displayname": "Ops"}}],
        "teams": [{"team_uid": "T3", "node_id": 9, "name": "Red"}],
        "users": [{"enterprise_user_id": 4, "node_id": 9, "username": "a@example.test"}],
    }
    wrong_plan = _run_plan()
    assert qe_calls == 1
    assert [(c.resource_type, c.kind) for c in wrong_plan.changes] == [
        ("scim_node", ChangeKind.CONFLICT),
        ("scim_role", ChangeKind.CONFLICT),
        ("scim_team", ChangeKind.CONFLICT),
        ("scim_user", ChangeKind.CONFLICT),
        ("scim_push", ChangeKind.NOOP),
    ]

    # 2. Bound uid_ref + matching parent -> NOOP for all 4 structural items (fresh readback).
    current_snap = {
        "nodes": [
            {"node_id": 1, "parent_id": 0, "data": {"displayname": "Root"}},
            {
                "node_id": 2,
                "parent_id": 1,
                "uid_ref": "node.edge",
                "data": {"displayname": "Edge"},
            },
        ],
        "roles": [
            {
                "role_id": 3,
                "node_id": 1,
                "uid_ref": "role.ops",
                "data": {"displayname": "Ops"},
            }
        ],
        "teams": [{"team_uid": "T3", "node_id": 1, "uid_ref": "team.red", "name": "Red"}],
        "users": [
            {
                "enterprise_user_id": 4,
                "node_id": 1,
                "uid_ref": "user.a",
                "username": "a@example.test",
            }
        ],
    }
    noop_plan = _run_plan()
    assert qe_calls == 2
    assert [(c.resource_type, c.kind) for c in noop_plan.changes] == [
        ("scim_node", ChangeKind.NOOP),
        ("scim_role", ChangeKind.NOOP),
        ("scim_team", ChangeKind.NOOP),
        ("scim_user", ChangeKind.NOOP),
        ("scim_push", ChangeKind.NOOP),
    ]

    # 3. discover_scim_endpoints() preserves flat {scim_id: row} contract.
    assert provider.discover_scim_endpoints(object()) == {
        "123": {"scim_id": 123, "node_id": "1", "prefix": "acme-"}
    }

    # 4. MockProvider returns empty structural state by default, and seeded rows when provided.
    mock = MockProvider()
    assert mock._discover_scim_structural_state() == {}
    mock.seed_enterprise_state(
        {"nodes": [{"uid_ref": "node.root", "node_id": 1, "parent_id": 0, "name": "Root"}]}
    )
    seeded = mock._discover_scim_structural_state()
    assert len(seeded["nodes"]) == 1
    assert seeded["nodes"][0]["node_id"] == 1


@pytest.mark.parametrize(
    "resource_type,snapshot_key,existing_row,after",
    [
        (
            "scim_node",
            "nodes",
            {"node_id": 200, "parent_id": 999, "data": {"displayname": "Ghost"}},
            {"name": "Ghost"},
        ),
        (
            "scim_role",
            "roles",
            {"role_id": 300, "node_id": 999, "data": {"displayname": "Ops"}},
            {"name": "Ops", "node_uid_ref": "100"},
        ),
        (
            "scim_team",
            "teams",
            {"team_uid": "TEAM300", "node_id": 999, "name": "Red"},
            {"name": "Red", "node_uid_ref": "100"},
        ),
        (
            "scim_user",
            "users",
            {"enterprise_user_id": 400, "node_id": 999, "username": "a@example.test"},
            {"email": "a@example.test", "node_uid_ref": "100"},
        ),
    ],
)
def test_c328_all_four_scim_create_handlers_fail_closed_on_preexisting_or_noop(
    monkeypatch: pytest.MonkeyPatch,
    resource_type: str,
    snapshot_key: str,
    existing_row: dict[str, Any],
    after: dict[str, Any],
) -> None:
    """C328: all four SCIM create handlers reject preexisting rows and silent skips."""
    calls: list[dict[str, Any]] = []

    class _NoopCmd:
        def execute(self, _params: object, **kwargs: Any) -> None:
            calls.append(dict(kwargs))

    ent = types.ModuleType("keepercommander.commands.enterprise")
    ent.EnterpriseNodeCommand = _NoopCmd
    ent.EnterpriseTeamCommand = _NoopCmd
    ent.EnterpriseRoleCommand = _NoopCmd
    ent.EnterpriseUserCommand = _NoopCmd

    cmds_pkg = types.ModuleType("keepercommander.commands")
    setattr(cmds_pkg, "__path__", [])
    cmds_pkg.enterprise = ent  # type: ignore[attr-defined]

    root = sys.modules.get("keepercommander")
    if root is None:
        root = types.ModuleType("keepercommander")
        setattr(root, "__path__", [])
        monkeypatch.setitem(sys.modules, "keepercommander", root)
    monkeypatch.setattr(root, "commands", cmds_pkg, raising=False)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", cmds_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", ent)

    # 1. Preexisting same-name/email row -> refused BEFORE calling Commander.
    snap: dict[str, Any] = {
        "nodes": [{"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}}],
        "roles": [],
        "teams": [],
        "users": [],
    }
    snap[snapshot_key] = [*snap[snapshot_key], existing_row]
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.query_enterprise = lambda p: setattr(p, "enterprise", snap)
    monkeypatch.setattr(root, "api", api_mod, raising=False)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)

    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="c328-ref",
            resource_type=resource_type,
            title="t",
            before={},
            after=after,
            manifest_name="m",
        ),
    )
    with pytest.raises(CapabilityError, match="already exists before create"):
        provider.apply_scim_plan(plan, dry_run=False)
    assert calls == []

    # 2. Empty before, Commander silently skips (no new row on readback) -> CapabilityError.
    empty_snap: dict[str, Any] = {
        "nodes": [{"node_id": 100, "parent_id": 0, "data": {"displayname": "Root"}}],
        "roles": [],
        "teams": [],
        "users": [],
    }
    api_mod.query_enterprise = lambda p: setattr(p, "enterprise", empty_snap)
    with pytest.raises(CapabilityError, match="did not produce a new live enterprise"):
        provider.apply_scim_plan(plan, dry_run=False)
    assert len(calls) == 1


def test_scim_apply_user_team_membership_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Live apply must fail closed when manifests carry membership lists Commander cannot atomically invite."""
    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )
    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="u1",
            resource_type="scim_user",
            title="who@acme.com",
            before={},
            after={"email": "who@acme.com", "team_uid_refs": ["t1"]},
            manifest_name="m",
        ),
    )
    with pytest.raises(CapabilityError, match="team_uid_refs"):
        provider.apply_scim_plan(plan, dry_run=False)
    assert user_calls == []


def test_c328_create_persist_discover_replan_noop_all_four_types_and_conflicts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex 387 / C328: create -> sidecar -> fresh discover -> replan NOOP for all 4 types."""
    import json as _json

    from keeper_manifest.core.domains.enterprise.models_scim import ScimManifestV1
    from keeper_manifest.core.domains.enterprise.scim_diff import compute_scim_diff

    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )
    provider = _provider(monkeypatch)
    manifest = ScimManifestV1.model_validate(
        {
            "schema": "keeper-scim.v1",
            "name": "scim-struct-test",
            "nodes": [{"uid_ref": "node.edge", "name": "Edge", "parent_uid_ref": "node.root"}],
            "roles": [{"uid_ref": "role.ops", "name": "Ops", "node_uid_ref": "100"}],
            "teams": [{"uid_ref": "team.red", "name": "Red", "node_uid_ref": "100"}],
            "users": [{"uid_ref": "user.a", "email": "a@example.test", "node_uid_ref": "100"}],
        }
    )

    initial_live = provider._discover_scim_structural_state(manifest_name=manifest.name)
    initial_changes = compute_scim_diff(manifest, initial_live, manifest_name=manifest.name)
    assert all(c.kind is ChangeKind.CREATE for c in initial_changes)

    outs = provider.apply_scim_plan(
        Plan(
            manifest_name=manifest.name,
            changes=initial_changes,
            order=[c.uid_ref or "" for c in initial_changes],
        ),
        dry_run=False,
    )
    assert len(outs) == 4
    created_ids = {o.uid_ref: o.keeper_uid for o in outs}
    assert all(bool(uid) for uid in created_ids.values())

    # Fresh discover -> replan MUST return NOOP for all 4 structural types.
    live_after = provider._discover_scim_structural_state(manifest_name=manifest.name)
    replan_changes = compute_scim_diff(manifest, live_after, manifest_name=manifest.name)
    assert [(c.resource_type, c.kind, c.keeper_uid) for c in replan_changes] == [
        ("scim_node", ChangeKind.NOOP, created_ids["node.edge"]),
        ("scim_role", ChangeKind.NOOP, created_ids["role.ops"]),
        ("scim_team", ChangeKind.NOOP, created_ids["team.red"]),
        ("scim_user", ChangeKind.NOOP, created_ids["user.a"]),
    ]

    # Wrong live parent diverging from sidecar binding MUST return CONFLICT.
    params = provider._get_keeper_params()
    orig_node_parent = params.enterprise["nodes"][1]["parent_id"]
    params.enterprise["nodes"][1]["parent_id"] = 999
    moved_live = provider._discover_scim_structural_state(manifest_name=manifest.name)
    moved_changes = compute_scim_diff(manifest, moved_live, manifest_name=manifest.name)
    assert moved_changes[0].kind is ChangeKind.CONFLICT
    params.enterprise["nodes"][1]["parent_id"] = orig_node_parent

    # Mismatched manifest name MUST NOT attach bindings -> CONFLICT.
    wrong_manifest_live = provider._discover_scim_structural_state(manifest_name="other-manifest")
    wrong_manifest_changes = compute_scim_diff(
        manifest, wrong_manifest_live, manifest_name="other-manifest"
    )
    assert all(c.kind is ChangeKind.CONFLICT for c in wrong_manifest_changes)

    # Corrupt sidecar JSON MUST leave rows unbound -> CONFLICT.
    from keeper_manifest.providers._commander.enterprise import _attach_scim_structural_bindings

    sidecar_uid = next(iter(params.record_cache))
    data = _json.loads(params.record_cache[sidecar_uid]["data_unencrypted"])
    data["notes"] = "{not-valid-json"
    params.record_cache[sidecar_uid]["data_unencrypted"] = _json.dumps(data)
    unbound = _attach_scim_structural_bindings(
        {k: [dict(r) for r in params.enterprise[k]] for k in ("nodes", "roles", "teams", "users")},
        params,
        manifest.name,
    )
    corrupt_changes = compute_scim_diff(manifest, unbound, manifest_name=manifest.name)
    assert all(c.kind is ChangeKind.CONFLICT for c in corrupt_changes)


def test_c328_sidecar_save_failure_reports_partial_effect_with_native_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex 387 / C328: sidecar persistence failure must report exact created native ID."""
    from keeper_manifest.providers._commander import enterprise as ent_mod

    node_calls: list[dict[str, Any]] = []
    team_calls: list[dict[str, Any]] = []
    role_calls: list[dict[str, Any]] = []
    user_calls: list[dict[str, Any]] = []
    _install_fake_enterprise_commands(
        monkeypatch,
        node_calls=node_calls,
        team_calls=team_calls,
        role_calls=role_calls,
        user_calls=user_calls,
    )
    monkeypatch.setattr(ent_mod, "_save_enterprise_ownership_index", lambda *_a, **_kw: False)
    provider = _provider(monkeypatch)
    plan = _plan(
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="node.fail",
            resource_type="scim_node",
            title="FailNode",
            before={},
            after={"name": "FailNode", "parent_uid_ref": "node.root"},
            manifest_name="scim-struct-test",
        )
    )
    with pytest.raises(CapabilityError, match=r"partial or uncertain effect.*nodes:1001"):
        provider.apply_scim_plan(plan, dry_run=False)
    assert len(node_calls) == 1
