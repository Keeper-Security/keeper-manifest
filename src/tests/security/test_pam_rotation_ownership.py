"""Regression tests for PAM nested rotation settings ownership and plan scope."""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers.vault import VaultHandler

CFG_UID = "A" * 22
RES_UID = "B" * 22
ADMIN_UID = "C" * 22
USER_UID = "D" * 22
OTHER_UID = "E" * 22


def _manifest() -> dict[str, Any]:
    return {
        "schema": "pam-environment.v1",
        "name": "customer-prod",
        "pam_configurations": [
            {"uid_ref": "cfg.local", "title": "Lab Config"},
        ],
        "resources": [
            {
                "uid_ref": "res.db",
                "type": "pamDatabase",
                "title": "db-prod",
                "pam_configuration_uid_ref": "cfg.local",
                "users": [
                    {
                        "uid_ref": "usr.db",
                        "type": "pamUser",
                        "title": "db-user",
                        "rotation_settings": {
                            "rotation": "general",
                            "enabled": "on",
                            "admin_uid_ref": "usr.admin",
                        },
                    },
                    {
                        "uid_ref": "usr.admin",
                        "type": "pamUser",
                        "title": "admin-user",
                    },
                ],
            }
        ],
    }


def _live_records(
    *,
    user_owned: bool | None = True,
    user_marker: dict[str, Any] | None = None,
    res_owned: bool | None = True,
    cfg_owned: bool | None = True,
    admin_owned: bool | None = True,
) -> list[LiveRecord]:
    marker = (
        {"uid_ref": "usr.db", "manifest": "customer-prod"} if user_marker is None else user_marker
    )
    return [
        LiveRecord(
            keeper_uid=CFG_UID,
            title="Lab Config",
            resource_type="pam_configuration",
            marker={"uid_ref": "cfg.local", "manifest": "customer-prod"},
            owned=cfg_owned,
        ),
        LiveRecord(
            keeper_uid=RES_UID,
            title="db-prod",
            resource_type="pamDatabase",
            marker={"uid_ref": "res.db", "manifest": "customer-prod"},
            owned=res_owned,
        ),
        LiveRecord(
            keeper_uid=ADMIN_UID,
            title="admin-user",
            resource_type="pamUser",
            marker={"uid_ref": "usr.admin", "manifest": "customer-prod"},
            owned=admin_owned,
        ),
        LiveRecord(
            keeper_uid=USER_UID,
            title="db-user",
            resource_type="pamUser",
            marker=marker,
            owned=user_owned,
        ),
    ]


def _make_handler(
    *,
    manifest: dict[str, Any],
    owner_uids: set[str],
    commands: list[list[str]],
) -> VaultHandler:
    params = SimpleNamespace(
        root_folder=SimpleNamespace(type="/", uid="", subfolders=["FOLDER"]),
        folder_cache={
            "FOLDER": SimpleNamespace(
                uid="FOLDER", type="user_folder", parent_uid="", subfolders=[]
            )
        },
        shared_folder_cache={},
        subfolder_record_cache={"FOLDER": list(owner_uids)},
        record_cache={uid: {"record_uid": uid} for uid in owner_uids},
        record_owner_cache={uid: SimpleNamespace(owner=True) for uid in owner_uids},
        record_rotation_cache={},
    )

    def _opt_val(argv: list[str], flag: str) -> str | None:
        prefix = f"{flag}="
        for idx, tok in enumerate(argv):
            if tok.startswith(prefix):
                return tok[len(prefix) :]
            if tok == flag and idx + 1 < len(argv):
                return argv[idx + 1]
        return None

    def _run_cmd_with_sync(argv: list[str]) -> str:
        commands.append(list(argv))
        if argv[:3] == ["pam", "rotation", "edit"]:
            r_uid = _opt_val(argv, "--record")
            if r_uid is not None:
                entry: dict[str, Any] = {"record_uid": r_uid}
                cfg_uid = _opt_val(argv, "--config")
                if cfg_uid is not None:
                    entry["configuration_uid"] = cfg_uid
                res_uid = _opt_val(argv, "--resource")
                if res_uid is not None:
                    entry["resource_uid"] = res_uid
                if "--enable" in argv:
                    entry["disabled"] = False
                elif "--disable" in argv:
                    entry["disabled"] = True
                params.record_rotation_cache[r_uid] = entry
        return ""

    def _unavailable(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("unexpected VaultHandler dependency call")

    kwargs: dict[str, Any] = {
        key: _unavailable for key in inspect.signature(VaultHandler).parameters
    }
    kwargs.update(
        get_folder_uid=lambda: "FOLDER",
        get_manifest_source=lambda: manifest,
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        run_cmd=_run_cmd_with_sync,
        rotation_apply_is_enabled=lambda: True,
        is_service_mode=lambda: False,
        utc_timestamp=lambda: "2026-12-25T21:30:00Z",
    )
    return VaultHandler(**kwargs)


def _plan(user_kind: ChangeKind, *, extra_create: bool = False) -> Plan:
    changes = [
        Change(
            kind=user_kind,
            uid_ref="usr.db",
            resource_type="pamUser",
            title="db-user",
            keeper_uid=USER_UID,
        )
    ]
    order = ["usr.db"]
    if extra_create:
        changes.append(
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="res.other",
                resource_type="pamMachine",
                title="other-host",
                keeper_uid=OTHER_UID,
            )
        )
        order.append("res.other")
    return Plan(manifest_name="customer-prod", changes=changes, order=order)


def test_apply_rotation_settings_refuses_unowned_nested_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    commands: list[list[str]] = []
    handler = _make_handler(
        manifest=_manifest(),
        owner_uids={CFG_UID, RES_UID, ADMIN_UID, USER_UID},
        commands=commands,
    )
    with pytest.raises(CapabilityError, match="ownership"):
        handler.apply_rotation_settings(
            _plan(ChangeKind.CREATE),
            _live_records(user_owned=False),
        )
    assert commands == []


def test_apply_rotation_settings_refuses_owned_none_and_foreign_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    commands: list[list[str]] = []
    handler = _make_handler(
        manifest=_manifest(),
        owner_uids={CFG_UID, RES_UID, ADMIN_UID, USER_UID},
        commands=commands,
    )
    with pytest.raises(CapabilityError, match="ownership"):
        handler.apply_rotation_settings(
            _plan(ChangeKind.CREATE),
            _live_records(user_owned=None),
        )
    with pytest.raises(CapabilityError, match="foreign-manifest"):
        handler.apply_rotation_settings(
            _plan(ChangeKind.CREATE),
            _live_records(user_marker={"uid_ref": "usr.db", "manifest": "other-manifest"}),
        )
    assert commands == []


def test_apply_rotation_settings_skips_stale_noop_user_with_unrelated_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    commands: list[list[str]] = []
    handler = _make_handler(
        manifest=_manifest(),
        owner_uids=set(),
        commands=commands,
    )
    outcomes = handler.apply_rotation_settings(
        _plan(ChangeKind.NOOP, extra_create=True),
        _live_records(user_owned=False),
    )
    assert outcomes == []
    assert commands == []


def test_apply_rotation_settings_refuses_stale_snapshot_when_fresh_owner_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    commands: list[list[str]] = []
    handler = _make_handler(
        manifest=_manifest(),
        owner_uids={CFG_UID, RES_UID, ADMIN_UID},  # USER_UID not owned on fresh sync
        commands=commands,
    )
    with pytest.raises(CapabilityError, match="native ownership is unverified"):
        handler.apply_rotation_settings(
            _plan(ChangeKind.CREATE),
            _live_records(user_owned=True),
        )
    assert commands == []


def test_apply_rotation_settings_refuses_pre_existing_unmarked_create_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    commands: list[list[str]] = []
    handler = _make_handler(
        manifest=_manifest(),
        owner_uids={CFG_UID, RES_UID, ADMIN_UID, USER_UID},
        commands=commands,
    )
    with pytest.raises(CapabilityError, match="pre-existing"):
        handler.apply_rotation_settings(
            _plan(ChangeKind.CREATE),
            _live_records(user_marker={}),
            pre_existing_uids=frozenset({USER_UID}),
        )
    assert commands == []


def test_apply_rotation_settings_refuses_unowned_parent_or_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    commands: list[list[str]] = []
    handler = _make_handler(
        manifest=_manifest(),
        owner_uids={CFG_UID, RES_UID, ADMIN_UID, USER_UID},
        commands=commands,
    )
    with pytest.raises(CapabilityError, match="ownership"):
        handler.apply_rotation_settings(
            _plan(ChangeKind.CREATE),
            _live_records(res_owned=False),
        )
    with pytest.raises(CapabilityError, match="ownership"):
        handler.apply_rotation_settings(
            _plan(ChangeKind.CREATE),
            _live_records(cfg_owned=False),
        )
    assert commands == []


def test_apply_rotation_settings_allows_owned_created_nested_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )

    class _FakeEdge:
        def __init__(self, head_uid: str, content: dict[str, Any]) -> None:
            self.edge_type = SimpleNamespace(name="ACL")
            self.active = True
            self.head_uid = head_uid
            self.content_as_dict = content

    class _FakeTunnelDAG:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            self.linking_dag = SimpleNamespace(
                has_graph=True,
                vertices=[
                    SimpleNamespace(
                        uid=USER_UID,
                        edges=[_FakeEdge(RES_UID, {"belongs_to": True})],
                    ),
                    SimpleNamespace(
                        uid=ADMIN_UID,
                        edges=[_FakeEdge(RES_UID, {"is_admin": True})],
                    ),
                ],
            )

    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.tunnel_get_keeper_tokens",
        lambda: lambda _p: (b"s", b"k", b"t"),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._vault_records.tunnel_dag_class",
        lambda: _FakeTunnelDAG,
    )
    commands: list[list[str]] = []
    handler = _make_handler(
        manifest=_manifest(),
        owner_uids={CFG_UID, RES_UID, ADMIN_UID, USER_UID},
        commands=commands,
    )
    outcomes = handler.apply_rotation_settings(
        _plan(ChangeKind.CREATE),
        _live_records(user_owned=True),
        created_uids_by_ref={"usr.db": USER_UID},
    )
    assert len(outcomes) == 1
    assert outcomes[0].keeper_uid == USER_UID
    assert outcomes[0].action == "rotation"
    assert len(commands) == 1
    assert commands[0][:4] == ["pam", "rotation", "edit", f"--record={USER_UID}"]
