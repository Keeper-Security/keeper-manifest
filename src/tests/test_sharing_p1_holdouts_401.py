"""Negative holdout tests closing Codex 401 P1 sharing verification predicate gaps."""

from __future__ import annotations

import base64
import datetime
from types import SimpleNamespace
from typing import Any

import pytest
from keepercommander.commands.folder import FolderMakeCommand
from keepercommander.commands.ksm import KSMCommand
from keepercommander.commands.register import ShareFolderCommand
from keepercommander.subfolder import SharedFolderNode, UserFolderNode

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests.sharing_native_fixtures import (
    add_owned_folder,
    install_owner_reader,
    native_params,
)
from tests.test_sharing_native_ownership import ACCOUNT, UID, _case

SF_UID = "c2hhcmVkLWZvbGRlci0wMQ"
APP_UID = "a3NtLWFwcC1kdW1teS0wMQ"
REC_UID = "REC_UID_AAAAAAAAAAAAAA"


def _raw(uid: str) -> bytes:
    return base64.urlsafe_b64decode(uid + "=" * (-len(uid) % 4))


def _basic_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[CommanderCliProvider, list[list[str]]]:
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )
    calls: list[list[str]] = []
    monkeypatch.setattr(
        CommanderCliProvider, "_run_cmd", lambda _s, args: calls.append(list(args)) or ""
    )
    monkeypatch.setattr(CommanderCliProvider, "_ensure_folder_exists", lambda _s, _p: None)
    return CommanderCliProvider(folder_uid="folder-uid"), calls


def test_401_create_shared_folder_refuses_params_none(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _basic_provider(monkeypatch)
    monkeypatch.setattr(
        provider,
        "_get_keeper_params",
        lambda: (_ for _ in ()).throw(CapabilityError(reason="session unavailable")),
    )
    with pytest.raises(CapabilityError, match="authenticated in-process Keeper session"):
        provider._create_shared_folder(path="/NewShared")
    assert calls == []


@pytest.mark.parametrize(
    "mutation",
    ["missing_default", "wrong_default", "preexisting_uid", "wrong_parent"],
)
def test_401_create_shared_folder_rejects_bad_readback(
    monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    from keeper_manifest.providers import _commander_cli_helpers
    from keeper_manifest.providers._commander_handlers import _vault_folders

    provider, calls = _basic_provider(monkeypatch)
    acct_bytes = b"owner-account-uid"
    acct_uid = base64.urlsafe_b64encode(acct_bytes).rstrip(b"=").decode()
    params = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        root_folder=SimpleNamespace(type="/", uid=None, subfolders=[]),
        folder_cache={},
        subfolder_record_cache={},
        shared_folder_cache={},
    )
    if mutation == "preexisting_uid":
        params.folder_cache[SF_UID] = SimpleNamespace(
            uid=SF_UID, name="NewShared", type="shared_folder", parent_uid="", subfolders=[]
        )
        params.root_folder.subfolders.append(SF_UID)
        params.shared_folder_cache[SF_UID] = {
            "shared_folder_uid": SF_UID,
            "default_manage_records": False,
            "default_manage_users": True,
            "default_can_edit": False,
            "default_can_share": False,
        }
    provider._folder_uid = None
    provider._keeper_params = params
    monkeypatch.setattr(
        _vault_folders,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _p: {SF_UID: acct_uid},
    )
    monkeypatch.setattr(
        provider,
        "_resolve_folder_uid_by_path",
        lambda _p, **_kw: SF_UID,
    )

    def _run_mkdir(args: list[str]) -> str:
        calls.append(list(args))
        if mutation != "preexisting_uid":
            params.folder_cache[SF_UID] = SimpleNamespace(
                uid=SF_UID,
                name="NewShared",
                type="shared_folder",
                parent_uid="WRONG_PARENT" if mutation == "wrong_parent" else "",
                subfolders=[],
            )
            params.root_folder.subfolders.append(SF_UID)
            entry: dict[str, Any] = {"shared_folder_uid": SF_UID}
            if mutation != "missing_default":
                entry.update(
                    {
                        "default_manage_records": False,
                        "default_manage_users": False if mutation == "wrong_default" else True,
                        "default_can_edit": False,
                        "default_can_share": False,
                    }
                )
            params.shared_folder_cache[SF_UID] = entry
        return ""

    monkeypatch.setattr(provider, "_run_cmd", _run_mkdir)
    with pytest.raises(CapabilityError, match="readback verification failed"):
        provider._create_shared_folder(path="/NewShared", manage_users=True)
    assert len(calls) == 1


@pytest.mark.parametrize("shared", [False, True])
def test_401_create_native_sharing_folder_rejects_acl_or_color_mismatch(
    monkeypatch: pytest.MonkeyPatch, shared: bool
) -> None:
    handler, params, change, _writes, _sync, raw = _case(monkeypatch, shared=shared)
    change.kind = ChangeKind.CREATE
    change.keeper_uid = None
    change.after = (
        {"path": "New", "default_manage_users": True}
        if shared
        else {"path": "New", "color": "blue"}
    )
    new_uid = "YWJjZGVmZ2hpamtsbW5vcA"

    def _bad_execute(_self: Any, active: Any, **_kw: Any) -> str:
        node = SharedFolderNode() if shared else UserFolderNode()
        node.uid, node.name, node.parent_uid = new_uid, "New", ""
        node.color = "red" if not shared else None
        active.folder_cache[new_uid] = node
        active.root_folder.subfolders.append(new_uid)
        if shared:
            active.shared_folder_cache[new_uid] = {
                "shared_folder_uid": new_uid,
                "default_manage_records": False,
                "default_manage_users": False,  # mismatch vs requested True
                "default_can_edit": False,
                "default_can_share": False,
            }
            raw.return_value.sharedFolders.add(
                sharedFolderUid=b"abcdefghijklmnop", ownerAccountUid=ACCOUNT
            )
        return new_uid

    monkeypatch.setattr(FolderMakeCommand, "execute", _bad_execute)
    with pytest.raises(CapabilityError, match="uncertain"):
        handler._sharing_apply_create_or_update(change)


@pytest.mark.parametrize(
    "case_name,args,after_sf",
    [
        (
            "user_missing_users_list",
            [
                "share-folder",
                "-a",
                "grant",
                "-e",
                "attacker@example.invalid",
                "-p",
                "on",
                "-o",
                "off",
                "SF_UID",
            ],
            {"shared_folder_uid": "SF_UID", "name": "example"},
        ),
        (
            "user_unchanged_flags",
            [
                "share-folder",
                "-a",
                "grant",
                "-e",
                "user@example.com",
                "-p",
                "on",
                "-o",
                "off",
                "SF_UID",
            ],
            {
                "shared_folder_uid": "SF_UID",
                "users": [
                    {"username": "user@example.com", "manage_records": False, "manage_users": False}
                ],
            },
        ),
        (
            "wrong_team_same_name",
            ["share-folder", "-a", "grant", "-e", "TEAM_TARGET", "-p", "on", "-o", "off", "SF_UID"],
            {
                "shared_folder_uid": "SF_UID",
                "teams": [
                    {
                        "team_uid": "TEAM_OTHER",
                        "name": "TEAM_TARGET",
                        "manage_records": True,
                        "manage_users": False,
                    }
                ],
            },
        ),
        (
            "default_user_missing_flags",
            ["share-folder", "-a", "grant", "-e", "*", "-p", "on", "-o", "off", "SF_UID"],
            {"shared_folder_uid": "SF_UID", "users": []},
        ),
        (
            "default_record_wrong_flag",
            ["share-folder", "-a", "grant", "-r", "*", "-d", "off", "-s", "on", "SF_UID"],
            {
                "shared_folder_uid": "SF_UID",
                "default_can_edit": True,
                "default_can_share": True,
            },
        ),
        (
            "record_missing_records_list",
            ["share-folder", "-a", "grant", "-r", "REC_1", "-d", "on", "-s", "off", "SF_UID"],
            {"shared_folder_uid": "SF_UID"},
        ),
    ],
)
def test_401_verify_owned_folder_share_folder_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    case_name: str,
    args: list[str],
    after_sf: dict[str, Any],
) -> None:
    provider, _calls = _basic_provider(monkeypatch)
    provider._folder_uid = "SF_UID"
    params = native_params()
    add_owned_folder(params, "SF_UID", "Customers", shared=True)
    install_owner_reader(monkeypatch)
    provider._get_keeper_params = lambda: params
    provider._with_keeper_session_refresh = lambda fn: fn()

    def _mutate_to(_self: Any, active: Any, **_kw: Any) -> None:
        active.shared_folder_cache["SF_UID"] = dict(after_sf)

    monkeypatch.setattr(ShareFolderCommand, "execute", _mutate_to)
    with pytest.raises(CapabilityError, match="uncertain"):
        provider._sharing_handler()._run_owned_sharing_update(
            "SF_UID", "sharing_shared_folder", args
        )


def test_401_record_grant_and_revoke_fail_closed_on_missing_or_mismatched_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _calls = _basic_provider(monkeypatch)
    provider._folder_uid = "REC_PARENT_UID"
    params = SimpleNamespace(
        record_cache={REC_UID: {"record_uid": REC_UID}},
        record_owner_cache={REC_UID: SimpleNamespace(owner=True)},
        subfolder_record_cache={"REC_PARENT_UID": {REC_UID}},
    )
    provider._keeper_params = params
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )

    responses: list[dict[str, Any]] = [
        # 1. absent editable/shareable booleans (Codex probe #2)
        {"user_permissions": [{"username": "attacker@example.invalid"}]},
        # 2. mismatched editable flag
        {
            "user_permissions": [
                {"username": "attacker@example.invalid", "editable": False, "shareable": True}
            ]
        },
        # 3. missing expiration when requested
        {
            "user_permissions": [
                {"username": "attacker@example.invalid", "editable": True, "shareable": True}
            ]
        },
        # 4. wrong expiration timestamp
        {
            "user_permissions": [
                {
                    "username": "attacker@example.invalid",
                    "editable": True,
                    "shareable": True,
                    "expiration": int(datetime.datetime(2026, 5, 1, 12, 0, 0).timestamp() * 1000)
                    + 60_000,
                }
            ]
        },
        # 5. revoke missing user_permissions list
        {},
    ]
    idx = {"i": 0}

    def _fake_shares(active: Any, uids: list[str]) -> list[Any]:
        for uid in uids:
            active.record_cache[uid]["shares"] = responses[idx["i"]]
        idx["i"] += 1
        return []

    monkeypatch.setattr("keepercommander.api.get_record_shares", _fake_shares)

    for _ in range(2):
        with pytest.raises(CapabilityError, match="readback verification failed"):
            provider._share_record_to_user(
                record_uid=REC_UID,
                user_email="attacker@example.invalid",
                can_edit=True,
                can_share=True,
            )

    for _ in range(2):
        with pytest.raises(CapabilityError, match="readback verification failed"):
            provider._share_record_to_user(
                record_uid=REC_UID,
                user_email="attacker@example.invalid",
                can_edit=True,
                can_share=True,
                expiration_iso="2026-05-01 12:00:00",
            )

    with pytest.raises(CapabilityError, match="readback verification failed"):
        provider._revoke_record_share_from_user(
            record_uid=REC_UID,
            user_email="attacker@example.invalid",
        )


@pytest.mark.parametrize("case", ["already_but_absent", "wrong_app_uid", "wrong_folder_uid"])
def test_401_ksm_share_add_rejects_unverified_app_info(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    from keepercommander import api
    from keepercommander.proto import SyncDown_pb2

    acct_raw = b"owner-account-01"
    folder_raw = _raw(SF_UID)
    app_raw = _raw(APP_UID)
    other_app_raw = b"other-app-uid-01"
    other_folder_raw = b"other-folder-001"

    params = native_params()
    params.account_uid_bytes = acct_raw
    node = SharedFolderNode()
    node.uid, node.name, node.parent_uid = SF_UID, "SF", ""
    params.folder_cache[SF_UID] = node
    params.root_folder.subfolders.append(SF_UID)
    params.shared_folder_cache[SF_UID] = {"shared_folder_uid": SF_UID}
    params.record_cache = {APP_UID: {"record_uid": APP_UID}}
    params.record_owner_cache = {APP_UID: SimpleNamespace(owner=True)}
    snapshot = SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR)
    snapshot.sharedFolders.add(sharedFolderUid=folder_raw, ownerAccountUid=acct_raw)
    monkeypatch.setattr(api, "sync_down", lambda _p: None)
    monkeypatch.setattr(api, "communicate_rest", lambda *_a, **_kw: snapshot)

    if case == "already_but_absent":
        info = [SimpleNamespace(appRecordUid=app_raw, shares=[])]
    elif case == "wrong_app_uid":
        info = [
            SimpleNamespace(
                appRecordUid=other_app_raw, shares=[SimpleNamespace(secretUid=folder_raw)]
            )
        ]
    else:
        info = [
            SimpleNamespace(
                appRecordUid=app_raw, shares=[SimpleNamespace(secretUid=other_folder_raw)]
            )
        ]

    monkeypatch.setattr(KSMCommand, "get_app_info", staticmethod(lambda _p, _a: info))
    provider, _calls = _basic_provider(monkeypatch)
    provider._folder_uid = SF_UID
    provider._keeper_params = params
    monkeypatch.setattr(
        provider,
        "_run_cmd",
        lambda _args: (
            (_ for _ in ()).throw(
                CapabilityError(reason="share failed", context={"stderr": "Already shared"})
            )
            if case == "already_but_absent"
            else ""
        ),
    )
    with pytest.raises(CapabilityError, match="readback verification failed"):
        provider._share_folder_to_ksm_app(folder_uid=SF_UID, app_uid=APP_UID)


def test_401_ksm_share_add_pins_verified_params_across_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import api
    from keepercommander.proto import SyncDown_pb2

    acct_raw = b"owner-account-01"
    folder_raw = _raw(SF_UID)
    app_raw = _raw(APP_UID)

    params_a = native_params()
    params_a.account_uid_bytes = acct_raw
    node = SharedFolderNode()
    node.uid, node.name, node.parent_uid = SF_UID, "SF", ""
    params_a.folder_cache[SF_UID] = node
    params_a.root_folder.subfolders.append(SF_UID)
    params_a.shared_folder_cache[SF_UID] = {"shared_folder_uid": SF_UID}
    params_a.record_cache = {APP_UID: {"record_uid": APP_UID}}
    params_a.record_owner_cache = {APP_UID: SimpleNamespace(owner=True)}
    params_b = native_params()
    params_b.account_uid_bytes = b"foreign-account!"

    seen_get_app_params: list[Any] = []
    calls = {"n": 0}

    def _rotating_params() -> Any:
        calls["n"] += 1
        return params_a if calls["n"] == 1 else params_b

    snapshot = SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR)
    snapshot.sharedFolders.add(sharedFolderUid=folder_raw, ownerAccountUid=acct_raw)
    monkeypatch.setattr(api, "sync_down", lambda _p: None)
    monkeypatch.setattr(api, "communicate_rest", lambda *_a, **_kw: snapshot)

    def _get_app(active: Any, _a: Any) -> list[Any]:
        seen_get_app_params.append(active)
        return [
            SimpleNamespace(
                appRecordUid=app_raw,
                shares=[SimpleNamespace(secretUid=folder_raw, editable=True)],
            )
        ]

    monkeypatch.setattr(KSMCommand, "get_app_info", staticmethod(_get_app))
    provider, _calls = _basic_provider(monkeypatch)
    provider._folder_uid = SF_UID
    provider._get_keeper_params = _rotating_params
    provider._with_keeper_session_refresh = lambda fn: fn()
    provider._share_folder_to_ksm_app(folder_uid=SF_UID, app_uid=APP_UID)
    assert seen_get_app_params == [params_a]
    assert calls["n"] == 1


def test_401_shared_folder_delete_requires_absence_from_shared_folder_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.commands.folder import FolderRemoveCommand

    handler, params, change, _writes, _sync, _raw = _case(monkeypatch, shared=True)
    change.kind = ChangeKind.DELETE
    params.folder_cache[UID].parent_uid = "META"
    params.folder_cache["META"].subfolders.append(UID)
    params.subfolder_record_cache = {UID: set()}
    params.shared_folder_cache[UID]["records"] = []
    monkeypatch.setattr(
        FolderRemoveCommand,
        "execute",
        lambda _self, active, **_kw: active.folder_cache.pop(UID, None),
    )
    with pytest.raises(CapabilityError, match="uncertain"):
        handler._sharing_apply_delete(change)
    handler._sharing_delete_sidecar_route.assert_not_called()
