"""Offline tests for Commander CLI sharing helper argv construction."""

from __future__ import annotations

import json
from typing import Any, cast

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.providers.commander_cli import (
    _SHARING_PAYLOAD_FIELD_LABEL,
    CommanderCliProvider,
)


def _provider(
    monkeypatch: pytest.MonkeyPatch,
    *,
    stdout: str = "",
) -> tuple[CommanderCliProvider, list[list[str]]]:
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )
    calls: list[list[str]] = []

    def recorder(self: CommanderCliProvider, args: list[str]) -> str:
        calls.append(args)
        return stdout

    def ensure_folder(self: CommanderCliProvider, path: str) -> None:
        calls.append(["ensure-folder", path])

    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", recorder)
    monkeypatch.setattr(CommanderCliProvider, "_ensure_folder_exists", ensure_folder)
    monkeypatch.setattr(
        CommanderCliProvider,
        "_resolve_folder_uid_by_path",
        lambda self, path: "UID_CREATED_FOLDER_001",
    )
    return CommanderCliProvider(folder_uid="folder-uid"), calls


def _bind_shared_folder_create_target(
    provider: CommanderCliProvider,
    monkeypatch: pytest.MonkeyPatch,
    *,
    parent_uid: str = "UID_PARENT_001",
    created_uid: str = "UID_CREATED_FOLDER_001",
) -> Any:
    from base64 import urlsafe_b64encode
    from types import SimpleNamespace

    from keeper_manifest.providers import _commander_cli_helpers, _commander_facade
    from keeper_manifest.providers._commander_handlers import _vault_folders

    acct_bytes = b"owner-account-uid"
    acct_uid = urlsafe_b64encode(acct_bytes).rstrip(b"=").decode()
    parent_node = SimpleNamespace(
        uid=parent_uid,
        name="Customers",
        type="user_folder",
        parent_uid="",
        subfolders=[],
    )
    params = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        root_folder=SimpleNamespace(type="/", uid=None, subfolders=[parent_uid]),
        folder_cache={parent_uid: parent_node},
        subfolder_record_cache={},
        shared_folder_cache={},
    )
    provider._folder_uid = parent_uid
    provider._keeper_params = params
    monkeypatch.setattr(
        _vault_folders,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _params: None),
    )
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _params: None),
    )
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _params: {created_uid: acct_uid},
    )
    monkeypatch.setattr(
        CommanderCliProvider,
        "_resolve_folder_uid_by_path",
        lambda self, path, **_kw: parent_uid if path == "/Customers" else created_uid,
    )
    orig_run = provider._run_cmd

    def _run_mkdir(args: list[str]) -> str:
        res = orig_run(args)
        if args[:2] == ["mkdir", "-sf"]:
            node = SimpleNamespace(
                uid=created_uid,
                name="Acme Shared",
                type="shared_folder",
                parent_uid=parent_uid,
                subfolders=[],
            )
            params.folder_cache[created_uid] = node
            parent_node.subfolders.append(created_uid)
            params.shared_folder_cache[created_uid] = {
                "shared_folder_uid": created_uid,
                "default_manage_records": "--manage-records" in args,
                "default_manage_users": "--manage-users" in args,
                "default_can_edit": "--can-edit" in args,
                "default_can_share": "--can-share" in args,
                "users": [],
                "teams": [],
                "records": [],
            }
        return res

    monkeypatch.setattr(provider, "_run_cmd", _run_mkdir)
    return params


def _acl_provider(
    monkeypatch: pytest.MonkeyPatch, *, stdout: str = ""
) -> tuple[CommanderCliProvider, list[list[str]]]:
    from keepercommander.commands.register import ShareFolderCommand

    from tests.sharing_native_fixtures import share_folder_args_from_parsed

    provider, calls = _provider(monkeypatch, stdout=stdout)
    _bind_owned_acl_target(provider, monkeypatch)

    def _apply_share_folder(_command: Any, active: Any, **parsed: Any) -> None:
        calls.append(share_folder_args_from_parsed(parsed))
        action = str(parsed.get("action") or "grant").lower()
        for fuid in parsed.get("folder") or ():
            sf = active.shared_folder_cache.setdefault(
                fuid,
                {
                    "shared_folder_uid": fuid,
                    "users": [],
                    "teams": [],
                    "records": [],
                    "default_manage_records": False,
                    "default_manage_users": False,
                    "default_can_edit": False,
                    "default_can_share": False,
                },
            )
            users = sf.setdefault("users", [])
            teams = sf.setdefault("teams", [])
            recs = sf.setdefault("records", [])
            mr = parsed.get("manage_records")
            mu = parsed.get("manage_users")
            ce = parsed.get("can_edit")
            cs = parsed.get("can_share")
            for u in parsed.get("user") or ():
                if u == "*":
                    if action == "grant":
                        if mr is not None:
                            sf["default_manage_records"] = mr == "on"
                        if mu is not None:
                            sf["default_manage_users"] = mu == "on"
                    else:
                        sf["default_manage_records"] = False
                        sf["default_manage_users"] = False
                elif "@" in u:
                    users[:] = [
                        x for x in users if str(x.get("username") or "").casefold() != u.casefold()
                    ]
                    if action == "grant":
                        users.append(
                            {
                                "username": u,
                                "manage_records": mr == "on",
                                "manage_users": mu == "on",
                            }
                        )
                else:
                    teams[:] = [x for x in teams if str(x.get("team_uid") or "") != u]
                    if action == "grant":
                        teams.append(
                            {
                                "team_uid": u,
                                "name": u,
                                "manage_records": mr == "on",
                                "manage_users": mu == "on",
                            }
                        )
            for r in parsed.get("record") or ():
                if r == "*":
                    if action == "grant":
                        if ce is not None:
                            sf["default_can_edit"] = ce == "on"
                        if cs is not None:
                            sf["default_can_share"] = cs == "on"
                    else:
                        sf["default_can_edit"] = False
                        sf["default_can_share"] = False
                else:
                    recs[:] = [x for x in recs if str(x.get("record_uid") or "") != r]
                    if action == "grant":
                        recs.append(
                            {
                                "record_uid": r,
                                "can_edit": ce == "on",
                                "can_share": cs == "on",
                            }
                        )

    monkeypatch.setattr(ShareFolderCommand, "execute", _apply_share_folder)
    return provider, calls


def test_create_user_folder_uses_mkdir_user_folder_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _provider(monkeypatch)
    provider._folder_uid = ""

    provider._create_user_folder(path="/Customers/Acme")

    assert calls == [["ensure-folder", "/Customers"], ["mkdir", "-uf", "/Customers/Acme"]]


def test_create_user_folder_includes_color(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _provider(monkeypatch)
    provider._folder_uid = ""

    provider._create_user_folder(path="/Customers/Acme", parent_uid="ignored", color="green")

    assert calls == [
        ["ensure-folder", "/Customers"],
        ["mkdir", "-uf", "/Customers/Acme", "--color", "green"],
    ]


def test_create_user_folder_allows_root_level_path(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _provider(monkeypatch)
    provider._folder_uid = ""

    provider._create_user_folder(path="/Customers")

    assert calls == [["mkdir", "-uf", "/Customers"]]


def test_create_shared_folder_defaults_to_all_default_permissions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _provider(monkeypatch)
    _bind_shared_folder_create_target(provider, monkeypatch)

    provider._create_shared_folder(path="/Customers/Acme Shared")

    assert calls == [
        ["ensure-folder", "/Customers"],
        [
            "mkdir",
            "-sf",
            "/Customers/Acme Shared",
        ],
    ]


def test_create_shared_folder_omits_false_permission_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _provider(monkeypatch)
    _bind_shared_folder_create_target(provider, monkeypatch)

    provider._create_shared_folder(
        path="/Customers/Acme Shared",
        manage_records=False,
        manage_users=True,
        can_edit=False,
        can_share=True,
    )

    assert calls == [
        ["ensure-folder", "/Customers"],
        ["mkdir", "-sf", "--manage-users", "--can-share", "/Customers/Acme Shared"],
    ]


def test_folder_parent_path_handles_absolute_relative_and_escaped_slashes() -> None:
    assert CommanderCliProvider._folder_parent_path("/Customers/Acme/Login") == "/Customers/Acme"
    assert CommanderCliProvider._folder_parent_path("Customers/Acme") == "Customers"
    assert CommanderCliProvider._folder_parent_path("/Customers") is None
    assert CommanderCliProvider._folder_parent_path("Customer//Name/Acme") == "Customer//Name"


def test_move_folder_uses_selector_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _provider(monkeypatch)

    provider._move_folder(source="/Customers/Acme", destination="/Customers/Archive")
    provider._move_folder(
        source="/Customers/Acme Shared",
        destination="/Customers/Archive",
        is_shared=True,
    )

    assert calls == [
        ["mv", "--user-folder", "--", "/Customers/Acme", "/Customers/Archive"],
        ["mv", "--shared-folder", "--", "/Customers/Acme Shared", "/Customers/Archive"],
    ]


def test_delete_folder_uses_forced_rmdir(monkeypatch: pytest.MonkeyPatch) -> None:
    from base64 import urlsafe_b64encode
    from types import SimpleNamespace

    from keeper_manifest.providers import _commander_cli_helpers

    acct_bytes = b"owner-account-uid"
    acct_uid = urlsafe_b64encode(acct_bytes).rstrip(b"=").decode()
    provider, calls = _provider(monkeypatch)
    provider._folder_uid = "FOLDER_UID"
    provider._keeper_params = SimpleNamespace(
        account_uid_bytes=acct_bytes,
        root_folder=SimpleNamespace(type="/", uid=None, subfolders=["FOLDER_UID"]),
        folder_cache={
            "FOLDER_UID": SimpleNamespace(
                uid="FOLDER_UID",
                type="shared_folder",
                parent_uid=None,
                subfolders=[],
            )
        },
        subfolder_record_cache={"FOLDER_UID": set()},
        shared_folder_cache={"FOLDER_UID": {"shared_folder_uid": "FOLDER_UID", "records": []}},
    )
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _params: {"FOLDER_UID": acct_uid},
    )
    from keeper_manifest.providers import _commander_facade
    from keeper_manifest.providers._commander_handlers import _vault_folders

    monkeypatch.setattr(
        _vault_folders,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _params: None),
    )
    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _params: None),
    )

    def _run_rmdir(args: list[str]) -> str:
        calls.append(args)
        provider._keeper_params.folder_cache.pop(args[-1], None)
        provider._keeper_params.shared_folder_cache.pop(args[-1], None)
        return ""

    monkeypatch.setattr(provider, "_run_cmd", _run_rmdir)

    provider._delete_folder(path_or_uid="FOLDER_UID")

    assert calls == [["rmdir", "-f", "FOLDER_UID"]]


def _bind_owned_record_target(
    provider: CommanderCliProvider, monkeypatch: pytest.MonkeyPatch, record_uid: str
) -> None:
    from types import SimpleNamespace

    perms_by_uid: dict[str, list[dict[str, Any]]] = {record_uid: []}

    def _run_with_share_state(args: list[str]) -> str:
        orig_calls.append(args)
        if args and args[0] == "share-record":
            action = args[args.index("-a") + 1] if "-a" in args else ""
            email = args[args.index("-e") + 1] if "-e" in args else ""
            if action == "grant":
                entry: dict[str, Any] = {
                    "username": email,
                    "editable": "-w" in args,
                    "shareable": "-s" in args,
                    "owner": False,
                }
                if "--expire-at" in args:
                    import datetime as _dt

                    raw_exp = args[args.index("--expire-at") + 1]
                    iso_norm = raw_exp[:-1] + "+00:00" if raw_exp.endswith("Z") else raw_exp
                    entry["expiration"] = (
                        int(_dt.datetime.fromisoformat(iso_norm).timestamp() * 1000) // 1000
                    ) * 1000
                perms_by_uid[record_uid] = [entry]
            elif action == "revoke":
                perms_by_uid[record_uid] = [
                    p
                    for p in perms_by_uid[record_uid]
                    if str(p.get("username") or "").casefold() != email.casefold()
                ]
        return ""

    orig_run = provider._run_cmd
    orig_calls: list[list[str]] = []

    def _wrapped_run(args: list[str]) -> str:
        res = orig_run(args)
        _run_with_share_state(args)
        return res

    monkeypatch.setattr(provider, "_run_cmd", _wrapped_run)
    provider._folder_uid = "REC_PARENT_UID"
    provider._keeper_params = SimpleNamespace(
        record_cache={record_uid: {"record_uid": record_uid}},
        record_owner_cache={record_uid: SimpleNamespace(owner=True)},
        subfolder_record_cache={"REC_PARENT_UID": {record_uid}},
    )
    monkeypatch.setattr("keepercommander.api.sync_down", lambda _p: None)
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )

    def _fake_get_shares(params: Any, uids: Any) -> list[dict[str, Any]]:
        for uid in uids:
            rec = params.record_cache.setdefault(uid, {"record_uid": uid})
            rec["shares"] = {"user_permissions": list(perms_by_uid.get(uid, []))}
        return []

    monkeypatch.setattr("keepercommander.api.get_record_shares", _fake_get_shares)


def test_share_record_to_user_grants_permissions_and_expiration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec_uid = "REC_UID_AAAAAAAAAAAAAA"
    provider, calls = _provider(monkeypatch)
    _bind_owned_record_target(provider, monkeypatch, rec_uid)

    provider._share_record_to_user(
        record_uid=rec_uid,
        user_email="user@example.com",
        can_edit=True,
        can_share=True,
        contacts_only=True,
        recursive=True,
        expiration_iso="2026-05-01 12:00:00",
    )

    assert calls == [
        [
            "share-record",
            "-a",
            "grant",
            "-e",
            "user@example.com",
            "-f",
            "--contacts-only",
            "-w",
            "-s",
            "-R",
            "--expire-at",
            "2026-05-01 12:00:00",
            rec_uid,
        ]
    ]


def test_share_record_to_user_omits_false_permission_flags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec_uid = "REC_UID_AAAAAAAAAAAAAA"
    provider, calls = _provider(monkeypatch)
    _bind_owned_record_target(provider, monkeypatch, rec_uid)

    provider._share_record_to_user(
        record_uid=rec_uid,
        user_email="user@example.com",
        can_edit=False,
        can_share=False,
    )

    assert calls == [["share-record", "-a", "grant", "-e", "user@example.com", "-f", rec_uid]]


def test_revoke_record_share_from_user_uses_revoke_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rec_uid = "REC_UID_AAAAAAAAAAAAAA"
    provider, calls = _provider(monkeypatch)
    _bind_owned_record_target(provider, monkeypatch, rec_uid)

    provider._revoke_record_share_from_user(record_uid=rec_uid, user_email="user@example.com")

    assert calls == [["share-record", "-a", "revoke", "-e", "user@example.com", rec_uid]]


def test_share_folder_to_user_grantee_sets_manage_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _acl_provider(monkeypatch)

    provider._share_folder_to_grantee(
        shared_folder_uid="SF_UID",
        grantee_kind="user",
        identifier="user@example.com",
        manage_records=True,
        manage_users=False,
    )

    assert calls == [
        [
            "share-folder",
            "-a",
            "grant",
            "-f",
            "-e",
            "user@example.com",
            "-p",
            "on",
            "-o",
            "off",
            "SF_UID",
        ]
    ]


def test_share_folder_to_user_grantee_passes_expiration(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _acl_provider(monkeypatch)

    with pytest.raises(CapabilityError, match="expiration cannot be safely bound"):
        provider._share_folder_to_grantee(
            shared_folder_uid="SF_UID",
            grantee_kind="user",
            identifier="user@example.com",
            manage_records=True,
            manage_users=False,
            expiration_iso="2026-05-01 12:00:00",
        )
    assert calls == []


def test_share_folder_to_team_grantee_uses_email_parser_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _acl_provider(monkeypatch)

    provider._share_folder_to_grantee(
        shared_folder_uid="SF_UID",
        grantee_kind="team",
        identifier="TEAM_UID",
        manage_records=False,
        manage_users=True,
    )

    expected_cmd = [
        "share-folder",
        "-a",
        "grant",
        "-f",
        "-e",
        "TEAM_UID",
        "-p",
        "off",
        "-o",
        "on",
        "SF_UID",
    ]
    assert calls == [expected_cmd]


def test_share_folder_to_default_grantee_uses_star_account(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _acl_provider(monkeypatch)

    provider._share_folder_to_grantee(
        shared_folder_uid="SF_UID",
        grantee_kind="default",
        manage_records=True,
        manage_users=True,
    )

    assert calls == [
        ["share-folder", "-a", "grant", "-f", "-e", "*", "-p", "on", "-o", "on", "SF_UID"]
    ]


def test_share_folder_to_grantee_rejects_contradictory_inputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _provider(monkeypatch)

    with pytest.raises(ValueError, match="default shared-folder grantee"):
        provider._share_folder_to_grantee(
            shared_folder_uid="SF_UID",
            grantee_kind="default",
            identifier="user@example.com",
            manage_records=True,
            manage_users=True,
        )
    with pytest.raises(ValueError, match="user shared-folder grantee requires identifier"):
        provider._share_folder_to_grantee(
            shared_folder_uid="SF_UID",
            grantee_kind="user",
            manage_records=True,
            manage_users=True,
        )
    with pytest.raises(ValueError, match="unsupported shared-folder grantee kind"):
        provider._share_folder_to_grantee(
            shared_folder_uid="SF_UID",
            grantee_kind=cast(Any, "group"),
            identifier="GROUP_UID",
            manage_records=True,
            manage_users=True,
        )

    assert calls == []


def test_sharing_grantee_accepts_nested_and_flat_shapes(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _calls = _provider(monkeypatch)

    assert provider._sharing_grantee(
        {"grantee": {"kind": "user", "user_email": "u@example.com"}}
    ) == (
        "user",
        "u@example.com",
    )
    assert provider._sharing_grantee({"grantee": {"kind": "team", "team_uid_ref": "TEAM_UID"}}) == (
        "team",
        "TEAM_UID",
    )
    assert provider._sharing_grantee({"user_email": "flat@example.com"}) == (
        "user",
        "flat@example.com",
    )
    assert provider._sharing_grantee({"team_uid_ref": "FLAT_TEAM"}) == ("team", "FLAT_TEAM")


def test_sharing_grantee_missing_identifier_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _calls = _provider(monkeypatch)

    with pytest.raises(CapabilityError, match="missing a user_email or team_uid_ref"):
        provider._sharing_grantee({"grantee": {"kind": "user"}})


def test_sharing_resolve_ref_missing_sidecar_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, _calls = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_discover_sharing_sidecars", lambda: [])

    with pytest.raises(CapabilityError) as exc:
        provider._sharing_resolve_ref(
            "manifest:sf.main",
            expected_resource_type="sharing_shared_folder",
        )

    assert "could not resolve manifest:sf.main" in exc.value.reason
    assert exc.value.uid_ref == "manifest:sf.main"


def test_discover_sharing_sidecars_parses_payload_and_ignores_other_markers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _calls = _provider(monkeypatch)
    monkeypatch.setattr(
        provider,
        "_discover_marker_records",
        lambda: [
            LiveRecord(
                keeper_uid="OTHER",
                title="Login",
                resource_type="login",
                payload={},
                marker={"uid_ref": "login.1", "resource_type": "login"},
            ),
            LiveRecord(
                keeper_uid="SIDE",
                title="Sidecar",
                resource_type="login",
                folder_uid="FOLDER",
                payload={_SHARING_PAYLOAD_FIELD_LABEL: ['{"keeper_uid":"SF_UID","path":"/A"}']},
                marker={"uid_ref": "sf.main", "resource_type": "sharing_shared_folder"},
            ),
            LiveRecord(
                keeper_uid="BAD",
                title="Bad Sidecar",
                resource_type="login",
                payload={_SHARING_PAYLOAD_FIELD_LABEL: ["not-json"]},
                marker={"uid_ref": "sf.bad", "resource_type": "sharing_shared_folder"},
            ),
        ],
    )

    rows = provider._discover_sharing_sidecars()

    assert [row.keeper_uid for row in rows] == ["SF_UID", "BAD"]
    assert rows[0].title == "/A"
    assert rows[0].payload["_sidecar_uid"] == "SIDE"
    assert rows[1].payload["uid_ref"] == "sf.bad"


def test_sharing_apply_share_folder_acl_rejects_unknown_default_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _calls = _provider(monkeypatch)
    monkeypatch.setattr(provider, "_sharing_resolve_ref", lambda *_args, **_kwargs: "SF_UID")
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="acl.bad",
        resource_type="sharing_share_folder",
        title="Bad ACL",
        after={},
    )

    with pytest.raises(CapabilityError, match="unsupported share_folder ACL row"):
        provider._sharing_apply_share_folder_acl(
            {"shared_folder_uid_ref": "sf.main", "kind": "default", "target": "bogus"},
            change=change,
        )


def test_revoke_folder_grantee_uses_remove_action(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _acl_provider(monkeypatch)

    provider._revoke_folder_grantee(
        shared_folder_uid="SF_UID",
        grantee_kind="user",
        identifier="user@example.com",
    )
    provider._revoke_folder_grantee(shared_folder_uid="SF_UID", grantee_kind="default")

    assert calls == [
        ["share-folder", "-a", "remove", "-f", "-e", "user@example.com", "SF_UID"],
        ["share-folder", "-a", "remove", "-f", "-e", "*", "SF_UID"],
    ]


def test_share_record_to_shared_folder_sets_record_permissions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _acl_provider(monkeypatch)

    provider._share_record_to_shared_folder(
        shared_folder_uid="SF_UID",
        record_uid="REC_UID",
        can_edit=True,
        can_share=False,
    )

    assert calls == [
        ["share-folder", "-a", "grant", "-f", "-r", "REC_UID", "-d", "on", "-s", "off", "SF_UID"]
    ]


def test_share_record_to_shared_folder_passes_expiration(monkeypatch: pytest.MonkeyPatch) -> None:
    provider, calls = _acl_provider(monkeypatch)

    with pytest.raises(CapabilityError, match="expiration cannot be safely bound"):
        provider._share_record_to_shared_folder(
            shared_folder_uid="SF_UID",
            record_uid="REC_UID",
            can_edit=True,
            can_share=False,
            expiration_iso="2026-05-01 12:00:00",
        )
    assert calls == []


def test_set_shared_folder_default_record_share_uses_star_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _acl_provider(monkeypatch)

    provider._set_shared_folder_default_record_share(
        shared_folder_uid="SF_UID",
        can_edit=False,
        can_share=True,
    )

    assert calls == [
        ["share-folder", "-a", "grant", "-f", "-r", "*", "-d", "off", "-s", "on", "SF_UID"]
    ]


def test_discover_shared_folder_acl_normalizes_get_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, calls = _provider(
        monkeypatch,
        stdout=json.dumps(
            {
                "shared_folder_uid": "SF_UID",
                "manage_records": True,
                "manage_users": False,
                "can_edit": True,
                "can_share": False,
                "users": [
                    {
                        "username": "user@example.com",
                        "manage_records": True,
                        "manage_users": False,
                    }
                ],
                "teams": [
                    {
                        "name": "Engineers",
                        "team_uid": "TEAM_UID",
                        "manage_records": False,
                        "manage_users": True,
                    }
                ],
                "records": [
                    {
                        "record_uid": "REC_UID",
                        "record_name": "Database",
                        "can_edit": True,
                        "can_share": False,
                    }
                ],
            }
        ),
    )

    acl = provider._discover_shared_folder_acl(shared_folder_uid="SF_UID")

    assert calls == [["get", "SF_UID", "--format", "json"]]
    assert acl == {
        "users": [
            {
                "username": "user@example.com",
                "manage_records": True,
                "manage_users": False,
            }
        ],
        "teams": [
            {
                "name": "Engineers",
                "team_uid": "TEAM_UID",
                "manage_records": False,
                "manage_users": True,
            }
        ],
        "records": [
            {
                "record_uid": "REC_UID",
                "record_name": "Database",
                "can_edit": True,
                "can_share": False,
            }
        ],
        "default": {
            "manage_records": True,
            "manage_users": False,
            "can_edit": True,
            "can_share": False,
        },
    }


def test_discover_shared_folder_acl_rejects_non_object_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _calls = _provider(monkeypatch, stdout="[]")

    with pytest.raises(CapabilityError, match="non-object JSON"):
        provider._discover_shared_folder_acl(shared_folder_uid="SF_UID")


def test_discover_share_folder_acl_rows_merges_live_grants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider, _calls = _provider(
        monkeypatch,
        stdout=json.dumps(
            {
                "users": [
                    {
                        "username": "admin@example.com",
                        "manage_records": True,
                        "manage_users": True,
                        "expiration": 1798761599000,
                    }
                ],
                "teams": [],
                "records": [],
            }
        ),
    )
    sidecars = [
        LiveRecord(
            keeper_uid="SF_UID",
            title="/2026 Keeper Manifest Demo/Engineering Secrets",
            resource_type="sharing_shared_folder",
            folder_uid="folder-uid",
            payload={
                "uid_ref": "sf.demo.eng-secrets",
                "path": "/2026 Keeper Manifest Demo/Engineering Secrets",
            },
            marker={
                "uid_ref": "sf.demo.eng-secrets",
                "manifest": "vault-sharing",
                "resource_type": "sharing_shared_folder",
            },
        )
    ]
    merged = provider._discover_share_folder_acl_rows(sidecars)
    assert len(merged) == 1
    assert merged[0].resource_type == "sharing_share_folder"
    assert merged[0].payload["grantee"]["user_email"] == "admin@example.com"
    assert merged[0].payload["expires_at"] == "2026-12-31T23:59:59Z"


def test_in_process_share_command_flags_unresolved_grantee_warning() -> None:
    assert CommanderCliProvider._in_process_share_command_failed(
        ["share-folder", "-a", "grant"],
        stderr="Share invitation has been sent\nPlease repeat this command when invitation is accepted.",
    )
    assert CommanderCliProvider._in_process_share_command_failed(
        ["share-folder", "-a", "grant"],
        stderr="User labshare@example.com not found",
    )


def test_in_process_share_command_ignores_non_share_warning() -> None:
    assert not CommanderCliProvider._in_process_share_command_failed(
        ["mkdir", "-sf", "/Keeper Manifest-Test"],
        stderr="User labshare@example.com not found",
    )


def test_in_process_share_command_ignores_remove_warning() -> None:
    assert not CommanderCliProvider._in_process_share_command_failed(
        ["share-folder", "-a", "remove", "-e", "labshare@example.com"],
        stderr="User labshare@example.com not found",
    )


# ---------------------------------------------------------------------------
# CMP-107 follow-up (Codex review of 4811b08): --expire-at wire semantics
# ---------------------------------------------------------------------------


def _acl_change(kind: ChangeKind) -> Change:
    return Change(
        kind=kind,
        uid_ref="acl.row",
        resource_type="sharing_share_folder_acl",
        title="acl row",
    )


def test_payload_expiration_iso_keeps_utc_offset() -> None:
    """UTC manifest values must stay offset-aware on the wire.

    Commander parses --expire-at with datetime.fromisoformat() and calls
    .timestamp(); a naive value would be interpreted as *local* time.
    """
    from keeper_manifest.providers._commander_handlers.sharing import (
        _payload_expiration_iso,
    )

    assert (
        _payload_expiration_iso({"expires_at": "2026-12-31T23:59:59Z"})
        == "2026-12-31T23:59:59+00:00"
    )


def test_payload_expiration_iso_epoch_ms_is_offset_aware() -> None:
    from keeper_manifest.providers._commander_handlers.sharing import (
        _payload_expiration_iso,
    )

    iso = _payload_expiration_iso({"expires_at": 1798761599000})
    assert iso is not None
    assert iso.endswith("+00:00")


def test_payload_expiration_argv_update_without_expiry_emits_never() -> None:
    """Dropping expires_at from the manifest must CLEAR the live expiration.

    Omitting --expire-at leaves the live ACL expiration untouched; Commander
    only clears it for the literal value "never" (get_share_expiration -> -1).
    """
    from keeper_manifest.providers._commander_handlers.sharing import (
        _payload_expiration_argv,
    )

    assert _payload_expiration_argv({}, change=_acl_change(ChangeKind.UPDATE)) == "never"


def test_payload_expiration_argv_create_without_expiry_omits_flag() -> None:
    from keeper_manifest.providers._commander_handlers.sharing import (
        _payload_expiration_argv,
    )

    assert _payload_expiration_argv({}, change=_acl_change(ChangeKind.CREATE)) is None


def test_payload_expiration_argv_update_with_expiry_passes_offset_aware_iso() -> None:
    from keeper_manifest.providers._commander_handlers.sharing import (
        _payload_expiration_argv,
    )

    assert (
        _payload_expiration_argv(
            {"expires_at": "2026-12-31T23:59:59Z"},
            change=_acl_change(ChangeKind.UPDATE),
        )
        == "2026-12-31T23:59:59+00:00"
    )


def test_apply_share_folder_acl_update_clears_expiration_on_wire(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An UPDATE clearing expiration cannot bypass the native owner boundary."""
    provider, calls = _provider(monkeypatch)
    _bind_owned_acl_target(provider, monkeypatch)
    monkeypatch.setattr(
        CommanderCliProvider,
        "_sharing_resolve_ref",
        lambda self, ref, expected_resource_type=None: "SF_UID",
    )

    payload = {
        "kind": "grantee",
        "shared_folder_uid_ref": "sf.customers",
        "grantee": {"kind": "user", "user_email": "user@example.com"},
        "manage_records": True,
        "manage_users": False,
    }
    with pytest.raises(CapabilityError, match="expiration cannot be safely bound"):
        provider._sharing_apply_share_folder_acl(payload, change=_acl_change(ChangeKind.UPDATE))
    assert calls == [["get", "SF_UID", "--format", "json"]]


def test_apply_share_folder_acl_passes_manifest_iso_to_wire(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An expiring grantee grant fails closed before any wire call."""
    provider, calls = _provider(monkeypatch)
    _bind_owned_acl_target(provider, monkeypatch)
    monkeypatch.setattr(
        CommanderCliProvider,
        "_sharing_resolve_ref",
        lambda self, ref, expected_resource_type=None: "SF_UID",
    )

    payload = {
        "kind": "grantee",
        "shared_folder_uid_ref": "sf.customers",
        "grantee": {"kind": "user", "user_email": "user@example.com"},
        "manage_records": False,
        "manage_users": False,
        "expires_at": "2026-12-31T23:59:59Z",
    }
    with pytest.raises(CapabilityError, match="expiration cannot be safely bound"):
        provider._sharing_apply_share_folder_acl(payload, change=_acl_change(ChangeKind.CREATE))
    assert calls == []


@pytest.mark.parametrize("expires", [None, 1798761599000])
def test_acl_update_omits_clear_only_for_native_unexpired_grantee(
    monkeypatch: pytest.MonkeyPatch, expires: int | None
) -> None:
    native = {
        "folder_uid": "SF_UID",
        "users": [{"username": "user@example.com", **({"expiration": expires} if expires else {})}],
    }
    provider, calls = _acl_provider(monkeypatch, stdout=json.dumps(native))
    monkeypatch.setattr(
        provider,
        "_sharing_resolve_ref",
        lambda ref, expected_resource_type=None: "SF_UID",
    )
    payload = {
        "kind": "grantee",
        "shared_folder_uid_ref": "sf.customers",
        "grantee": {"kind": "user", "user_email": "user@example.com"},
        "manage_records": True,
        "manage_users": False,
    }
    if expires:
        with pytest.raises(CapabilityError, match="expiration cannot be safely bound"):
            provider._sharing_apply_share_folder_acl(payload, change=_acl_change(ChangeKind.UPDATE))
        assert calls == [["get", "SF_UID", "--format", "json"]]
    else:
        provider._sharing_apply_share_folder_acl(payload, change=_acl_change(ChangeKind.UPDATE))
        assert calls[0] == ["get", "SF_UID", "--format", "json"]
        assert calls[1][0] == "share-folder"
        assert "--expire-at" not in calls[1]


def _bind_owned_acl_target(provider, monkeypatch):
    from tests.sharing_native_fixtures import (
        add_owned_folder,
        install_owner_reader,
        native_params,
    )

    params = native_params()
    add_owned_folder(params, "SF_UID", "Customers", shared=True)
    install_owner_reader(monkeypatch)
    provider._folder_uid = "SF_UID"
    provider._get_keeper_params = lambda: params
    provider._with_keeper_session_refresh = lambda fn: fn()
