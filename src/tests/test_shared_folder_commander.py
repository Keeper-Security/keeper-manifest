"""CommanderCliProvider keeper-vault shared-folder apply tests."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest
from keepercommander.commands.register import ShareFolderCommand

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli as commander_cli_mod
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests.sharing_native_fixtures import add_owned_folder, install_owner_reader, native_params

RESOURCE_TYPE = "shared_folder"


class _Params:
    def __init__(self) -> None:
        self.current_folder = ""
        self.sync_calls = 0
        self.folder_cache: dict[str, Any] = {}
        self.shared_folder_cache: dict[str, Any] = {}


def _disable_apply_version_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        commander_cli_mod,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )
    return CommanderCliProvider(
        folder_uid="folder-uid",
        manifest_source={"schema": "keeper-vault.v1", "shared_folders": []},
    )


def _plan(*changes: Change, allow_delete: bool = False) -> Plan:
    plan = Plan(
        manifest_name="vault-shared-folder",
        changes=list(changes),
        order=[change.uid_ref or change.title for change in changes],
    )
    setattr(plan, "allow_delete", allow_delete)
    return plan


def _payload(
    *,
    members: list[dict[str, str]] | None = None,
    permissions: dict[str, bool] | None = None,
) -> dict[str, Any]:
    return {
        "title": "Ops Shared",
        "uid_ref": "sf.ops",
        "manager": "keeper-pam-declarative",
        "members": members or [],
        "permissions": permissions
        if permissions is not None
        else {"manage_records": True, "manage_users": False},
    }


def _change(
    kind: ChangeKind,
    *,
    keeper_uid: str | None = None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref="sf.ops",
        resource_type=RESOURCE_TYPE,
        title="Ops Shared",
        keeper_uid=keeper_uid,
        before=before or {},
        after=after or {},
    )


def _install_folder_add(
    monkeypatch: pytest.MonkeyPatch,
    calls: list[dict[str, Any]],
) -> None:
    fake_api = types.ModuleType("keepercommander.api")

    def sync_down(params: _Params) -> None:
        params.sync_calls += 1

    fake_api.sync_down = sync_down  # type: ignore[attr-defined]

    fake_folder = types.ModuleType("keepercommander.commands.folder")

    class _FakeFolderAddCommand:
        def execute(self, params: _Params, **kwargs: Any) -> str:
            calls.append({"params": params, **kwargs})
            params.folder_cache["SF_UID"] = types.SimpleNamespace(
                uid="SF_UID",
                name=str(kwargs.get("folder") or "Ops Shared"),
                type="shared_folder",
                parent_uid=params.current_folder,
                subfolders=[],
            )
            parent = params.folder_cache.get(params.current_folder)
            if parent is not None and "SF_UID" not in parent.subfolders:
                parent.subfolders.append("SF_UID")
            params.shared_folder_cache["SF_UID"] = {
                "shared_folder_uid": "SF_UID",
                "default_manage_records": bool(kwargs.get("manage_records")),
                "default_manage_users": bool(kwargs.get("manage_users")),
                "default_can_edit": bool(kwargs.get("can_edit")),
                "default_can_share": bool(kwargs.get("can_share")),
            }
            return "SF_UID"

    fake_folder.FolderAddCommand = _FakeFolderAddCommand  # type: ignore[attr-defined]

    import keepercommander
    import keepercommander.commands

    monkeypatch.setattr(keepercommander, "api", fake_api, raising=False)
    monkeypatch.setattr(keepercommander.commands, "folder", fake_folder, raising=False)
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.folder", fake_folder)
    from base64 import urlsafe_b64encode

    from keeper_manifest.providers import _commander_cli_helpers

    acct_uid = urlsafe_b64encode(b"offline-sharing-account").rstrip(b"=").decode("ascii")
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _params: {"SF_UID": acct_uid},
    )


def _bind_owned_membership_target(
    monkeypatch: pytest.MonkeyPatch, provider: CommanderCliProvider
) -> list[dict[str, Any]]:
    params = native_params()
    add_owned_folder(params, "SF_UID", "Ops Shared", shared=True)
    provider._folder_uid = "SF_UID"
    install_owner_reader(monkeypatch)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    calls: list[dict[str, Any]] = []

    def native_write(_command: ShareFolderCommand, active: Any, **parsed: Any) -> None:
        assert active is params
        calls.append(parsed)
        action = str(parsed.get("action") or "grant").lower()
        mr = parsed.get("manage_records")
        mu = parsed.get("manage_users")
        for fuid in parsed.get("folder") or ():
            sf = active.shared_folder_cache.setdefault(
                fuid, {"shared_folder_uid": fuid, "users": [], "teams": [], "records": []}
            )
            users = sf.setdefault("users", [])
            for u in parsed.get("user") or ():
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

    monkeypatch.setattr(ShareFolderCommand, "execute", native_write)
    return calls


def test_commander_apply_creates_shared_folder_with_folder_add_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _disable_apply_version_gate(monkeypatch)
    params = _Params()
    params.account_uid_bytes = b"offline-sharing-account"  # type: ignore[attr-defined]
    params.root_folder = types.SimpleNamespace(  # type: ignore[attr-defined]
        type="/", uid=None, subfolders=["folder-uid"]
    )
    params.folder_cache["folder-uid"] = types.SimpleNamespace(
        uid="folder-uid",
        type="user_folder",
        parent_uid="",
        subfolders=[],
    )
    calls: list[dict[str, Any]] = []
    provider = _provider(monkeypatch)
    _install_folder_add(monkeypatch, calls)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda func: func())
    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: pytest.fail(f"unexpected membership command: {args}"),
    )

    outcomes = provider.apply_plan(_plan(_change(ChangeKind.CREATE, after=_payload())))

    assert len(outcomes) == 1
    assert outcomes[0].action == "create"
    assert outcomes[0].keeper_uid == "SF_UID"
    assert calls == [
        {
            "params": params,
            "folder": "Ops Shared",
            "shared_folder": True,
            "user_folder": False,
            "grant": False,
            "manage_records": True,
            "manage_users": False,
            "can_edit": False,
            "can_share": False,
        }
    ]
    # Pre-write sync, gateway witness refresh before mutation, and post-write readback sync.
    assert params.sync_calls == 3


def test_commander_apply_updates_shared_folder_membership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _disable_apply_version_gate(monkeypatch)
    provider = _provider(monkeypatch)
    calls = _bind_owned_membership_target(monkeypatch, provider)
    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: pytest.fail(f"unexpected generic sharing command: {args}"),
    )

    outcomes = provider.apply_plan(
        _plan(
            _change(
                ChangeKind.UPDATE,
                keeper_uid="SF_UID",
                before=_payload(members=[{"email": "alice@example.com", "role": "read"}]),
                after={"members": [{"email": "alice@example.com", "role": "manage"}]},
            )
        )
    )

    assert outcomes[0].action == "update"
    assert outcomes[0].keeper_uid == "SF_UID"
    assert outcomes[0].details["members_granted"] == 1
    assert len(calls) == 1
    assert calls[0]["action"] == "grant"
    assert calls[0]["user"] == ["alice@example.com"]
    assert calls[0]["folder"] == ["SF_UID"]
    assert calls[0]["manage_records"] == "on"
    assert calls[0]["manage_users"] == "on"


@pytest.mark.parametrize(
    ("before_permission", "after_permission", "manage_records", "manage_users"),
    [
        ("read_only", "manage_records", "on", "off"),
        ("manage_records", "manage_users", "off", "on"),
        ("manage_users", "read_only", "off", "off"),
    ],
)
def test_commander_apply_updates_shared_folder_member_permission_field(
    monkeypatch: pytest.MonkeyPatch,
    before_permission: str,
    after_permission: str,
    manage_records: str,
    manage_users: str,
) -> None:
    _disable_apply_version_gate(monkeypatch)
    provider = _provider(monkeypatch)
    calls = _bind_owned_membership_target(monkeypatch, provider)
    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: pytest.fail(f"unexpected generic sharing command: {args}"),
    )

    outcomes = provider.apply_plan(
        _plan(
            _change(
                ChangeKind.UPDATE,
                keeper_uid="SF_UID",
                before=_payload(
                    members=[{"email": "alice@example.com", "permission": before_permission}]
                ),
                after={"members": [{"email": "alice@example.com", "permission": after_permission}]},
            )
        )
    )

    assert outcomes[0].action == "update"
    assert outcomes[0].details["members_granted"] == 1
    assert len(calls) == 1
    assert calls[0]["action"] == "grant"
    assert calls[0]["user"] == ["alice@example.com"]
    assert calls[0]["folder"] == ["SF_UID"]
    assert calls[0]["manage_records"] == manage_records
    assert calls[0]["manage_users"] == manage_users


def test_commander_apply_blocks_shared_folder_member_removal_without_allow_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _disable_apply_version_gate(monkeypatch)
    provider = _provider(monkeypatch)
    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: pytest.fail(f"remove must be blocked before command: {args}"),
    )
    plan = _plan(
        _change(
            ChangeKind.UPDATE,
            keeper_uid="SF_UID",
            before=_payload(
                members=[
                    {"email": "alice@example.com", "role": "manage"},
                    {"email": "bob@example.com", "role": "read"},
                ]
            ),
            after={"members": [{"email": "alice@example.com", "role": "manage"}]},
        )
    )

    with pytest.raises(CapabilityError, match="membership removal requires --allow-delete"):
        provider.apply_plan(plan)

    assert getattr(plan, "requires_allow_delete") is True


def test_commander_apply_blocks_shared_folder_delete_without_allow_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _disable_apply_version_gate(monkeypatch)
    provider = _provider(monkeypatch)
    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: pytest.fail(f"delete must be blocked before command: {args}"),
    )

    with pytest.raises(CapabilityError, match="requires --allow-delete"):
        provider.apply_plan(_plan(_change(ChangeKind.DELETE, keeper_uid="SF_UID")))
