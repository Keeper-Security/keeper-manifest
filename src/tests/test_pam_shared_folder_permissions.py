"""Regression tests for ``shared_folder_block.permissions[]`` wire-through.

History: ``pam-environment.v1`` shipped with a ``shared_folder_permission``
schema fragment that allowed manifests like

    shared_folders:
      resources:
        permissions:
          - name: demoview@example.com
            manage_records: false
            manage_users: false

to declare per-user grants on the project's resources/users shared folders.
The Pydantic model parsed the array, the planner accepted it, but the
``CommanderCliProvider`` scaffold (``_ensure_reference_project_scaffold``)
only shared the folders with the gateway KSM app. Per-user grants
round-tripped through the parser and silently disappeared - operators had to
run ``share-folder grant`` out of band to grant demo personas (or any other
user) folder access.

The wire is closed by
``_PamCoreMixin._pam_apply_manifest_shared_folder_permissions``, invoked from
``_apply_pam_plan`` after both the reference-existing scaffold path and the
``pam project import`` resolve path. These tests lock the new behaviour.
"""

from __future__ import annotations

from typing import Any

import pytest
from keepercommander.commands.register import ShareFolderCommand

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from tests.sharing_native_fixtures import add_owned_folder, install_owner_reader, native_params


def _provider(
    monkeypatch: pytest.MonkeyPatch, manifest_source: dict[str, Any]
) -> tuple[CommanderCliProvider, list[dict[str, Any]]]:
    monkeypatch.setattr(commander_cli.shutil, "which", lambda _bin: "/usr/bin/keeper")
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    params = native_params()
    for uid in ("RES_FOLDER_UID", "RES_UID", "USERS_UID"):
        add_owned_folder(params, uid, uid, shared=True)
    install_owner_reader(monkeypatch)
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        CommanderCliProvider,
        "_run_cmd",
        lambda self, args: pytest.fail(f"unexpected generic sharing command: {args}"),
    )

    def native_write(_command: ShareFolderCommand, active: Any, **parsed: Any) -> None:
        assert active is params
        calls.append(parsed)

    monkeypatch.setattr(ShareFolderCommand, "execute", native_write)
    provider = CommanderCliProvider(folder_uid="ANY", manifest_source=manifest_source)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    return provider, calls


def test_helper_grants_each_resources_permission(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each row in resources.permissions[] yields an exact-UID native grant."""
    manifest = {
        "shared_folders": {
            "resources": {
                "permissions": [
                    {
                        "name": "demoview@example.com",
                        "manage_records": False,
                        "manage_users": False,
                    },
                    {
                        "name": "ops@example.com",
                        "manage_records": True,
                        "manage_users": False,
                    },
                ],
            },
        },
    }
    provider, calls = _provider(monkeypatch, manifest)

    provider._pam_apply_manifest_shared_folder_permissions(
        resources_uid="RES_FOLDER_UID",
        users_uid=None,
    )

    assert len(calls) == 2
    # Row 1: demoview, read-only
    assert calls[0]["action"] == "grant"
    assert calls[0]["user"] == ["demoview@example.com"]
    assert calls[0]["folder"] == ["RES_FOLDER_UID"]
    assert calls[0]["manage_records"] == "off"
    assert calls[0]["manage_users"] == "off"
    # Row 2: ops, manage_records
    assert calls[1]["action"] == "grant"
    assert calls[1]["user"] == ["ops@example.com"]
    assert calls[1]["folder"] == ["RES_FOLDER_UID"]
    assert calls[1]["manage_records"] == "on"
    assert calls[1]["manage_users"] == "off"


def test_helper_grants_both_resources_and_users_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both blocks' permissions[] are wired through with their own folder UID."""
    manifest = {
        "shared_folders": {
            "resources": {
                "permissions": [
                    {
                        "name": "demoview@example.com",
                        "manage_records": False,
                        "manage_users": False,
                    },
                ],
            },
            "users": {
                "permissions": [
                    {"name": "ops@example.com", "manage_records": True, "manage_users": True},
                ],
            },
        },
    }
    provider, calls = _provider(monkeypatch, manifest)

    provider._pam_apply_manifest_shared_folder_permissions(
        resources_uid="RES_UID",
        users_uid="USERS_UID",
    )

    assert len(calls) == 2
    # demoview against RESOURCES folder
    assert calls[0]["user"] == ["demoview@example.com"]
    assert calls[0]["folder"] == ["RES_UID"]
    # ops against USERS folder
    assert calls[1]["user"] == ["ops@example.com"]
    assert calls[1]["folder"] == ["USERS_UID"]


def test_helper_is_noop_when_block_omits_permissions(monkeypatch: pytest.MonkeyPatch) -> None:
    """A shared_folder_block without permissions[] must not emit any grant."""
    manifest = {
        "shared_folders": {
            "resources": {
                "uid_ref": "sf.craig.pam-resources",
                "manage_users": True,
                "manage_records": True,
            },
        },
    }
    provider, calls = _provider(monkeypatch, manifest)

    provider._pam_apply_manifest_shared_folder_permissions(
        resources_uid="RES_UID",
        users_uid=None,
    )

    assert calls == []


def test_helper_skips_folder_with_no_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    """If a folder UID didn't resolve (None), skip that block silently - the
    apply may still be re-running before the resolve has completed, and we
    must not call share-folder with a bogus None argument.
    """
    manifest = {
        "shared_folders": {
            "users": {
                "permissions": [
                    {"name": "ops@example.com", "manage_records": False, "manage_users": False}
                ],
            },
        },
    }
    provider, calls = _provider(monkeypatch, manifest)

    provider._pam_apply_manifest_shared_folder_permissions(
        resources_uid=None,
        users_uid=None,
    )

    assert calls == []


def test_helper_skips_rows_with_blank_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """A permissions[] row with an empty name should be skipped, not raised."""
    manifest = {
        "shared_folders": {
            "resources": {
                "permissions": [
                    {"name": "", "manage_records": False, "manage_users": False},
                    {"name": "  ", "manage_records": True, "manage_users": True},
                    {"name": "ok@example.com", "manage_records": False, "manage_users": False},
                ],
            },
        },
    }
    provider, calls = _provider(monkeypatch, manifest)

    provider._pam_apply_manifest_shared_folder_permissions(
        resources_uid="RES_UID",
        users_uid=None,
    )

    assert len(calls) == 1
    assert calls[0]["action"] == "grant"
    assert calls[0]["user"] == ["ok@example.com"]
    assert calls[0]["folder"] == ["RES_UID"]
