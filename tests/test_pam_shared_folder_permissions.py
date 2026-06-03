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
round-tripped through the parser and silently disappeared — operators had to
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

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider(
    monkeypatch: pytest.MonkeyPatch, manifest_source: dict[str, Any]
) -> tuple[CommanderCliProvider, list[list[str]]]:
    monkeypatch.setattr(commander_cli.shutil, "which", lambda _bin: "/usr/bin/keeper")
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    calls: list[list[str]] = []
    monkeypatch.setattr(
        CommanderCliProvider, "_run_cmd", lambda self, args: calls.append(args) or ""
    )
    return CommanderCliProvider(folder_uid="ANY", manifest_source=manifest_source), calls


def test_helper_grants_each_resources_permission(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each row in resources.permissions[] yields a share-folder grant argv."""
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

    grant_calls = [args for args in calls if args and args[0] == "share-folder"]
    assert len(grant_calls) == 2, (
        f"expected one share-folder grant per permission row, got: {grant_calls}"
    )
    # Row 1: demoview, read-only
    assert grant_calls[0] == [
        "share-folder",
        "-a",
        "grant",
        "-e",
        "demoview@example.com",
        "-f",
        "-p",
        "off",
        "-o",
        "off",
        "RES_FOLDER_UID",
    ]
    # Row 2: ops, manage_records
    assert grant_calls[1] == [
        "share-folder",
        "-a",
        "grant",
        "-e",
        "ops@example.com",
        "-f",
        "-p",
        "on",
        "-o",
        "off",
        "RES_FOLDER_UID",
    ]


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

    grant_calls = [args for args in calls if args and args[0] == "share-folder"]
    assert len(grant_calls) == 2
    # demoview against RESOURCES folder
    assert "demoview@example.com" in grant_calls[0]
    assert grant_calls[0][-1] == "RES_UID"
    # ops against USERS folder
    assert "ops@example.com" in grant_calls[1]
    assert grant_calls[1][-1] == "USERS_UID"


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

    grant_calls = [args for args in calls if args and args[0] == "share-folder"]
    assert grant_calls == []


def test_helper_skips_folder_with_no_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    """If a folder UID didn't resolve (None), skip that block silently — the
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

    grant_calls = [args for args in calls if args and args[0] == "share-folder"]
    assert grant_calls == []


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

    grant_calls = [args for args in calls if args and args[0] == "share-folder"]
    assert len(grant_calls) == 1
    assert "ok@example.com" in grant_calls[0]
