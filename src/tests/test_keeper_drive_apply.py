"""keeper-drive.v1 Commander apply coverage."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.keeper_drive_diff import compute_keeper_drive_diff
from keeper_manifest.core.models_keeper_drive import KeeperDriveManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins.keeper_drive import _KeeperDriveMixin


class _RawPlan(Plan):
    def ordered(self) -> list[Change]:
        return list(self.changes)


class _Provider(_KeeperDriveMixin):
    def _get_keeper_params(self) -> str:
        return "PARAMS"


def _change(
    kind: ChangeKind,
    uid_ref: str,
    resource_type: str,
    *,
    after: dict[str, Any] | None = None,
    before: dict[str, Any] | None = None,
    keeper_uid: str | None = None,
    reason: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=str((after or before or {}).get("name") or uid_ref),
        keeper_uid=keeper_uid,
        before=before or {},
        after=after or {},
        reason=reason,
    )


def _plan(*changes: Change) -> _RawPlan:
    return _RawPlan("keeper-drive", list(changes), [change.uid_ref or "" for change in changes])


def _install_keeper_drive_module(
    monkeypatch: pytest.MonkeyPatch,
    *,
    create_folder: Any,
    create_record: Any,
    share_record: Any | None = None,
    update_record_share: Any | None = None,
    resolve_record: Any | None = None,
    resolve_folder: Any | None = None,
    get_record_accesses: Any | None = None,
    sync_down: Any | None = None,
) -> None:
    keepercommander = types.ModuleType("keepercommander")
    keepercommander.__path__ = []  # type: ignore[attr-defined]
    api = types.ModuleType("keepercommander.api")
    api.sync_down = sync_down or (lambda *_args, **_kwargs: None)
    drive = types.ModuleType("keepercommander.nested_share_folder")
    drive.create_folder_v3 = create_folder
    drive.create_record_v3 = create_record
    if share_record is not None:
        drive.share_record_v3 = share_record
    if update_record_share is not None:
        drive.update_record_share_v3 = update_record_share
    if resolve_record is not None:
        drive.resolve_nested_share_record_uid = resolve_record
    if resolve_folder is not None:
        drive.resolve_nested_share_folder_uid = resolve_folder
    if get_record_accesses is not None:
        drive.get_record_accesses_v3 = get_record_accesses
    keepercommander.api = api  # type: ignore[attr-defined]
    keepercommander.nested_share_folder = drive  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api)
    monkeypatch.setitem(sys.modules, "keepercommander.nested_share_folder", drive)


def test_keeper_drive_missing_commander_module_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "keepercommander.nested_share_folder", None)

    with pytest.raises(CapabilityError, match="keepercommander.nested_share_folder"):
        _Provider().apply_keeper_drive_m_plan(_plan(), dry_run=True)


def test_keeper_drive_dry_run_conflict_skip_share_folder_file_and_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_call(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("dry run must not call Commander")

    _install_keeper_drive_module(monkeypatch, create_folder=fail_call, create_record=fail_call)
    plan = _plan(
        _change(ChangeKind.CONFLICT, "drive.conflict", "keeper_drive_folder", reason="blocked"),
        _change(ChangeKind.NOOP, "drive.noop", "keeper_drive_folder", keeper_uid="F0"),
        _change(ChangeKind.CREATE, "drive.share", "keeper_drive_share"),
        _change(ChangeKind.CREATE, "drive.root", "keeper_drive_folder", after={"name": "Root"}),
        _change(
            ChangeKind.CREATE,
            "drive.file",
            "keeper_drive_file",
            after={"name": "Report.pdf", "folder_uid_ref": "DriveFolderUid00000001"},
        ),
        _change(ChangeKind.CREATE, "drive.unknown", "keeper_drive_widget"),
    )

    outcomes = _Provider().apply_keeper_drive_m_plan(plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == [
        "conflict",
        "noop",
        "create",
        "create",
        "create",
        "noop",
    ]
    assert outcomes[2].action == "create"
    assert outcomes[2].details == {
        "family": "keeper-drive.v1",
        "file_uid": None,
        "grantee": "",
        "permission": "read",
        "role": "viewer",
        "dry_run": True,
    }
    assert outcomes[3].details == {
        "family": "keeper-drive.v1",
        "folder_name": "Root",
        "parent_uid": None,
        "dry_run": True,
    }
    assert outcomes[4].details["file_name"] == "Report.pdf"
    assert outcomes[5].details == {"skipped_resource_type": "keeper_drive_widget"}


def test_keeper_drive_live_create_resolves_folder_refs_and_result_shapes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class FolderResult:
        folder_uid = "F_ROOT"

    class RecordResult:
        record_uid = "R_REPORT"

    def create_folder(params: object, **kwargs: Any) -> Any:
        calls.append(("folder", {"params": params, **kwargs}))
        if kwargs["folder_name"] == "Root":
            return FolderResult()
        return {"uid": "F_CHILD"}

    def create_record(params: object, **kwargs: Any) -> Any:
        calls.append(("record", {"params": params, **kwargs}))
        return RecordResult()

    def sync_down(params: object) -> None:
        calls.append(("sync", {"params": params}))

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=create_record,
        sync_down=sync_down,
    )
    plan = _plan(
        _change(ChangeKind.CREATE, "drive.root", "keeper_drive_folder", after={"name": "Root"}),
        _change(
            ChangeKind.CREATE,
            "drive.child",
            "keeper_drive_folder",
            after={"name": "Child", "parent_folder_uid_ref": "keeper-drive:folders:drive.root"},
        ),
        _change(
            ChangeKind.CREATE,
            "drive.report",
            "keeper_drive_file",
            after={"name": "Report.pdf", "folder_uid_ref": "keeper-drive:folders:drive.child"},
        ),
    )

    outcomes = _Provider().apply_keeper_drive_m_plan(plan, dry_run=False)

    assert calls == [
        ("folder", {"params": "PARAMS", "folder_name": "Root", "parent_uid": None}),
        ("sync", {"params": "PARAMS"}),
        ("folder", {"params": "PARAMS", "folder_name": "Child", "parent_uid": "F_ROOT"}),
        ("sync", {"params": "PARAMS"}),
        (
            "record",
            {
                "params": "PARAMS",
                "title": "Report.pdf",
                "record_type": "file",
                "folder_uid": "F_CHILD",
            },
        ),
    ]
    assert [outcome.keeper_uid for outcome in outcomes] == ["F_ROOT", "F_CHILD", "R_REPORT"]
    assert outcomes[2].details["note"].startswith("file content")


def test_keeper_drive_live_share_create_and_permission_update(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def create_folder(*_args: Any, **_kwargs: Any) -> str:
        return "F_ROOT"

    def create_record(*_args: Any, **_kwargs: Any) -> str:
        return "R_REPORT"

    def share_record(params: object, **kwargs: Any) -> dict[str, Any]:
        calls.append(("share", {"params": params, **kwargs}))
        return {"success": True, "results": [{"status": "SUCCESS"}]}

    def update_record_share(params: object, **kwargs: Any) -> dict[str, Any]:
        calls.append(("update", {"params": params, **kwargs}))
        return {"success": True, "results": [{"status": "SUCCESS"}]}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=create_record,
        share_record=share_record,
        update_record_share=update_record_share,
    )
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "drive.report",
            "keeper_drive_file",
            after={"name": "Report.pdf", "folder_uid_ref": "DriveFolderUid00000001"},
        ),
        _change(
            ChangeKind.CREATE,
            "drive.share.read",
            "keeper_drive_share",
            after={
                "file_uid_ref": "keeper-drive:files:drive.report",
                "grantee": "analyst@example.com",
                "permission": "read",
            },
        ),
        _change(
            ChangeKind.UPDATE,
            "drive.share.write",
            "keeper_drive_share",
            before={
                "file_uid_ref": "keeper-drive:files:drive.report",
                "grantee": "writer@example.com",
                "permission": "read",
            },
            after={
                "file_uid_ref": "keeper-drive:files:drive.report",
                "grantee": "writer@example.com",
                "permission": "write",
            },
        ),
    )

    outcomes = _Provider().apply_keeper_drive_m_plan(plan, dry_run=False)

    assert calls == [
        (
            "share",
            {
                "params": "PARAMS",
                "record_uid": "R_REPORT",
                "recipient_email": "analyst@example.com",
                "access_role_type": 2,
            },
        ),
        (
            "update",
            {
                "params": "PARAMS",
                "record_uid": "R_REPORT",
                "recipient_email": "writer@example.com",
                "access_role_type": 4,
            },
        ),
    ]
    assert [outcome.action for outcome in outcomes] == ["create", "create", "update"]
    assert outcomes[1].keeper_uid == "R_REPORT"
    assert outcomes[2].details["role"] == "content_manager"


def test_keeper_drive_file_create_retries_root_when_folder_key_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    def create_record(_params: object, **kwargs: Any) -> str:
        calls.append(dict(kwargs))
        if kwargs["folder_uid"] == "F_ROOT":
            raise ValueError(
                "Folder key not found for folder F_ROOT. Try running 'sync-down' first."
            )
        return "R_REPORT"

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_args, **_kwargs: "F_ROOT",
        create_record=create_record,
    )
    plan = _plan(
        _change(ChangeKind.CREATE, "drive.root", "keeper_drive_folder", after={"name": "Root"}),
        _change(
            ChangeKind.CREATE,
            "drive.report",
            "keeper_drive_file",
            after={"name": "Report.pdf", "folder_uid_ref": "keeper-drive:folders:drive.root"},
        ),
    )

    with pytest.raises(CapabilityError, match="refusing to fall back to vault root"):
        _Provider().apply_keeper_drive_m_plan(plan, dry_run=False)

    assert calls == [
        {"title": "Report.pdf", "record_type": "file", "folder_uid": "F_ROOT"},
    ]


def test_keeper_drive_share_missing_api_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_args, **_kwargs: "F_ROOT",
        create_record=lambda *_args, **_kwargs: "R_REPORT",
    )
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "drive.share",
            "keeper_drive_share",
            after={
                "file_uid_ref": "keeper-drive:files:drive.report",
                "grantee": "analyst@example.com",
                "permission": "read",
            },
        ),
    )

    with pytest.raises(CapabilityError, match="share_record_v3"):
        _Provider().apply_keeper_drive_m_plan(plan, dry_run=False)


def test_keeper_drive_manifest_scoped_readback_noop_and_share_update() -> None:
    manifest = KeeperDriveManifestV1.model_validate(
        {
            "schema": "keeper-drive.v1",
            "folders": [{"uid_ref": "drive.root", "name": "Root"}],
            "files": [
                {
                    "uid_ref": "drive.report",
                    "name": "Report.pdf",
                    "folder_uid_ref": "keeper-drive:folders:drive.root",
                    "source_path": "local/report.pdf",
                    "content_hash": "sha256:abc",
                }
            ],
            "shares": [
                {
                    "uid_ref": "drive.share",
                    "file_uid_ref": "keeper-drive:files:drive.report",
                    "grantee": "analyst@example.com",
                    "permission": "write",
                }
            ],
        }
    )
    live = {
        "folders": [{"uid_ref": "drive.root", "keeper_uid": "F_ROOT", "name": "Root"}],
        "files": [
            {
                "uid_ref": "drive.report",
                "keeper_uid": "R_REPORT",
                "name": "Report.pdf",
                "folder_uid_ref": "keeper-drive:folders:drive.root",
            }
        ],
        "shares": [
            {
                "uid_ref": "drive.share",
                "keeper_uid": "R_REPORT",
                "file_uid_ref": "keeper-drive:files:drive.report",
                "grantee": "analyst@example.com",
                "permission": "read",
            }
        ],
    }

    changes = compute_keeper_drive_diff(manifest, live, manifest_name="drive")

    assert [change.kind for change in changes] == [
        ChangeKind.NOOP,
        ChangeKind.NOOP,
        ChangeKind.UPDATE,
    ]
    assert changes[0].keeper_uid == "F_ROOT"
    assert changes[1].after["source_path"] == "local/report.pdf"
    assert changes[1].before == {
        "uid_ref": "drive.report",
        "name": "Report.pdf",
        "folder_uid_ref": "keeper-drive:folders:drive.root",
    }
    assert changes[2].before["permission"] == "read"
    assert changes[2].after["permission"] == "write"


def test_keeper_drive_noop_if_applied_fixture_stays_noop() -> None:
    manifest = KeeperDriveManifestV1.model_validate(
        {
            "schema": "keeper-drive.v1",
            "folders": [{"uid_ref": "drive.root", "name": "Root"}],
            "files": [
                {
                    "uid_ref": "drive.report",
                    "name": "Report.pdf",
                    "folder_uid_ref": "keeper-drive:folders:drive.root",
                }
            ],
        }
    )
    live = {
        "folders": [
            {
                "uid_ref": "drive.root",
                "keeper_uid": "F_ROOT",
                "name": "Root",
                "_noop_if_applied": True,
            }
        ],
        "files": [
            {
                "uid_ref": "drive.report",
                "keeper_uid": "R_REPORT",
                "name": "Report.pdf",
                "folder_uid_ref": "keeper-drive:folders:drive.root",
                "_noop_if_applied": True,
            }
        ],
        "shares": [],
    }

    changes = compute_keeper_drive_diff(manifest, live, manifest_name="drive")

    assert [change.kind for change in changes] == [ChangeKind.NOOP, ChangeKind.NOOP]


def test_keeper_drive_discover_manifest_scoped_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any]] = []

    def sync_down(params: object) -> None:
        calls.append(("sync", params))

    def resolve_folder(_params: object, identifier: str) -> str | None:
        if identifier in {"drive.root", "Root"}:
            return "F_ROOT"
        return None

    def resolve_record(_params: object, identifier: str) -> str | None:
        if identifier in {"drive.report", "Report.pdf"}:
            return "R_REPORT"
        return None

    def get_record_accesses(_params: object, record_uids: list[str]) -> dict[str, Any]:
        calls.append(("access", record_uids))
        return {
            "record_accesses": [
                {
                    "record_uid": "R_REPORT",
                    "accessor_name": "analyst@example.com",
                    "access_role_type": 4,
                }
            ]
        }

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_args, **_kwargs: "F_ROOT",
        create_record=lambda *_args, **_kwargs: "R_REPORT",
        resolve_folder=resolve_folder,
        resolve_record=resolve_record,
        get_record_accesses=get_record_accesses,
        sync_down=sync_down,
    )
    manifest = KeeperDriveManifestV1.model_validate(
        {
            "schema": "keeper-drive.v1",
            "folders": [{"uid_ref": "drive.root", "name": "Root"}],
            "files": [
                {
                    "uid_ref": "drive.report",
                    "name": "Report.pdf",
                    "folder_uid_ref": "keeper-drive:folders:drive.root",
                }
            ],
            "shares": [
                {
                    "uid_ref": "drive.share",
                    "file_uid_ref": "keeper-drive:files:drive.report",
                    "grantee": "analyst@example.com",
                    "permission": "write",
                }
            ],
        }
    )

    params = types.SimpleNamespace(
        nested_share_folders={"F_ROOT": {"name": "Root", "parent_uid": None}},
        nested_share_record_data={"R_REPORT": {"data_json": {"title": "Report.pdf"}}},
        nested_share_folder_records={"F_ROOT": {"R_REPORT"}},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params
    snapshot = provider.discover_keeper_drive(manifest)

    assert calls == [("sync", params), ("access", ["R_REPORT"])]
    assert snapshot == {
        "folders": [
            {
                "uid_ref": "drive.root",
                "keeper_uid": "F_ROOT",
                "name": "Root",
                "parent_folder_uid_ref": "",
            }
        ],
        "files": [
            {
                "uid_ref": "drive.report",
                "keeper_uid": "R_REPORT",
                "name": "Report.pdf",
                "folder_uid_ref": "keeper-drive:folders:drive.root",
            }
        ],
        "shares": [
            {
                "uid_ref": "drive.share",
                "keeper_uid": "R_REPORT",
                "file_uid_ref": "keeper-drive:files:drive.report",
                "grantee": "analyst@example.com",
                "permission": "write",
            }
        ],
    }


def test_keeper_drive_folder_create_failure_wraps_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def create_folder(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("drive denied")

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=lambda *_args, **_kwargs: None,
    )
    plan = _plan(
        _change(ChangeKind.CREATE, "drive.root", "keeper_drive_folder", after={"name": "Root"})
    )

    with pytest.raises(CapabilityError, match="folder create failed") as exc_info:
        _Provider().apply_keeper_drive_m_plan(plan, dry_run=False)

    assert exc_info.value.uid_ref == "drive.root"
    assert exc_info.value.next_action == "verify Commander session has KeeperDrive write access"


def test_keeper_drive_live_delete_share_file_and_folder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, Any]] = []
    rec_uid = "DriveRecordUid00000001"
    fld_uid = "DriveFolderUid00000001"

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_args, **_kwargs: fld_uid,
        create_record=lambda *_args, **_kwargs: rec_uid,
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    drive.unshare_record_v3 = lambda params, **kwargs: (  # type: ignore[attr-defined]
        calls.append(("unshare", {"params": params, **kwargs})) or {"success": True}
    )
    drive.remove_record_v3 = lambda params, removals, **_kwargs: (  # type: ignore[attr-defined]
        calls.append(("remove_record", {"params": params, "removals": removals}))
        or {"confirmed": True}
    )
    drive.remove_folder_v3 = lambda params, removals, **_kwargs: (  # type: ignore[attr-defined]
        calls.append(("remove_folder", {"params": params, "removals": removals}))
        or {"confirmed": True}
    )

    plan = _plan(
        _change(
            ChangeKind.DELETE,
            "drive.share",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            before={"file_uid_ref": "drive.report", "grantee": "analyst@example.com"},
        ),
        _change(
            ChangeKind.DELETE,
            "drive.report",
            "keeper_drive_file",
            keeper_uid=rec_uid,
            before={"name": "Report.pdf"},
        ),
        _change(
            ChangeKind.DELETE,
            "drive.root",
            "keeper_drive_folder",
            keeper_uid=fld_uid,
            before={"name": "Root"},
        ),
    )
    plan.allow_delete = True

    owned_params = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
        nested_share_folders={fld_uid: {"name": "Root", "is_owner": True}},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: owned_params
    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)

    assert [outcome.action for outcome in outcomes] == ["delete", "delete", "delete"]
    assert calls == [
        (
            "unshare",
            {
                "params": owned_params,
                "record_uid": rec_uid,
                "recipient_email": "analyst@example.com",
            },
        ),
        (
            "remove_record",
            {
                "params": owned_params,
                "removals": [{"record_uid": rec_uid, "operation_type": "owner-trash"}],
            },
        ),
        (
            "remove_folder",
            {
                "params": owned_params,
                "removals": [{"folder_uid": fld_uid, "operation_type": "folder-trash"}],
            },
        ),
    ]


def test_drive_readback_does_not_echo_desired_names_or_locations(monkeypatch):
    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *a, **k: "F",
        create_record=lambda *a, **k: "R",
        resolve_folder=lambda p, i: "F",
        resolve_record=lambda p, i: "R",
    )
    params = types.SimpleNamespace(
        nested_share_folders={"F": {"name": "Actual Folder", "parent_uid": "ACTUAL_PARENT"}},
        nested_share_record_data={"R": {"data_json": {"title": "Actual File"}}},
        nested_share_folder_records={"ACTUAL_LOCATION": {"R"}},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params
    source = {
        "folders": [
            {
                "uid_ref": "folder",
                "name": "Desired Folder",
                "parent_folder_uid_ref": "keeper-drive:folders:desired-parent",
            }
        ],
        "files": [
            {
                "uid_ref": "file",
                "name": "Desired File",
                "folder_uid_ref": "keeper-drive:folders:folder",
            }
        ],
    }
    live = provider.discover_keeper_drive(source)
    assert live["folders"][0]["name"] == "Actual Folder"
    assert live["folders"][0]["parent_folder_uid_ref"] == "keeper-drive:folders:ACTUAL_PARENT"
    assert live["files"][0]["name"] == "Actual File"
    assert live["files"][0]["folder_uid_ref"] == "keeper-drive:folders:ACTUAL_LOCATION"
