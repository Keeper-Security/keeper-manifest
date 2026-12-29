"""keeper-drive.v1 Commander apply coverage."""

from __future__ import annotations

import importlib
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
    root_uid = "DriveFolderRoot0000001"
    child_uid = "DriveFolderChild000001"
    report_uid = "DriveRecordReport00001"
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        nested_share_folders={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
        record_owner_cache={},
    )
    pending_folders: dict[str, dict[str, Any]] = {}
    pending_records: dict[str, dict[str, Any]] = {}
    pending_record_data: dict[str, dict[str, Any]] = {}
    pending_memberships: dict[str, set[str]] = {}
    pending_owners: dict[str, Any] = {}

    def create_folder(params: object, **kwargs: Any) -> Any:
        calls.append(("folder", {"params": params, **kwargs}))
        if kwargs["folder_name"] == "Root":
            pending_folders[root_uid] = {
                "name": "Root",
                "parent_uid": None,
                "folder_type": 1,
                "is_owner": True,
            }
            return {"folder_uid": root_uid, "status": "SUCCESS", "success": True}
        pending_folders[child_uid] = {
            "name": "Child",
            "parent_uid": kwargs["parent_uid"],
            "folder_type": 1,
            "is_owner": True,
        }
        return {"folder_uid": child_uid, "status": "SUCCESS", "success": True}

    def create_record(params: object, **kwargs: Any) -> Any:
        calls.append(("record", {"params": params, **kwargs}))
        pending_records[report_uid] = {"record_uid": report_uid}
        pending_record_data[report_uid] = {
            "data_json": {"type": kwargs["record_type"], "title": kwargs["title"]}
        }
        if kwargs["folder_uid"]:
            pending_memberships.setdefault(kwargs["folder_uid"], set()).add(report_uid)
        pending_owners[report_uid] = types.SimpleNamespace(owner=True)
        return {"record_uid": report_uid, "status": "RS_SUCCESS", "success": True}

    def sync_down(params: Any) -> None:
        calls.append(("sync", {"params": params}))
        params.nested_share_folders = dict(pending_folders)
        params.nested_share_records = dict(pending_records)
        params.nested_share_record_data = dict(pending_record_data)
        params.nested_share_folder_records = {k: set(v) for k, v in pending_memberships.items()}
        params.record_owner_cache = dict(pending_owners)

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=create_record,
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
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

    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)

    assert calls == [
        ("folder", {"params": params_obj, "folder_name": "Root", "parent_uid": None}),
        ("sync", {"params": params_obj}),
        ("folder", {"params": params_obj, "folder_name": "Child", "parent_uid": root_uid}),
        ("sync", {"params": params_obj}),
        (
            "record",
            {
                "params": params_obj,
                "title": "Report.pdf",
                "record_type": "file",
                "folder_uid": child_uid,
            },
        ),
        ("sync", {"params": params_obj}),
    ]
    assert [outcome.keeper_uid for outcome in outcomes] == [root_uid, child_uid, report_uid]
    assert outcomes[2].details["note"].startswith("file content")


def test_keeper_drive_live_share_create_and_permission_update(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    fld_uid = "DriveFolderUid00000001"
    rec_uid = "DriveRecordReport00001"
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        nested_share_folders={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
        record_owner_cache={},
    )
    pending_record: dict[str, Any] = {}

    def create_folder(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {"folder_uid": fld_uid, "status": "SUCCESS", "success": True}

    def create_record(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        pending_record["ready"] = True
        pending_record["folder_uid"] = kwargs["folder_uid"]
        pending_record["title"] = kwargs["title"]
        return {"record_uid": rec_uid, "status": "RS_SUCCESS", "success": True}

    def sync_down(params: Any) -> None:
        if pending_record.get("ready"):
            params.nested_share_records[rec_uid] = {"record_uid": rec_uid}
            params.nested_share_record_data[rec_uid] = {
                "data_json": {"type": "file", "title": pending_record["title"]}
            }
            params.nested_share_folder_records[pending_record["folder_uid"]] = {rec_uid}
            params.record_owner_cache[rec_uid] = types.SimpleNamespace(owner=True)

    def share_record(params: object, **kwargs: Any) -> dict[str, Any]:
        calls.append(("share", {"params": params, **kwargs}))
        access_rows.append(
            _direct_user_access(
                kwargs["record_uid"], kwargs["recipient_email"], kwargs["access_role_type"]
            )
        )
        return _share_ok(kwargs["record_uid"])

    def update_record_share(params: object, **kwargs: Any) -> dict[str, Any]:
        calls.append(("update", {"params": params, **kwargs}))
        access_rows.append(
            _direct_user_access(
                kwargs["record_uid"], kwargs["recipient_email"], kwargs["access_role_type"]
            )
        )
        return _share_ok(kwargs["record_uid"])

    access_rows: list[dict[str, Any]] = []

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=create_record,
        share_record=share_record,
        update_record_share=update_record_share,
        get_record_accesses=lambda *_a, **_k: {
            "record_accesses": list(access_rows),
            "forbidden_records": [],
        },
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "drive.report",
            "keeper_drive_file",
            after={"name": "Report.pdf", "folder_uid_ref": fld_uid},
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

    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)

    assert calls == [
        (
            "share",
            {
                "params": params_obj,
                "record_uid": rec_uid,
                "recipient_email": "analyst@example.com",
                "access_role_type": 2,
            },
        ),
        (
            "update",
            {
                "params": params_obj,
                "record_uid": rec_uid,
                "recipient_email": "writer@example.com",
                "access_role_type": 4,
            },
        ),
    ]
    assert [outcome.action for outcome in outcomes] == ["create", "create", "update"]
    assert outcomes[1].keeper_uid == rec_uid
    assert outcomes[2].details["role"] == "content_manager"


def test_keeper_drive_file_create_retries_root_when_folder_key_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []
    root_uid = "DriveFolderRoot0000001"
    rec_uid = "DriveRecordReport00001"
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        nested_share_folders={},
    )

    def create_folder(_params: object, **kwargs: Any) -> dict[str, Any]:
        return {"folder_uid": root_uid, "status": "SUCCESS", "success": True}

    def sync_down(params: Any) -> None:
        params.nested_share_folders = {
            root_uid: {"name": "Root", "parent_uid": None, "folder_type": 1, "is_owner": True}
        }

    def create_record(_params: object, **kwargs: Any) -> dict[str, Any]:
        calls.append(dict(kwargs))
        if kwargs["folder_uid"] == root_uid:
            raise ValueError(
                f"Folder key not found for folder {root_uid}. Try running 'sync-down' first."
            )
        return {"record_uid": rec_uid, "status": "RS_SUCCESS", "success": True}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=create_record,
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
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
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)

    assert calls == [
        {"title": "Report.pdf", "record_type": "file", "folder_uid": root_uid},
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

    owned_params = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
        nested_share_folders={fld_uid: {"name": "Root", "is_owner": True}},
        nested_share_records={rec_uid: {"record_uid": rec_uid}},
        nested_share_folder_records={fld_uid: {rec_uid}},
    )
    removed_records: set[str] = set()
    removed_folders: set[str] = set()

    def _sync_after_delete(params: Any) -> None:
        for uid in removed_records:
            params.nested_share_records.pop(uid, None)
            for members in params.nested_share_folder_records.values():
                members.discard(uid)
        for uid in removed_folders:
            params.nested_share_folders.pop(uid, None)

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_args, **_kwargs: fld_uid,
        create_record=lambda *_args, **_kwargs: rec_uid,
        get_record_accesses=lambda *_args, **_kwargs: {
            "record_accesses": [],
            "forbidden_records": [],
        },
        sync_down=_sync_after_delete,
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    drive.unshare_record_v3 = lambda params, **kwargs: (  # type: ignore[attr-defined]
        calls.append(("unshare", {"params": params, **kwargs}))
        or {**_share_ok(kwargs["record_uid"]), "direct_share_revoked": True}
    )
    drive.remove_record_v3 = lambda params, removals, **_kwargs: (  # type: ignore[attr-defined]
        calls.append(("remove_record", {"params": params, "removals": removals}))
        or removed_records.add(removals[0]["record_uid"])
        or {
            "confirmed": True,
            "preview_results": [
                {"record_uid": removals[0]["record_uid"], "status": "REMOVE_STATUS_SUCCESS"}
            ],
        }
    )
    drive.remove_folder_v3 = lambda params, removals, **_kwargs: (  # type: ignore[attr-defined]
        calls.append(("remove_folder", {"params": params, "removals": removals}))
        or removed_folders.add(removals[0]["folder_uid"])
        or {
            "confirmed": True,
            "preview_results": [
                {"folder_uid": removals[0]["folder_uid"], "status": "REMOVE_STATUS_SUCCESS"}
            ],
        }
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
                "removals": [
                    {
                        "record_uid": rec_uid,
                        "folder_uid": fld_uid,
                        "operation_type": "owner-trash",
                    }
                ],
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


def _share_ok(record_uid: str, *, status: str = "SUCCESS", pending: bool = False) -> dict[str, Any]:
    return {
        "success": True,
        "results": [
            {
                "record_uid": record_uid,
                "recipient_uid": "RecipientUid0000000001",
                "status": status,
                "message": "",
                "success": True,
                "pending": pending,
            }
        ],
    }


def _direct_user_access(record_uid: str, grantee: str, role_type: int) -> dict[str, Any]:
    return {
        "record_uid": record_uid,
        "accessor_name": grantee,
        "access_type": "AT_USER",
        "owner": False,
        "inherited": False,
        "denied_access": False,
        "access_role_type": role_type,
    }


@pytest.mark.parametrize("operation", ["grant", "update", "revoke"])
def test_c404_empty_share_statuses_rejected_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    """Negative holdout for C404: empty Commander v3 share statuses must fail closed."""
    from keepercommander.nested_share_folder import record_api
    from keepercommander.proto import record_sharing_pb2

    # Import sync_down after record_api to avoid Commander's circular import.
    sd_mod = importlib.import_module("keepercommander.sync_down")

    rec_uid = "DriveRecordUid00000001"
    fld_uid = "DriveFolderUid00000001"
    grantee = "analyst@example.com"

    monkeypatch.setattr(
        record_api.api, "communicate_rest", lambda *a, **k: record_sharing_pb2.Response()
    )
    monkeypatch.setattr(
        record_api, "_build_share_permissions", lambda *a, **k: record_sharing_pb2.Permissions()
    )
    monkeypatch.setattr(
        record_api, "_build_revoke_permission", lambda *a, **k: record_sharing_pb2.Permissions()
    )
    monkeypatch.setattr(
        record_api, "get_record_from_cache", lambda *a, **k: {"record_uid": rec_uid}
    )
    monkeypatch.setattr(sd_mod, "sync_down", lambda *a, **k: None)

    readback_calls: list[list[str]] = []

    def get_accesses(_params: object, uids: list[str]) -> dict[str, Any]:
        readback_calls.append(list(uids))
        return {"record_accesses": [], "forbidden_records": []}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: fld_uid,
        create_record=lambda *_a, **_k: rec_uid,
        share_record=lambda params, **kw: record_api.share_record_v3(params, **kw),
        update_record_share=lambda params, **kw: record_api.update_record_share_v3(params, **kw),
        get_record_accesses=get_accesses,
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    drive.unshare_record_v3 = lambda params, **kw: record_api.unshare_record_v3(params, **kw)  # type: ignore[attr-defined]

    owned_params = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
        nested_share_folders={fld_uid: {"name": "Root", "is_owner": True}},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: owned_params

    if operation == "grant":
        change = _change(
            ChangeKind.CREATE,
            "drive.share",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            after={"file_uid_ref": rec_uid, "grantee": grantee, "permission": "read"},
        )
        plan = _plan(change)
    elif operation == "update":
        change = _change(
            ChangeKind.UPDATE,
            "drive.share",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            before={"file_uid_ref": rec_uid, "grantee": grantee, "permission": "read"},
            after={"file_uid_ref": rec_uid, "grantee": grantee, "permission": "write"},
        )
        plan = _plan(change)
    else:
        change = _change(
            ChangeKind.DELETE,
            "drive.share",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            before={"file_uid_ref": rec_uid, "grantee": grantee},
        )
        plan = _plan(change)
        plan.allow_delete = True

    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert readback_calls == []


@pytest.mark.parametrize(
    ("case", "bad_status"),
    [
        ("missing_results", {"success": True}),
        ("wrong_record_uid", _share_ok("OtherRecordUid00000009")),
        (
            "missing_record_uid",
            {"success": True, "results": [{"status": "SUCCESS", "success": True}]},
        ),
        (
            "non_bool_row_success",
            {
                "success": True,
                "results": [
                    {"record_uid": "DriveRecordUid00000001", "status": "SUCCESS", "success": 1}
                ],
            },
        ),
        (
            "error_status_with_true_flag",
            {
                "success": True,
                "results": [
                    {
                        "record_uid": "DriveRecordUid00000001",
                        "status": "ACCESS_DENIED",
                        "success": True,
                    }
                ],
            },
        ),
        (
            "extra_wrong_uid_row",
            {
                "success": True,
                "results": [
                    _share_ok("DriveRecordUid00000001")["results"][0],
                    _share_ok("OtherRecordUid00000009")["results"][0],
                ],
            },
        ),
    ],
)
def test_c404_malformed_per_row_share_status_rejected(
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    bad_status: dict[str, Any],
) -> None:
    rec_uid = "DriveRecordUid00000001"
    fld_uid = "DriveFolderUid00000001"
    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: fld_uid,
        create_record=lambda *_a, **_k: rec_uid,
        share_record=lambda *_a, **_k: bad_status,
        get_record_accesses=lambda *_a, **_k: {
            "record_accesses": [_direct_user_access(rec_uid, "analyst@example.com", 2)],
            "forbidden_records": [],
        },
    )
    owned_params = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: owned_params
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            f"drive.share.{case}",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            after={"file_uid_ref": rec_uid, "grantee": "analyst@example.com", "permission": "read"},
        )
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)


def test_c404_revoke_rejects_pending_accept_status(monkeypatch: pytest.MonkeyPatch) -> None:
    rec_uid = "DriveRecordUid00000001"
    fld_uid = "DriveFolderUid00000001"
    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: fld_uid,
        create_record=lambda *_a, **_k: rec_uid,
        get_record_accesses=lambda *_a, **_k: {"record_accesses": [], "forbidden_records": []},
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    drive.unshare_record_v3 = lambda *_a, **_k: _share_ok(  # type: ignore[attr-defined]
        rec_uid, status="PENDING_ACCEPT", pending=True
    )
    owned_params = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: owned_params
    plan = _plan(
        _change(
            ChangeKind.DELETE,
            "drive.share",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            before={"file_uid_ref": rec_uid, "grantee": "analyst@example.com"},
        )
    )
    plan.allow_delete = True
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)


@pytest.mark.parametrize(
    "readback_kind",
    [
        "missing_row",
        "wrong_role",
        "team_access_only",
        "inherited_only",
        "missing_getter",
        "getter_raises",
        "forbidden_record",
        "missing_list",
    ],
)
def test_c404_grant_post_status_readback_fails_closed_without_retry(
    monkeypatch: pytest.MonkeyPatch,
    readback_kind: str,
) -> None:
    rec_uid = "DriveRecordUid00000001"
    fld_uid = "DriveFolderUid00000001"
    grantee = "analyst@example.com"
    mutate_calls = 0

    def share_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal mutate_calls
        mutate_calls += 1
        return _share_ok(rec_uid)

    def get_accesses(_params: object, _uids: list[str]) -> Any:
        if readback_kind == "missing_row":
            return {"record_accesses": [], "forbidden_records": []}
        if readback_kind == "wrong_role":
            return {
                "record_accesses": [_direct_user_access(rec_uid, grantee, 4)],
                "forbidden_records": [],
            }
        if readback_kind == "team_access_only":
            row = _direct_user_access(rec_uid, grantee, 2)
            row["access_type"] = "AT_TEAM"
            return {"record_accesses": [row], "forbidden_records": []}
        if readback_kind == "inherited_only":
            row = _direct_user_access(rec_uid, grantee, 2)
            row["inherited"] = True
            return {"record_accesses": [row], "forbidden_records": []}
        if readback_kind == "getter_raises":
            raise RuntimeError("transient readback failure")
        if readback_kind == "forbidden_record":
            return {
                "record_accesses": [_direct_user_access(rec_uid, grantee, 2)],
                "forbidden_records": [rec_uid],
            }
        if readback_kind == "missing_list":
            return {"forbidden_records": []}
        raise AssertionError(readback_kind)

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: fld_uid,
        create_record=lambda *_a, **_k: rec_uid,
        share_record=share_record,
        get_record_accesses=None if readback_kind == "missing_getter" else get_accesses,
    )
    owned_params = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: owned_params
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "drive.share",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            after={"file_uid_ref": rec_uid, "grantee": grantee, "permission": "read"},
        )
    )
    with pytest.raises(CapabilityError, match="uncertain|get_record_accesses_v3"):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert mutate_calls == 1


@pytest.mark.parametrize(
    "readback_kind",
    [
        "direct_still_present",
        "missing_access_type",
        "getter_raises",
    ],
)
def test_c404_revoke_post_status_readback_fails_closed_without_retry(
    monkeypatch: pytest.MonkeyPatch,
    readback_kind: str,
) -> None:
    rec_uid = "DriveRecordUid00000001"
    fld_uid = "DriveFolderUid00000001"
    grantee = "analyst@example.com"
    mutate_calls = 0

    def unshare_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal mutate_calls
        mutate_calls += 1
        return {**_share_ok(rec_uid), "direct_share_revoked": True}

    def get_accesses(_params: object, _uids: list[str]) -> Any:
        if readback_kind == "direct_still_present":
            return {
                "record_accesses": [_direct_user_access(rec_uid, grantee, 2)],
                "forbidden_records": [],
            }
        if readback_kind == "missing_access_type":
            row = _direct_user_access(rec_uid, grantee, 2)
            row["access_type"] = ""
            return {"record_accesses": [row], "forbidden_records": []}
        if readback_kind == "getter_raises":
            raise RuntimeError("readback timeout")
        raise AssertionError(readback_kind)

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: fld_uid,
        create_record=lambda *_a, **_k: rec_uid,
        get_record_accesses=get_accesses,
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    drive.unshare_record_v3 = unshare_record  # type: ignore[attr-defined]
    owned_params = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: owned_params
    plan = _plan(
        _change(
            ChangeKind.DELETE,
            "drive.share",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            before={"file_uid_ref": rec_uid, "grantee": grantee},
        )
    )
    plan.allow_delete = True
    with pytest.raises(CapabilityError, match="uncertain"):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert mutate_calls == 1


def test_c404_revoke_allows_inherited_or_denied_row_only(monkeypatch: pytest.MonkeyPatch) -> None:
    rec_uid = "DriveRecordUid00000001"
    fld_uid = "DriveFolderUid00000001"
    grantee = "analyst@example.com"
    inherited_row = {**_direct_user_access(rec_uid, grantee, 2), "inherited": True}
    denied_row = {**_direct_user_access(rec_uid, grantee, 2), "denied_access": True}
    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: fld_uid,
        create_record=lambda *_a, **_k: rec_uid,
        get_record_accesses=lambda *_a, **_k: {
            "record_accesses": [inherited_row, denied_row],
            "forbidden_records": [],
        },
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    drive.unshare_record_v3 = lambda *_a, **_k: {  # type: ignore[attr-defined]
        **_share_ok(rec_uid),
        "direct_share_revoked": True,
    }
    owned_params = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: owned_params
    plan = _plan(
        _change(
            ChangeKind.DELETE,
            "drive.share",
            "keeper_drive_share",
            keeper_uid=rec_uid,
            before={"file_uid_ref": rec_uid, "grantee": grantee},
        )
    )
    plan.allow_delete = True
    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert len(outcomes) == 1
    assert outcomes[0].action == "delete"
    assert outcomes[0].observed is True


# ---------------------------------------------------------------------------
# C405 negative holdouts: create_folder_v3 / create_record_v3 / remove_*_v3
# ---------------------------------------------------------------------------


def test_c405_failed_create_status_rejected_without_caching_or_dependent_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exact C405 repro: explicit success=False with generated UIDs must fail closed."""
    sync_calls = 0
    rec_calls = 0

    def sync_down(_params: object) -> None:
        nonlocal sync_calls
        sync_calls += 1

    def create_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal rec_calls
        rec_calls += 1
        return {"record_uid": "R" * 22, "status": "RS_ERROR", "success": False}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: {
            "folder_uid": "F" * 22,
            "status": "FOLDER_ADD_FAILED",
            "success": False,
        },
        create_record=create_record,
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: types.SimpleNamespace(user="owner@example.com")
    folder_and_file = _plan(
        _change(ChangeKind.CREATE, "f1", "keeper_drive_folder", after={"name": "Docs"}),
        _change(
            ChangeKind.CREATE,
            "r1",
            "keeper_drive_file",
            after={"name": "a.pdf", "folder_uid_ref": "f1"},
        ),
    )
    with pytest.raises(CapabilityError, match="FOLDER_ADD_FAILED"):
        provider.apply_keeper_drive_m_plan(folder_and_file, dry_run=False)
    assert sync_calls == 0
    assert rec_calls == 0

    file_only = _plan(
        _change(
            ChangeKind.CREATE,
            "r1",
            "keeper_drive_file",
            after={"name": "a.pdf", "folder_uid_ref": "F" * 22},
        )
    )
    with pytest.raises(CapabilityError, match="RS_ERROR"):
        provider.apply_keeper_drive_m_plan(file_only, dry_run=False)
    assert sync_calls == 0
    assert rec_calls == 1


@pytest.mark.parametrize(
    "bad_result",
    [
        None,
        "F" * 22,
        types.SimpleNamespace(folder_uid="F" * 22, status="SUCCESS", success=True),
        {"folder_uid": "F" * 22, "status": "SUCCESS", "success": 1},
        {"folder_uid": "F" * 22, "status": "BAD_REQUEST", "success": True},
        {"folder_uid": "F" * 22, "success": True},
        {"folder_uid": "F_ROOT", "status": "SUCCESS", "success": True},
        {"uid": "F" * 22, "status": "SUCCESS", "success": True},
        {"folder_uid": "", "status": "SUCCESS", "success": True},
    ],
)
def test_c405_create_folder_rejects_malformed_or_non_success_results(
    monkeypatch: pytest.MonkeyPatch,
    bad_result: Any,
) -> None:
    sync_calls = 0

    def sync_down(_params: object) -> None:
        nonlocal sync_calls
        sync_calls += 1

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: bad_result,
        create_record=lambda *_a, **_k: pytest.fail("must not call create_record_v3"),
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: types.SimpleNamespace(user="owner@example.com")
    plan = _plan(_change(ChangeKind.CREATE, "f1", "keeper_drive_folder", after={"name": "Docs"}))
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert sync_calls == 0


@pytest.mark.parametrize(
    "bad_result",
    [
        None,
        "R" * 22,
        types.SimpleNamespace(record_uid="R" * 22, status="RS_SUCCESS", success=True),
        {"record_uid": "R" * 22, "status": "RS_SUCCESS", "success": 1},
        {"record_uid": "R" * 22, "status": "SUCCESS", "success": True},
        {"record_uid": "R" * 22, "success": True},
        {"record_uid": "R_REPORT", "status": "RS_SUCCESS", "success": True},
        {"uid": "R" * 22, "status": "RS_SUCCESS", "success": True},
        {"record_uid": "", "status": "RS_SUCCESS", "success": True},
    ],
)
def test_c405_create_record_rejects_malformed_or_non_success_results(
    monkeypatch: pytest.MonkeyPatch,
    bad_result: Any,
) -> None:
    sync_calls = 0

    def sync_down(_params: object) -> None:
        nonlocal sync_calls
        sync_calls += 1

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("must not call create_folder_v3"),
        create_record=lambda *_a, **_k: bad_result,
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: types.SimpleNamespace(user="owner@example.com")
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "r1",
            "keeper_drive_file",
            after={"name": "a.pdf", "folder_uid_ref": "F" * 22},
        )
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert sync_calls == 0


@pytest.mark.parametrize(
    "defect",
    [
        "missing_object",
        "missing_cache",
        "record_collision",
        "wrong_folder_type",
        "wrong_name",
        "wrong_parent",
        "unowned",
        "sync_error",
    ],
)
def test_c405_create_folder_readback_mismatches_fail_closed_without_retry(
    monkeypatch: pytest.MonkeyPatch,
    defect: str,
) -> None:
    fld_uid = "DriveFolderCreated0001"
    parent_uid = "DriveFolderParent00001"
    create_calls = 0
    rec_calls = 0
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        nested_share_folders={},
        nested_share_records={},
    )

    def create_folder(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal create_calls
        create_calls += 1
        return {"folder_uid": fld_uid, "status": "SUCCESS", "success": True}

    def create_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal rec_calls
        rec_calls += 1
        return {"record_uid": "R" * 22, "status": "RS_SUCCESS", "success": True}

    def sync_down(params: Any) -> None:
        if defect == "sync_error":
            raise RuntimeError("sync timeout")
        if defect == "missing_cache":
            params.nested_share_folders = None
            return
        if defect == "missing_object":
            params.nested_share_folders = {}
            return
        meta: dict[str, Any] = {
            "name": "Docs",
            "parent_uid": parent_uid,
            "folder_type": 1,
            "is_owner": True,
        }
        if defect == "record_collision":
            params.nested_share_records = {fld_uid: {"record_uid": fld_uid}}
        elif defect == "wrong_folder_type":
            meta["folder_type"] = 3
        elif defect == "wrong_name":
            meta["name"] = "OtherDocs"
        elif defect == "wrong_parent":
            meta["parent_uid"] = "DriveFolderOther000001"
        elif defect == "unowned":
            meta["is_owner"] = False
        params.nested_share_folders = {fld_uid: meta}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=create_record,
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "f1",
            "keeper_drive_folder",
            after={"name": "Docs", "parent_folder_uid_ref": parent_uid},
        ),
        _change(
            ChangeKind.CREATE,
            "r1",
            "keeper_drive_file",
            after={"name": "a.pdf", "folder_uid_ref": "f1"},
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert create_calls == 1
    assert rec_calls == 0


@pytest.mark.parametrize(
    "defect",
    [
        "missing_object",
        "missing_cache",
        "folder_collision",
        "wrong_record_type",
        "wrong_title",
        "wrong_folder_location",
        "extra_folder_location",
        "unowned",
        "sync_error",
    ],
)
def test_c405_create_record_readback_mismatches_fail_closed_without_retry(
    monkeypatch: pytest.MonkeyPatch,
    defect: str,
) -> None:
    fld_uid = "DriveFolderParent00001"
    rec_uid = "DriveRecordCreated0001"
    create_calls = 0
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        nested_share_folders={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
        record_owner_cache={},
    )

    def create_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal create_calls
        create_calls += 1
        return {"record_uid": rec_uid, "status": "RS_SUCCESS", "success": True}

    def sync_down(params: Any) -> None:
        if defect == "sync_error":
            raise RuntimeError("sync timeout")
        if defect == "missing_cache":
            params.nested_share_records = None
            return
        if defect == "missing_object":
            params.nested_share_records = {}
            return
        params.nested_share_records = {rec_uid: {"record_uid": rec_uid}}
        params.nested_share_record_data = {
            rec_uid: {
                "data_json": {
                    "type": "login" if defect == "wrong_record_type" else "file",
                    "title": "other.pdf" if defect == "wrong_title" else "a.pdf",
                }
            }
        }
        if defect == "folder_collision":
            params.nested_share_folders = {rec_uid: {"name": "Collision"}}
        if defect == "wrong_folder_location":
            params.nested_share_folder_records = {"DriveFolderOther000001": {rec_uid}}
        elif defect == "extra_folder_location":
            params.nested_share_folder_records = {
                fld_uid: {rec_uid},
                "DriveFolderOther000001": {rec_uid},
            }
        else:
            params.nested_share_folder_records = {fld_uid: {rec_uid}}
        params.record_owner_cache = (
            {} if defect == "unowned" else {rec_uid: types.SimpleNamespace(owner=True)}
        )

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("must not call create_folder_v3"),
        create_record=create_record,
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "r1",
            "keeper_drive_file",
            after={"name": "a.pdf", "folder_uid_ref": fld_uid},
        )
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert create_calls == 1


def test_c405_create_record_accepts_sync_py_record_data_owner_account_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from base64 import urlsafe_b64encode

    raw_account = b"account-bytes-16"
    account_uid = urlsafe_b64encode(raw_account).rstrip(b"=").decode()
    fld_uid = "DriveFolderParent00001"
    rec_uid = "DriveRecordCreated0001"
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=raw_account,
        nested_share_folders={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
    )

    def sync_down(params: Any) -> None:
        params.nested_share_records = {rec_uid: {"record_uid": rec_uid}}
        params.nested_share_record_data = {
            rec_uid: {
                "user_account_uid": account_uid,
                "data_json": {"type": "file", "title": "a.pdf"},
            }
        }
        params.nested_share_folder_records = {fld_uid: {rec_uid}}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("must not call create_folder_v3"),
        create_record=lambda *_a, **_k: {
            "record_uid": rec_uid,
            "status": "RS_SUCCESS",
            "success": True,
        },
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "r1",
            "keeper_drive_file",
            after={"name": "a.pdf", "folder_uid_ref": fld_uid},
        )
    )
    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert len(outcomes) == 1
    assert outcomes[0].keeper_uid == rec_uid
    assert outcomes[0].observed is True


@pytest.mark.parametrize("kind", ["file", "folder"])
@pytest.mark.parametrize(
    "defect",
    ["missing_previews", "wrong_preview_uid", "extra_preview", "still_present", "missing_cache"],
)
def test_c405_delete_requires_exact_preview_uid_and_post_sync_absence(
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    defect: str,
) -> None:
    target_uid = "DriveRecordDelete00001" if kind == "file" else "DriveFolderDelete00001"
    other_uid = "DriveOtherUid000000001"
    uid_key = "record_uid" if kind == "file" else "folder_uid"
    calls = 0

    def _remove(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if defect == "missing_previews":
            return {"confirmed": True}
        if defect == "wrong_preview_uid":
            return {
                "confirmed": True,
                "preview_results": [{uid_key: other_uid, "status": "REMOVE_STATUS_SUCCESS"}],
            }
        if defect == "extra_preview":
            return {
                "confirmed": True,
                "preview_results": [
                    {uid_key: target_uid, "status": "REMOVE_STATUS_SUCCESS"},
                    {uid_key: other_uid, "status": "REMOVE_STATUS_SUCCESS"},
                ],
            }
        return {
            "confirmed": True,
            "preview_results": [{uid_key: target_uid, "status": "REMOVE_STATUS_SUCCESS"}],
        }

    def sync_down(params: Any) -> None:
        if calls == 0:
            return
        if defect == "missing_cache":
            if kind == "file":
                params.nested_share_records = None
            else:
                params.nested_share_folders = None
            return
        if defect != "still_present":
            if kind == "file":
                params.nested_share_records.pop(target_uid, None)
                params.nested_share_folder_records = {}
            else:
                params.nested_share_folders.pop(target_uid, None)

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("unexpected"),
        create_record=lambda *_a, **_k: pytest.fail("unexpected"),
        sync_down=sync_down,
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    if kind == "file":
        drive.remove_record_v3 = _remove  # type: ignore[attr-defined]
        change = _change(
            ChangeKind.DELETE,
            "r1",
            "keeper_drive_file",
            keeper_uid=target_uid,
            before={"name": "a.pdf"},
        )
        params_obj = types.SimpleNamespace(
            user="owner@example.com",
            record_owner_cache={target_uid: types.SimpleNamespace(owner=True)},
            nested_share_records={target_uid: {"record_uid": target_uid}},
            nested_share_folder_records={"DriveFolderUid00000001": {target_uid}},
        )
    else:
        drive.remove_folder_v3 = _remove  # type: ignore[attr-defined]
        change = _change(
            ChangeKind.DELETE,
            "f1",
            "keeper_drive_folder",
            keeper_uid=target_uid,
            before={"name": "Docs"},
        )
        params_obj = types.SimpleNamespace(
            user="owner@example.com",
            nested_share_folders={target_uid: {"name": "Docs", "is_owner": True}},
        )

    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(change)
    plan.allow_delete = True
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert calls == 1


def test_c405_real_commander_create_helpers_failed_status_rejected_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Negative holdout against pinned Commander create_folder_v3 and create_record_v3 shapes."""
    from keepercommander.nested_share_folder import folder_api, record_api
    from keepercommander.proto import folder_pb2, record_pb2

    fld_rs = folder_pb2.FolderAddResponse()
    fld_entry = fld_rs.folderAddResults.add()
    fld_entry.status = folder_pb2.ACCESS_DENIED
    fld_entry.message = "denied"

    rec_rs = record_pb2.RecordsModifyResponse()
    rec_entry = rec_rs.records.add()
    rec_entry.status = record_pb2.RS_ACCESS_DENIED
    rec_entry.message = "denied"

    monkeypatch.setattr(
        folder_api, "_prepare_folder_for_creation", lambda *_a, **_k: (object(), b"k" * 32)
    )
    monkeypatch.setattr(folder_api, "folder_add_v3", lambda *_a, **_k: fld_rs)
    monkeypatch.setattr(record_api, "create_record_data_v3", lambda **_k: object())
    monkeypatch.setattr(record_api, "record_add_v3", lambda *_a, **_k: rec_rs)

    sync_calls = 0

    def sync_down(_params: object) -> None:
        nonlocal sync_calls
        sync_calls += 1

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda params, **kw: folder_api.create_folder_v3(params, **kw),
        create_record=lambda params, **kw: record_api.create_record_v3(params, **kw),
        sync_down=sync_down,
    )
    params_obj = types.SimpleNamespace(user="owner@example.com", data_key=b"\x01" * 32)
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj

    folder_plan = _plan(
        _change(ChangeKind.CREATE, "f1", "keeper_drive_folder", after={"name": "D"})
    )
    with pytest.raises(CapabilityError, match="ACCESS_DENIED"):
        provider.apply_keeper_drive_m_plan(folder_plan, dry_run=False)
    assert sync_calls == 0

    file_plan = _plan(
        _change(ChangeKind.CREATE, "r1", "keeper_drive_file", after={"name": "a.pdf"})
    )
    with pytest.raises(CapabilityError, match="RS_ACCESS_DENIED"):
        provider.apply_keeper_drive_m_plan(file_plan, dry_run=False)
    assert sync_calls == 0


# ---------------------------------------------------------------------------
# C409 (Codex 408) holdouts: top-level Keeper Drive root sentinel readback
# ---------------------------------------------------------------------------


def _b64_uid(raw: bytes) -> str:
    from base64 import urlsafe_b64encode

    return urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.mark.parametrize(
    "sentinel_uid",
    [
        "AAAAAAAAAAAAAAAAAPmtNA",  # pinned Commander ROOT_FOLDER_UID
        _b64_uid(b"\x00" * 12 + b"\x01\x02\x03\x04"),  # distinct server root sentinel
    ],
)
def test_c409_top_level_folder_accepts_verified_root_sentinel_and_continues(
    monkeypatch: pytest.MonkeyPatch, sentinel_uid: str
) -> None:
    """Positive holdout: top-level create accepts a verified 12-zero-byte root sentinel."""
    account_bytes = b"\xaa" * 16
    account_uid = _b64_uid(account_bytes)
    fld_uid = "DriveFolderTopLevel001"
    rec_uid = "DriveRecordInTopFld001"
    rec_calls = 0

    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=account_bytes,
        nested_share_folders={},
        nested_share_folder_keys={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
        folder_cache={},
        subfolder_cache={},
        shared_folder_cache={},
    )

    def create_folder(_p: Any, **kw: Any) -> dict[str, Any]:
        assert kw["parent_uid"] is None
        return {"folder_uid": fld_uid, "status": "SUCCESS", "success": True}

    def create_record(_p: Any, **kw: Any) -> dict[str, Any]:
        nonlocal rec_calls
        rec_calls += 1
        assert kw["folder_uid"] == fld_uid
        return {"record_uid": rec_uid, "status": "RS_SUCCESS", "success": True}

    def sync_down(p: Any) -> None:
        p.nested_share_folders[fld_uid] = {
            "name": "TopDocs",
            "parent_uid": sentinel_uid,
            "folder_type": 1,
            "owner_account_uid": account_uid,
        }
        p.nested_share_folder_keys[fld_uid] = [
            {
                "folder_uid": fld_uid,
                "parent_uid": account_uid,
                "key_type": 0,
            }
        ]
        if rec_calls:
            p.nested_share_records[rec_uid] = {
                "record_uid": rec_uid,
                "title": "a.pdf",
                "user_account_uid": account_uid,
            }
            p.nested_share_record_data[rec_uid] = {
                "data_json": {"type": "file", "title": "a.pdf"},
                "user_account_uid": account_uid,
            }
            p.nested_share_folder_records[fld_uid] = {rec_uid}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=create_record,
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(ChangeKind.CREATE, "f1", "keeper_drive_folder", after={"name": "TopDocs"}),
        _change(
            ChangeKind.CREATE,
            "r1",
            "keeper_drive_file",
            after={"name": "a.pdf", "folder_uid_ref": "f1"},
        ),
    )
    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert [o.keeper_uid for o in outcomes] == [fld_uid, rec_uid]
    assert rec_calls == 1


@pytest.mark.parametrize(
    "defect",
    [
        "non_sentinel_parent",
        "all_zero_parent",
        "non_canonical_b64_sentinel",
        "sentinel_in_nsf_cache",
        "sentinel_in_folder_cache",
        "sentinel_in_subfolder_cache",
        "sentinel_in_shared_folder_cache",
        "sentinel_in_folder_keys_cache",
        "missing_folder_keys_cache",
        "empty_folder_keys_entry",
        "missing_account_uid",
        "parent_key_type",
        "bool_key_type",
        "wrong_fk_parent_account",
        "fk_parent_matches_sentinel",
        "mixed_user_and_parent_key",
        "child_folder_rejects_root_sentinel",
    ],
)
def test_c409_root_sentinel_rejects_unverified_or_redirected_parents(
    monkeypatch: pytest.MonkeyPatch, defect: str
) -> None:
    """Negative holdouts: never accept arbitrary, cached, or parent-key-wrapped parents."""
    account_bytes = b"\xaa" * 16
    account_uid = _b64_uid(account_bytes)
    fld_uid = "DriveFolderTopLevel002"
    explicit_parent = "DriveFolderExplicit001"
    sentinel_uid = _b64_uid(b"\x00" * 12 + b"\x05\x06\x07\x08")
    actual_parent = sentinel_uid
    rec_calls = 0

    if defect == "non_sentinel_parent":
        actual_parent = "DriveFolderOther000002"
    elif defect == "all_zero_parent":
        actual_parent = "A" * 22
    elif defect == "non_canonical_b64_sentinel":
        # Flip an unused trailing base64url bit (raw bytes still decode to 12-zero-byte int32)
        actual_parent = sentinel_uid[:-1] + ("B" if sentinel_uid[-1] == "A" else "A")
        if actual_parent == sentinel_uid:
            actual_parent = sentinel_uid[:-1] + "D"

    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=None if defect == "missing_account_uid" else account_bytes,
        nested_share_folders={},
        nested_share_folder_keys={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
        folder_cache={},
        subfolder_cache={},
        shared_folder_cache={},
    )

    def create_folder(*_a: Any, **_k: Any) -> dict[str, Any]:
        return {"folder_uid": fld_uid, "status": "SUCCESS", "success": True}

    def create_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal rec_calls
        rec_calls += 1
        return {"record_uid": "R" * 22, "status": "RS_SUCCESS", "success": True}

    def sync_down(p: Any) -> None:
        p.nested_share_folders[fld_uid] = {
            "name": "TopDocs",
            "parent_uid": actual_parent,
            "folder_type": 1,
            "is_owner": True,
            "owner_account_uid": account_uid,
        }
        fks: list[dict[str, Any]] = [
            {"folder_uid": fld_uid, "parent_uid": account_uid, "key_type": 0}
        ]
        if defect == "sentinel_in_nsf_cache":
            p.nested_share_folders[actual_parent] = {"name": "RealParent"}
        elif defect == "sentinel_in_folder_cache":
            p.folder_cache[actual_parent] = object()
        elif defect == "sentinel_in_subfolder_cache":
            p.subfolder_cache[actual_parent] = {}
        elif defect == "sentinel_in_shared_folder_cache":
            p.shared_folder_cache[actual_parent] = {}
        elif defect == "sentinel_in_folder_keys_cache":
            p.nested_share_folder_keys[actual_parent] = []
        elif defect == "missing_folder_keys_cache":
            p.nested_share_folder_keys = None
            return
        elif defect == "empty_folder_keys_entry":
            fks = []
        elif defect == "parent_key_type":
            fks = [{"folder_uid": fld_uid, "parent_uid": account_uid, "key_type": 1}]
        elif defect == "bool_key_type":
            fks = [{"folder_uid": fld_uid, "parent_uid": account_uid, "key_type": False}]
        elif defect == "wrong_fk_parent_account":
            fks = [{"folder_uid": fld_uid, "parent_uid": _b64_uid(b"\xbb" * 16), "key_type": 0}]
        elif defect == "fk_parent_matches_sentinel":
            fks = [{"folder_uid": fld_uid, "parent_uid": actual_parent, "key_type": 2}]
        elif defect == "mixed_user_and_parent_key":
            fks.append({"folder_uid": fld_uid, "parent_uid": explicit_parent, "key_type": 1})
        p.nested_share_folder_keys[fld_uid] = fks

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=create_folder,
        create_record=create_record,
        sync_down=sync_down,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    after: dict[str, Any] = {"name": "TopDocs"}
    if defect == "child_folder_rejects_root_sentinel":
        after["parent_folder_uid_ref"] = explicit_parent
    plan = _plan(
        _change(ChangeKind.CREATE, "f1", "keeper_drive_folder", after=after),
        _change(
            ChangeKind.CREATE,
            "r1",
            "keeper_drive_file",
            after={"name": "a.pdf", "folder_uid_ref": "f1"},
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert rec_calls == 0


# ---------------------------------------------------------------------------
# C413 holdouts: live file DELETE must send verified exact parent folder_uid
# ---------------------------------------------------------------------------


def test_c413_real_commander_remove_record_v3_requires_exact_parent_folder_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real pinned remove_record_v3 wire holdout: empty/wrong folder_uid -> ACCESS_DENIED."""
    from keepercommander import api as commander_api
    from keepercommander import nested_share_folder as nsf_mod
    from keepercommander import utils as commander_utils
    from keepercommander.proto import remove_pb2

    rec_uid = _b64_uid(b"\x11" * 16)
    fld_uid = _b64_uid(b"\x22" * 16)
    expected_fld_bytes = commander_utils.base64_url_decode(fld_uid)
    seen_requests: list[tuple[int, bytes, bytes]] = []
    removed: set[str] = set()

    def _communicate_rest(_params: object, rq: Any, endpoint: str, rs_type: Any = None) -> Any:
        assert endpoint == "vault/folders/v3/remove_record"
        assert rs_type is remove_pb2.RemoveResponse
        assert len(rq.records) == 1
        rr = rq.records[0]
        seen_requests.append((int(rq.action), bytes(rr.record_uid), bytes(rr.folder_uid)))
        rs = remove_pb2.RemoveResponse()
        item = rs.results.add()
        item.item_uid = rr.record_uid
        item.folder_uid = rr.folder_uid
        if rr.folder_uid == expected_fld_bytes:
            item.status = remove_pb2.REMOVE_STATUS_SUCCESS
            if rq.action == remove_pb2.REMOVE_ACTION_PREVIEW:
                rs.confirmation_token = b"tok-c413"
            elif rq.action == remove_pb2.REMOVE_ACTION_CONFIRM:
                removed.add(commander_utils.base64_url_encode(rr.record_uid))
        else:
            item.status = remove_pb2.REMOVE_STATUS_ACCESS_DENIED
        return rs

    def _sync_down(params: Any) -> None:
        if rec_uid in removed:
            params.nested_share_records.pop(rec_uid, None)
            for members in params.nested_share_folder_records.values():
                members.discard(rec_uid)

    monkeypatch.setattr(commander_api, "communicate_rest", _communicate_rest)
    monkeypatch.setattr(commander_api, "sync_down", _sync_down)
    monkeypatch.setattr(
        nsf_mod,
        "remove_record_v3",
        importlib.import_module("keepercommander.nested_share_folder.removal_api").remove_record_v3,
    )

    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
        nested_share_records={rec_uid: {"record_uid": rec_uid}},
        nested_share_folder_records={fld_uid: {rec_uid}},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.DELETE,
            "drive.report",
            "keeper_drive_file",
            keeper_uid=rec_uid,
            before={"name": "Report.pdf"},
        )
    )
    plan.allow_delete = True

    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert len(outcomes) == 1
    assert outcomes[0].action == "delete"
    assert outcomes[0].observed is True
    assert seen_requests == [
        (
            remove_pb2.REMOVE_ACTION_PREVIEW,
            commander_utils.base64_url_decode(rec_uid),
            expected_fld_bytes,
        ),
        (
            remove_pb2.REMOVE_ACTION_CONFIRM,
            commander_utils.base64_url_decode(rec_uid),
            expected_fld_bytes,
        ),
    ]


@pytest.mark.parametrize(
    "case",
    [
        "missing_memberships_cache",
        "absent_membership",
        "ambiguous_multiple_parents",
        "malformed_parent_uid",
        "planned_folder_uid_mismatch",
        "planned_folder_uid_ref_mismatch_via_plan",
        "planned_folder_uid_ref_native_mismatch",
        "stale_membership_cleared_on_fresh_sync",
    ],
)
def test_c413_file_delete_fails_closed_on_missing_ambiguous_or_mismatched_parent(
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    """C413 negative holdouts: fail closed with zero remove_record_v3 calls."""
    rec_uid = _b64_uid(b"\x31" * 16)
    fld_uid = _b64_uid(b"\x32" * 16)
    fld_uid_2 = _b64_uid(b"\x33" * 16)
    remove_calls = 0

    def _remove(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal remove_calls
        remove_calls += 1
        return {
            "confirmed": True,
            "preview_results": [{"record_uid": rec_uid, "status": "REMOVE_STATUS_SUCCESS"}],
        }

    def _sync_down(params: Any) -> None:
        if case == "stale_membership_cleared_on_fresh_sync":
            params.nested_share_folder_records = {fld_uid: set()}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("unexpected"),
        create_record=lambda *_a, **_k: pytest.fail("unexpected"),
        sync_down=_sync_down,
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    drive.remove_record_v3 = _remove  # type: ignore[attr-defined]

    memberships: Any = {fld_uid: {rec_uid}}
    if case == "missing_memberships_cache":
        memberships = None
    elif case == "absent_membership":
        memberships = {fld_uid: set()}
    elif case == "ambiguous_multiple_parents":
        memberships = {fld_uid: {rec_uid}, fld_uid_2: {rec_uid}}
    elif case == "malformed_parent_uid":
        memberships = {"not-a-uid": {rec_uid}}

    before: dict[str, Any] = {"name": "Report.pdf"}
    extra_changes: list[Change] = []
    if case == "planned_folder_uid_mismatch":
        before["folder_uid"] = fld_uid_2
    elif case == "planned_folder_uid_ref_mismatch_via_plan":
        before["folder_uid_ref"] = "keeper-drive:folders:drive.other"
        extra_changes.append(
            _change(
                ChangeKind.DELETE,
                "drive.other",
                "keeper_drive_folder",
                keeper_uid=fld_uid_2,
                before={"name": "Other"},
            )
        )
    elif case == "planned_folder_uid_ref_native_mismatch":
        before["folder_uid_ref"] = f"keeper-drive:folders:{fld_uid_2}"

    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
        nested_share_records={rec_uid: {"record_uid": rec_uid}},
        nested_share_folder_records=memberships,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.DELETE,
            "drive.report",
            "keeper_drive_file",
            keeper_uid=rec_uid,
            before=before,
        ),
        *extra_changes,
    )
    plan.allow_delete = True

    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert remove_calls == 0


@pytest.mark.parametrize("ref_mode", ["symbolic_plan_ref", "namespaced_native_uid"])
def test_c413_file_delete_succeeds_with_matching_planned_folder_and_no_title_lookup(
    monkeypatch: pytest.MonkeyPatch,
    ref_mode: str,
) -> None:
    """Matching planned folder_uid_ref succeeds using exact live membership, ignoring decoy names."""
    rec_uid = _b64_uid(b"\x41" * 16)
    fld_uid = _b64_uid(b"\x42" * 16)
    decoy_fld_uid = _b64_uid(b"\x43" * 16)
    removals_seen: list[list[dict[str, Any]]] = []

    def _remove(_params: Any, removals: list[dict[str, Any]], **_k: Any) -> dict[str, Any]:
        removals_seen.append(removals)
        return {
            "confirmed": True,
            "preview_results": [{"record_uid": rec_uid, "status": "REMOVE_STATUS_SUCCESS"}],
        }

    def _sync_down(params: Any) -> None:
        if removals_seen:
            params.nested_share_records.pop(rec_uid, None)
            params.nested_share_folder_records = {fld_uid: set(), decoy_fld_uid: set()}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("unexpected"),
        create_record=lambda *_a, **_k: pytest.fail("unexpected"),
        sync_down=_sync_down,
    )
    drive = sys.modules["keepercommander.nested_share_folder"]
    drive.remove_record_v3 = _remove  # type: ignore[attr-defined]

    before: dict[str, Any] = {"name": "Report.pdf"}
    extra_changes: list[Change] = []
    if ref_mode == "symbolic_plan_ref":
        before["folder_uid_ref"] = "keeper-drive:folders:drive.target"
        extra_changes.append(
            _change(
                ChangeKind.NOOP,
                "drive.target",
                "keeper_drive_folder",
                keeper_uid=fld_uid,
                before={"name": "SharedName"},
                after={"name": "SharedName"},
            )
        )
    else:
        before["folder_uid_ref"] = f"keeper-drive:folders:{fld_uid}"

    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
        nested_share_folders={
            fld_uid: {"name": "SharedName", "is_owner": True},
            decoy_fld_uid: {"name": "SharedName", "is_owner": True},
        },
        nested_share_records={rec_uid: {"record_uid": rec_uid}},
        nested_share_folder_records={fld_uid: {rec_uid}, decoy_fld_uid: set()},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.DELETE,
            "drive.report",
            "keeper_drive_file",
            keeper_uid=rec_uid,
            before=before,
        ),
        *extra_changes,
    )
    plan.allow_delete = True

    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert [o.action for o in outcomes if o.uid_ref == "drive.report"] == ["delete"]
    assert removals_seen == [
        [{"record_uid": rec_uid, "folder_uid": fld_uid, "operation_type": "owner-trash"}]
    ]


# ---------------------------------------------------------------------------
# C414 + C415 holdouts: colon ref collisions and incremental NOOP folders
# ---------------------------------------------------------------------------


def test_c414_colon_refs_preserve_full_identity_in_cache_manifest_diff_apply_and_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C414: full colon-containing uid_refs must not collapse onto their last leaf."""
    from pydantic import ValidationError

    from keeper_manifest.providers._commander_handlers.keeper_drive import (
        _namespaced_ref,
        _remember_created_uid,
        _resolve_uid_from_run_cache,
    )

    fld_a = _b64_uid(b"\x51" * 16)
    fld_b = _b64_uid(b"\x52" * 16)
    rec_uid = _b64_uid(b"\x53" * 16)
    account_uid = _b64_uid(b"\x5a" * 16)

    # 1) Direct run-cache identity test.
    cache: dict[str, str] = {}
    _remember_created_uid(cache, "keeper_drive_folder", "alpha:shared", fld_a)
    _remember_created_uid(cache, "keeper_drive_folder", "beta:shared", fld_b)
    assert _namespaced_ref("folders", "alpha:shared") == "keeper-drive:folders:alpha:shared"
    assert _namespaced_ref("folders", "beta:shared") == "keeper-drive:folders:beta:shared"
    assert _resolve_uid_from_run_cache(cache, "keeper-drive:folders:alpha:shared") == fld_a
    assert _resolve_uid_from_run_cache(cache, "alpha:shared") == fld_a
    assert _resolve_uid_from_run_cache(cache, "keeper-drive:folders:beta:shared") == fld_b
    assert _resolve_uid_from_run_cache(cache, "shared") is None

    # 2) Manifest validation: accepts distinct colon refs, rejects dangling & ambiguous leaf.
    manifest = KeeperDriveManifestV1.model_validate(
        {
            "schema": "keeper-drive.v1",
            "folders": [
                {"uid_ref": "alpha:shared", "name": "Alpha Shared"},
                {"uid_ref": "beta:shared", "name": "Beta Shared"},
            ],
            "files": [
                {
                    "uid_ref": "doc1",
                    "name": "Doc.pdf",
                    "folder_uid_ref": "keeper-drive:folders:alpha:shared",
                }
            ],
        }
    )
    assert len(manifest.folders) == 2
    with pytest.raises(ValidationError):
        KeeperDriveManifestV1.model_validate(
            {
                "schema": "keeper-drive.v1",
                "folders": [{"uid_ref": "alpha:shared", "name": "Alpha Shared"}],
                "files": [
                    {
                        "uid_ref": "doc1",
                        "name": "Doc.pdf",
                        "folder_uid_ref": "keeper-drive:folders:nonexistent:shared",
                    }
                ],
            }
        )
    with pytest.raises(ValidationError):
        KeeperDriveManifestV1.model_validate(
            {
                "schema": "keeper-drive.v1",
                "folders": [
                    {"uid_ref": "alpha:shared", "name": "Alpha Shared"},
                    {"uid_ref": "beta:shared", "name": "Beta Shared"},
                ],
                "files": [
                    {
                        "uid_ref": "doc1",
                        "name": "Doc.pdf",
                        "folder_uid_ref": "keeper-drive:folders:shared",
                    }
                ],
            }
        )

    # Diff preserves parent-first sorting and keeps alpha:shared vs beta:shared live rows distinct.
    diff_manifest = KeeperDriveManifestV1.model_validate(
        {
            "schema": "keeper-drive.v1",
            "folders": [
                {
                    "uid_ref": "alpha:child",
                    "name": "Alpha Child",
                    "parent_folder_uid_ref": "keeper-drive:folders:alpha:root",
                },
                {"uid_ref": "alpha:root", "name": "Alpha Root"},
                {
                    "uid_ref": "beta:child",
                    "name": "Beta Child",
                    "parent_folder_uid_ref": "keeper-drive:folders:beta:root",
                },
                {"uid_ref": "beta:root", "name": "Beta Root"},
            ],
        }
    )
    diff_changes = compute_keeper_drive_diff(
        diff_manifest,
        {"folders": [{"uid_ref": "beta:root", "name": "Beta Root", "keeper_uid": fld_b}]},
        manifest_name="drive",
    )
    by_ref = {c.uid_ref: c for c in diff_changes}
    assert by_ref["beta:root"].kind is ChangeKind.NOOP
    assert by_ref["alpha:root"].kind is ChangeKind.CREATE
    folder_order = [c.uid_ref for c in diff_changes if c.resource_type == "keeper_drive_folder"]
    assert folder_order.index("alpha:root") < folder_order.index("alpha:child")
    assert folder_order.index("beta:root") < folder_order.index("beta:child")

    # 3) Full apply creates file in alpha:shared (fld_a), NOT beta:shared (fld_b).
    created_folders: list[str] = []
    file_folder_uids: list[str | None] = []
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={},
        nested_share_folder_keys={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
        record_owner_cache={},
        folder_cache={},
        subfolder_cache={},
        shared_folder_cache={},
    )

    def _create_folder(
        params: Any, *, folder_name: str, parent_uid: str | None = None
    ) -> dict[str, Any]:
        uid = fld_a if folder_name == "Alpha Shared" else fld_b
        created_folders.append(uid)
        params.nested_share_folders[uid] = {
            "name": folder_name,
            "parent_uid": parent_uid,
            "is_owner": True,
        }
        params.nested_share_folder_keys[uid] = [
            {"folder_uid": uid, "parent_uid": account_uid, "key_type": 0}
        ]
        params.nested_share_folder_records.setdefault(uid, set())
        return {"folder_uid": uid, "status": "SUCCESS", "success": True}

    def _create_record(
        params: Any, *, title: str, record_type: str = "file", folder_uid: str | None = None
    ) -> dict[str, Any]:
        file_folder_uids.append(folder_uid)
        params.nested_share_records[rec_uid] = {"record_uid": rec_uid}
        params.nested_share_record_data[rec_uid] = {
            "data_json": {"type": record_type, "title": title}
        }
        params.record_owner_cache[rec_uid] = types.SimpleNamespace(owner=True)
        if folder_uid:
            params.nested_share_folder_records.setdefault(folder_uid, set()).add(rec_uid)
        return {"record_uid": rec_uid, "status": "RS_SUCCESS", "success": True}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=_create_folder,
        create_record=_create_record,
        sync_down=lambda _p: None,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    apply_plan = _plan(
        _change(
            ChangeKind.CREATE, "alpha:shared", "keeper_drive_folder", after={"name": "Alpha Shared"}
        ),
        _change(
            ChangeKind.CREATE, "beta:shared", "keeper_drive_folder", after={"name": "Beta Shared"}
        ),
        _change(
            ChangeKind.CREATE,
            "doc1",
            "keeper_drive_file",
            after={"name": "Doc.pdf", "folder_uid_ref": "keeper-drive:folders:alpha:shared"},
        ),
    )
    outcomes = provider.apply_keeper_drive_m_plan(apply_plan, dry_run=False)
    assert [o.action for o in outcomes] == ["create", "create", "create"]
    assert file_folder_uids == [fld_a]

    # 4) Full-ref DELETE succeeds despite leaf collision on "shared".
    removals_seen: list[list[dict[str, Any]]] = []

    def _remove(_params: Any, removals: list[dict[str, Any]], **_k: Any) -> dict[str, Any]:
        removals_seen.append(removals)
        return {
            "confirmed": True,
            "preview_results": [{"record_uid": rec_uid, "status": "REMOVE_STATUS_SUCCESS"}],
        }

    def _sync_delete(params: Any) -> None:
        if removals_seen:
            params.nested_share_records.pop(rec_uid, None)
            params.nested_share_folder_records[fld_a].discard(rec_uid)

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("unexpected"),
        create_record=lambda *_a, **_k: pytest.fail("unexpected"),
        sync_down=_sync_delete,
    )
    sys.modules["keepercommander.nested_share_folder"].remove_record_v3 = _remove  # type: ignore[attr-defined]
    delete_plan = _plan(
        _change(
            ChangeKind.NOOP,
            "alpha:shared",
            "keeper_drive_folder",
            keeper_uid=fld_a,
            before={"name": "Alpha Shared"},
            after={"name": "Alpha Shared"},
        ),
        _change(
            ChangeKind.NOOP,
            "beta:shared",
            "keeper_drive_folder",
            keeper_uid=fld_b,
            before={"name": "Beta Shared"},
            after={"name": "Beta Shared"},
        ),
        _change(
            ChangeKind.DELETE,
            "doc1",
            "keeper_drive_file",
            keeper_uid=rec_uid,
            before={"name": "Doc.pdf", "folder_uid_ref": "keeper-drive:folders:alpha:shared"},
        ),
    )
    delete_plan.allow_delete = True
    del_outcomes = provider.apply_keeper_drive_m_plan(delete_plan, dry_run=False)
    assert [o.action for o in del_outcomes if o.uid_ref == "doc1"] == ["delete"]
    assert removals_seen == [
        [{"record_uid": rec_uid, "folder_uid": fld_a, "operation_type": "owner-trash"}]
    ]

    # 5) Ambiguous short-leaf preflight fails BEFORE any write.
    preflight_folder_calls = 0
    preflight_file_calls = 0

    def _fail_if_called_folder(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal preflight_folder_calls
        preflight_folder_calls += 1
        return {"folder_uid": fld_a, "status": "SUCCESS", "success": True}

    def _fail_if_called_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal preflight_file_calls
        preflight_file_calls += 1
        return {"record_uid": rec_uid, "status": "SUCCESS", "success": True}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=_fail_if_called_folder,
        create_record=_fail_if_called_record,
        sync_down=lambda _p: None,
    )
    ambiguous_plan = _plan(
        _change(
            ChangeKind.CREATE, "alpha:shared", "keeper_drive_folder", after={"name": "Alpha Shared"}
        ),
        _change(
            ChangeKind.CREATE, "beta:shared", "keeper_drive_folder", after={"name": "Beta Shared"}
        ),
        _change(
            ChangeKind.CREATE,
            "doc1",
            "keeper_drive_file",
            after={"name": "Doc.pdf", "folder_uid_ref": "shared"},
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(ambiguous_plan, dry_run=False)
    assert preflight_folder_calls == 0
    assert preflight_file_calls == 0


def _uid_bytes(uid: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(uid + "=" * (-len(uid) % 4))


def test_c415_noop_folder_binds_verified_uid_for_incremental_file_and_child_folder_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C415: verified NOOP folder binds its native UID for dependent file/child-folder CREATEs."""
    fld_uid = _b64_uid(b"\x61" * 16)
    child_fld_uid = _b64_uid(b"\x62" * 16)
    rec_uid = _b64_uid(b"\x63" * 16)
    account_uid = _b64_uid(b"\x6a" * 16)
    folder_parents: list[str | None] = []
    file_folders: list[str | None] = []

    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={fld_uid: {"name": "Existing", "parent_uid": None, "is_owner": True}},
        nested_share_folder_keys={
            fld_uid: [{"folder_uid": fld_uid, "parent_uid": account_uid, "key_type": 0}]
        },
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={fld_uid: set()},
        record_owner_cache={},
        folder_cache={},
        subfolder_cache={},
        shared_folder_cache={},
    )

    def _create_folder(
        params: Any, *, folder_name: str, parent_uid: str | None = None
    ) -> dict[str, Any]:
        folder_parents.append(parent_uid)
        params.nested_share_folders[child_fld_uid] = {
            "name": folder_name,
            "parent_uid": parent_uid,
            "is_owner": True,
        }
        params.nested_share_folder_keys[child_fld_uid] = [
            {"folder_uid": child_fld_uid, "parent_uid": parent_uid, "key_type": 1}
        ]
        params.nested_share_folder_records.setdefault(child_fld_uid, set())
        return {"folder_uid": child_fld_uid, "status": "SUCCESS", "success": True}

    def _create_record(
        params: Any, *, title: str, record_type: str = "file", folder_uid: str | None = None
    ) -> dict[str, Any]:
        file_folders.append(folder_uid)
        params.nested_share_records[rec_uid] = {"record_uid": rec_uid}
        params.nested_share_record_data[rec_uid] = {
            "data_json": {"type": record_type, "title": title}
        }
        params.record_owner_cache[rec_uid] = types.SimpleNamespace(owner=True)
        if folder_uid:
            params.nested_share_folder_records.setdefault(folder_uid, set()).add(rec_uid)
        return {"record_uid": rec_uid, "status": "RS_SUCCESS", "success": True}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=_create_folder,
        create_record=_create_record,
        sync_down=lambda _p: None,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.NOOP,
            "existing",
            "keeper_drive_folder",
            keeper_uid=fld_uid,
            before={"name": "Existing"},
            after={"name": "Existing"},
        ),
        _change(
            ChangeKind.CREATE,
            "child",
            "keeper_drive_folder",
            after={"name": "Child", "parent_folder_uid_ref": "keeper-drive:folders:existing"},
        ),
        _change(
            ChangeKind.CREATE,
            "doc1",
            "keeper_drive_file",
            after={"name": "New.pdf", "folder_uid_ref": "keeper-drive:folders:existing"},
        ),
    )
    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert [o.action for o in outcomes] == ["noop", "create", "create"]
    assert outcomes[0].keeper_uid == fld_uid
    assert folder_parents == [fld_uid]
    assert file_folders == [fld_uid]


@pytest.mark.parametrize(
    "defect",
    [
        "missing_keeper_uid",
        "unowned_folder",
        "folder_missing_after_sync",
        "uid_is_record_not_folder",
        "missing_membership_cache",
        "name_mismatch",
    ],
)
def test_c415_noop_folder_verification_fails_closed_before_dependent_create(
    monkeypatch: pytest.MonkeyPatch,
    defect: str,
) -> None:
    """C415 negative holdouts: unverified NOOP folder refuses dependent creates with zero writes."""
    fld_uid = _b64_uid(b"\x71" * 16)
    rec_uid = _b64_uid(b"\x72" * 16)
    account_uid = _b64_uid(b"\x7a" * 16)
    rec_calls = 0

    def _create_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal rec_calls
        rec_calls += 1
        return {"record_uid": rec_uid, "status": "SUCCESS", "success": True}

    def _sync_down(params: Any) -> None:
        if defect == "folder_missing_after_sync":
            params.nested_share_folders.pop(fld_uid, None)

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("unexpected"),
        create_record=_create_record,
        sync_down=_sync_down,
    )
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={
            fld_uid: {
                "name": "WrongName" if defect == "name_mismatch" else "Existing",
                "parent_uid": None,
                "is_owner": defect != "unowned_folder",
            }
        },
        nested_share_folder_keys={
            fld_uid: [{"folder_uid": fld_uid, "parent_uid": account_uid, "key_type": 0}]
        },
        nested_share_records={fld_uid: {"record_uid": fld_uid}}
        if defect == "uid_is_record_not_folder"
        else {},
        nested_share_folder_records=None
        if defect == "missing_membership_cache"
        else {fld_uid: set()},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.NOOP,
            "existing",
            "keeper_drive_folder",
            keeper_uid=None if defect == "missing_keeper_uid" else fld_uid,
            before={"name": "Existing"},
            after={"name": "Existing"},
        ),
        _change(
            ChangeKind.CREATE,
            "doc1",
            "keeper_drive_file",
            after={"name": "New.pdf", "folder_uid_ref": "keeper-drive:folders:existing"},
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert rec_calls == 0


def test_c414_resolve_uid_from_run_cache_isolates_kinds_strictly() -> None:
    """#140[1]: typed lookups must never match unprefixed bare keys or wrong-kind prefixed keys."""
    from keeper_manifest.providers._commander_handlers.keeper_drive import (
        _remember_created_uid,
        _resolve_uid_from_run_cache,
    )

    fld_uid = _b64_uid(b"\x81" * 16)
    file_uid = _b64_uid(b"\x82" * 16)

    cache: dict[str, str] = {}
    _remember_created_uid(cache, "keeper_drive_folder", "alpha:shared", fld_uid)

    # Wrong-kind prefixed exact lookup and leaf lookup must return None (never leak folder bare key).
    assert _resolve_uid_from_run_cache(cache, "keeper-drive:files:alpha:shared") is None
    assert _resolve_uid_from_run_cache(cache, "alpha:shared", kind="files") is None
    assert _resolve_uid_from_run_cache(cache, "keeper-drive:files:shared") is None
    assert _resolve_uid_from_run_cache(cache, "shared", kind="files") is None
    assert (
        _resolve_uid_from_run_cache(cache, "keeper-drive:folders:alpha:shared", kind="files")
        is None
    )

    # Correct-kind lookups still resolve strictly.
    assert _resolve_uid_from_run_cache(cache, "keeper-drive:folders:alpha:shared") == fld_uid
    assert _resolve_uid_from_run_cache(cache, "alpha:shared", kind="folders") == fld_uid
    assert _resolve_uid_from_run_cache(cache, "shared", kind="folders") == fld_uid

    # Unprefixed plain-dict exact lookup without kind= still works.
    assert _resolve_uid_from_run_cache(cache, "alpha:shared") == fld_uid

    # Same bare leaf in two different kinds must remain isolated per kind.
    _remember_created_uid(cache, "keeper_drive_file", "beta:shared", file_uid)
    assert _resolve_uid_from_run_cache(cache, "shared", kind="folders") == fld_uid
    assert _resolve_uid_from_run_cache(cache, "shared", kind="files") == file_uid


def test_c414_share_delete_and_create_do_not_cross_resolve_folder_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#140[1]: share CREATE/DELETE pass kind='files' so folder refs cannot satisfy file_uid."""
    fld_uid = _b64_uid(b"\x83" * 16)
    account_uid = _b64_uid(b"\x8a" * 16)
    share_calls = 0

    def _create_folder(
        params: Any, *, folder_name: str, parent_uid: str | None = None
    ) -> dict[str, Any]:
        params.nested_share_folders[fld_uid] = {
            "name": folder_name,
            "parent_uid": parent_uid,
            "is_owner": True,
        }
        params.nested_share_folder_keys[fld_uid] = [
            {"folder_uid": fld_uid, "parent_uid": account_uid, "key_type": 0}
        ]
        params.nested_share_folder_records.setdefault(fld_uid, set())
        return {"folder_uid": fld_uid, "status": "SUCCESS", "success": True}

    def _share_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal share_calls
        share_calls += 1
        return {"success": True, "status": "SUCCESS"}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=_create_folder,
        create_record=lambda *_a, **_k: pytest.fail("unexpected record create"),
        share_record=_share_record,
        sync_down=lambda _p: None,
    )
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={},
        nested_share_folder_keys={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
        record_owner_cache={},
        folder_cache={},
        subfolder_cache={},
        shared_folder_cache={},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(ChangeKind.CREATE, "alpha:asset", "keeper_drive_folder", after={"name": "Asset"}),
        _change(
            ChangeKind.CREATE,
            "share1",
            "keeper_drive_share",
            after={
                "file_uid_ref": "alpha:asset",
                "grantee": "user@example.com",
                "permission": "read",
            },
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert share_calls == 0

    # Dry-run share CREATE and DELETE also must not bind a folder UID as file_uid.
    dry_create_outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=True)
    assert dry_create_outcomes[1].keeper_uid == ""
    assert dry_create_outcomes[1].details["file_uid"] is None

    del_plan = _plan(
        _change(
            ChangeKind.NOOP,
            "alpha:asset",
            "keeper_drive_folder",
            keeper_uid=fld_uid,
            before={"name": "Asset"},
            after={"name": "Asset"},
        ),
        _change(
            ChangeKind.DELETE,
            "share1",
            "keeper_drive_share",
            before={"file_uid_ref": "alpha:asset", "grantee": "user@example.com"},
        ),
    )
    del_plan.allow_delete = True
    dry_del_outcomes = provider.apply_keeper_drive_m_plan(del_plan, dry_run=True)
    assert dry_del_outcomes[1].keeper_uid == ""
    assert dry_del_outcomes[1].details["file_uid"] is None


def test_c415_prewrite_noop_barrier_blocks_earlier_independent_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#140[2]: an earlier independent CREATE must execute 0 writes if a later NOOP fails."""
    indep_fld = _b64_uid(b"\x91" * 16)
    bad_noop_fld = _b64_uid(b"\x92" * 16)
    account_uid = _b64_uid(b"\x9a" * 16)
    folder_calls = 0
    rec_calls = 0

    def _create_folder(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal folder_calls
        folder_calls += 1
        return {"folder_uid": indep_fld, "status": "SUCCESS", "success": True}

    def _create_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal rec_calls
        rec_calls += 1
        return {"record_uid": _b64_uid(b"\x93" * 16), "status": "RS_SUCCESS", "success": True}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=_create_folder,
        create_record=_create_record,
        sync_down=lambda _p: None,
    )
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={
            bad_noop_fld: {"name": "Existing", "parent_uid": None, "is_owner": False}
        },
        nested_share_folder_keys={
            bad_noop_fld: [{"folder_uid": bad_noop_fld, "parent_uid": account_uid, "key_type": 0}]
        },
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={bad_noop_fld: set()},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "independent",
            "keeper_drive_folder",
            after={"name": "Independent"},
        ),
        _change(
            ChangeKind.NOOP,
            "existing",
            "keeper_drive_folder",
            keeper_uid=bad_noop_fld,
            before={"name": "Existing"},
            after={"name": "Existing"},
        ),
        _change(
            ChangeKind.CREATE,
            "doc1",
            "keeper_drive_file",
            after={"name": "Doc.pdf", "folder_uid_ref": "keeper-drive:folders:existing"},
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert folder_calls == 0
    assert rec_calls == 0


@pytest.mark.parametrize(
    "defect",
    [
        "missing_record_data_map",
        "missing_data_json",
        "wrong_folder_membership",
    ],
)
def test_c415_noop_file_readback_fails_closed_on_missing_data_json_and_wrong_folder(
    monkeypatch: pytest.MonkeyPatch,
    defect: str,
) -> None:
    """#140[2]: NOOP file verification fails closed on missing data_json or folder mismatch."""
    expected_fld = _b64_uid(b"\xa1" * 16)
    other_fld = _b64_uid(b"\xa2" * 16)
    rec_uid = _b64_uid(b"\xa3" * 16)
    account_uid = _b64_uid(b"\xaa" * 16)
    share_calls = 0
    create_calls = 0

    def _create_folder(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal create_calls
        create_calls += 1
        return {"folder_uid": _b64_uid(b"\xa4" * 16), "status": "SUCCESS", "success": True}

    def _share_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal share_calls
        share_calls += 1
        return {"success": True, "status": "SUCCESS"}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=_create_folder,
        create_record=lambda *_a, **_k: pytest.fail("unexpected record create"),
        share_record=_share_record,
        sync_down=lambda _p: None,
    )
    if defect == "missing_record_data_map":
        record_data: Any = None
    elif defect == "missing_data_json":
        record_data = {rec_uid: {}}
    else:
        record_data = {rec_uid: {"data_json": {"type": "file", "title": "Report.pdf"}}}

    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={
            expected_fld: {"name": "Expected", "parent_uid": None, "is_owner": True},
            other_fld: {"name": "Other", "parent_uid": None, "is_owner": True},
        },
        nested_share_folder_keys={
            expected_fld: [{"folder_uid": expected_fld, "parent_uid": account_uid, "key_type": 0}],
            other_fld: [{"folder_uid": other_fld, "parent_uid": account_uid, "key_type": 0}],
        },
        nested_share_records={rec_uid: {"record_uid": rec_uid}},
        nested_share_record_data=record_data,
        nested_share_folder_records=(
            {expected_fld: set(), other_fld: {rec_uid}}
            if defect == "wrong_folder_membership"
            else {expected_fld: {rec_uid}}
        ),
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "independent",
            "keeper_drive_folder",
            after={"name": "Independent"},
        ),
        _change(
            ChangeKind.NOOP,
            "expected_folder",
            "keeper_drive_folder",
            keeper_uid=expected_fld,
            before={"name": "Expected"},
            after={"name": "Expected"},
        ),
        _change(
            ChangeKind.NOOP,
            "report",
            "keeper_drive_file",
            keeper_uid=rec_uid,
            before={
                "name": "Report.pdf",
                "folder_uid_ref": "keeper-drive:folders:expected_folder",
            },
            after={
                "name": "Report.pdf",
                "folder_uid_ref": "keeper-drive:folders:expected_folder",
            },
        ),
        _change(
            ChangeKind.CREATE,
            "share1",
            "keeper_drive_share",
            after={
                "file_uid_ref": "keeper-drive:files:report",
                "grantee": "reader@example.com",
                "permission": "read",
            },
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert create_calls == 0
    assert share_calls == 0


def test_c415_nameless_noop_still_requires_live_identity_ownership_and_membership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#140[2]: nameless NOOP folders/files still enforce live identity, ownership, and membership."""
    fld_uid = _b64_uid(b"\xa5" * 16)
    rec_uid = _b64_uid(b"\xa6" * 16)
    account_uid = _b64_uid(b"\xab" * 16)
    create_calls = 0

    def _create_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal create_calls
        create_calls += 1
        return {"record_uid": rec_uid, "status": "RS_SUCCESS", "success": True}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("unexpected folder create"),
        create_record=_create_record,
        sync_down=lambda _p: None,
    )
    provider = _Provider()

    # Nameless NOOP folder missing from nested_share_folders -> fails closed before write.
    provider._get_keeper_params = lambda: types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={},
        nested_share_folder_keys={},
        nested_share_records={},
        nested_share_folder_records={},
    )
    fld_plan = _plan(
        _change(ChangeKind.NOOP, "existing", "keeper_drive_folder", keeper_uid=fld_uid),
        _change(
            ChangeKind.CREATE,
            "doc1",
            "keeper_drive_file",
            after={"name": "Doc.pdf", "folder_uid_ref": "keeper-drive:folders:existing"},
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(fld_plan, dry_run=False)
    assert create_calls == 0

    # Nameless NOOP file unowned -> fails closed before share write.
    share_calls = 0

    def _share_record(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal share_calls
        share_calls += 1
        return {"success": True, "status": "SUCCESS"}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: pytest.fail("unexpected folder create"),
        create_record=lambda *_a, **_k: pytest.fail("unexpected record create"),
        share_record=_share_record,
        sync_down=lambda _p: None,
    )
    provider._get_keeper_params = lambda: types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={fld_uid: {"name": "Root", "parent_uid": None, "is_owner": True}},
        nested_share_records={rec_uid: {"record_uid": rec_uid}},
        nested_share_folder_records={fld_uid: {rec_uid}},
        record_owner_cache={rec_uid: types.SimpleNamespace(owner=False)},
    )
    file_plan = _plan(
        _change(ChangeKind.NOOP, "doc1", "keeper_drive_file", keeper_uid=rec_uid),
        _change(
            ChangeKind.CREATE,
            "share1",
            "keeper_drive_share",
            after={
                "file_uid_ref": "keeper-drive:files:doc1",
                "grantee": "reader@example.com",
                "permission": "read",
            },
        ),
    )
    with pytest.raises(CapabilityError):
        provider.apply_keeper_drive_m_plan(file_plan, dry_run=False)
    assert share_calls == 0


def test_c414_diff_refuses_name_hijack_and_duplicate_exact_share_uid_ref() -> None:
    """#140[3]: _find_live_drive_row never hijacks a differently attributed row; shares reject dups."""
    from keeper_manifest.core.domains.vault import keeper_drive_diff

    # Single live row carries explicit uid_ref="alpha:shared" — absent "beta:shared" must NOT bind.
    live_rows = [
        {"uid_ref": "alpha:shared", "name": "Shared", "keeper_uid": _b64_uid(b"\xb1" * 16)}
    ]
    assert (
        keeper_drive_diff._find_live_drive_row(
            live_rows, uid_ref="beta:shared", name="Shared", kind="folders"
        )
        is None
    )
    # Unattributed live row (no uid_ref) can still match by case-folded name.
    unattributed = [{"name": "Shared", "keeper_uid": _b64_uid(b"\xb2" * 16)}]
    assert (
        keeper_drive_diff._find_live_drive_row(
            unattributed, uid_ref="beta:shared", name="shared", kind="folders"
        )
        is unattributed[0]
    )

    # Duplicate exact share uid_ref must fail closed with ValueError.
    dup_exact_shares = [
        {
            "uid_ref": "keeper-drive:shares:s1",
            "file_uid_ref": "keeper-drive:files:f1",
            "grantee": "a@example.com",
        },
        {
            "uid_ref": "s1",
            "file_uid_ref": "keeper-drive:files:f1",
            "grantee": "b@example.com",
        },
    ]
    with pytest.raises(ValueError, match="ambiguous"):
        keeper_drive_diff._find_live_share_row(
            dup_exact_shares,
            uid_ref="s1",
            file_uid_ref="keeper-drive:files:f1",
            grantee="a@example.com",
        )


def test_c414_discover_emits_canonical_namespaced_file_ref_for_live_shares(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#140[4]: discover_keeper_drive emits canonical keeper-drive:files:<ref> in live_shares."""
    fld_uid = _b64_uid(b"\xc1" * 16)
    rec_uid = _b64_uid(b"\xc2" * 16)

    def resolve_folder(_params: object, identifier: str) -> str | None:
        return fld_uid if identifier in {"alpha:root", "keeper-drive:folders:alpha:root"} else None

    def resolve_record(_params: object, identifier: str) -> str | None:
        return (
            rec_uid if identifier in {"alpha:report", "keeper-drive:files:alpha:report"} else None
        )

    def get_record_accesses(_params: object, _uids: list[str]) -> dict[str, Any]:
        return {
            "record_accesses": [
                {
                    "record_uid": rec_uid,
                    "accessor_name": "reader@example.com",
                    "access_role_type": 2,
                }
            ]
        }

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=lambda *_a, **_k: fld_uid,
        create_record=lambda *_a, **_k: rec_uid,
        resolve_folder=resolve_folder,
        resolve_record=resolve_record,
        get_record_accesses=get_record_accesses,
        sync_down=lambda _p: None,
    )
    params_obj = types.SimpleNamespace(
        nested_share_folders={fld_uid: {"name": "Root", "parent_uid": ""}},
        nested_share_record_data={rec_uid: {"data_json": {"type": "file", "title": "Report.pdf"}}},
        nested_share_folder_records={fld_uid: {rec_uid}},
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    manifest = {
        "schema": "keeper-drive.v1",
        "folders": [{"uid_ref": "alpha:root", "name": "Root"}],
        "files": [
            {
                "uid_ref": "alpha:report",
                "name": "Report.pdf",
                "folder_uid_ref": "keeper-drive:folders:alpha:root",
            }
        ],
        "shares": [
            {
                "uid_ref": "alpha:share",
                "file_uid_ref": "report",
                "grantee": "reader@example.com",
                "permission": "read",
            }
        ],
    }
    live = provider.discover_keeper_drive(manifest)
    assert len(live["shares"]) == 1
    assert live["shares"][0]["file_uid_ref"] == "keeper-drive:files:alpha:report"


def test_c416_equal_canonical_suffix_across_folder_and_file_creates_both_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C416: folder keeper-drive:folders:x and file keeper-drive:files:x must not collide."""
    from keeper_manifest.providers._commander_handlers.keeper_drive import (
        _remember_created_uid,
        _resolve_uid_from_run_cache,
    )

    fld_uid = _b64_uid(b"\xd1" * 16)
    rec_uid = _b64_uid(b"\xd2" * 16)
    account_uid = _b64_uid(b"\xda" * 16)

    # Direct cache contract: no shared unprefixed bare key stored across kinds.
    cache: dict[str, str] = {}
    _remember_created_uid(cache, "keeper_drive_folder", "keeper-drive:folders:x", fld_uid)
    _remember_created_uid(cache, "keeper_drive_file", "keeper-drive:files:x", rec_uid)
    assert "x" not in cache
    assert _resolve_uid_from_run_cache(cache, "x", kind="folders") == fld_uid
    assert _resolve_uid_from_run_cache(cache, "x", kind="files") == rec_uid
    assert _resolve_uid_from_run_cache(cache, "x") is None

    # Schema accepts equal suffixes across kinds.
    manifest = KeeperDriveManifestV1.model_validate(
        {
            "schema": "keeper-drive.v1",
            "folders": [{"uid_ref": "keeper-drive:folders:x", "name": "Shared"}],
            "files": [
                {
                    "uid_ref": "keeper-drive:files:x",
                    "name": "Shared.pdf",
                    "folder_uid_ref": "keeper-drive:folders:x",
                }
            ],
        }
    )
    assert len(manifest.folders) == 1
    assert len(manifest.files) == 1

    # Full handler apply creates BOTH folder and file with exact readback and complete outcomes.
    file_folders: list[str | None] = []
    params_obj = types.SimpleNamespace(
        user="owner@example.com",
        account_uid_bytes=_uid_bytes(account_uid),
        nested_share_folders={},
        nested_share_folder_keys={},
        nested_share_records={},
        nested_share_record_data={},
        nested_share_folder_records={},
        record_owner_cache={},
        folder_cache={},
        subfolder_cache={},
        shared_folder_cache={},
    )

    def _create_folder(
        params: Any, *, folder_name: str, parent_uid: str | None = None
    ) -> dict[str, Any]:
        params.nested_share_folders[fld_uid] = {
            "name": folder_name,
            "parent_uid": parent_uid,
            "is_owner": True,
        }
        params.nested_share_folder_keys[fld_uid] = [
            {"folder_uid": fld_uid, "parent_uid": account_uid, "key_type": 0}
        ]
        params.nested_share_folder_records.setdefault(fld_uid, set())
        return {"folder_uid": fld_uid, "status": "SUCCESS", "success": True}

    def _create_record(
        params: Any, *, title: str, record_type: str = "file", folder_uid: str | None = None
    ) -> dict[str, Any]:
        file_folders.append(folder_uid)
        params.nested_share_records[rec_uid] = {"record_uid": rec_uid}
        params.nested_share_record_data[rec_uid] = {
            "data_json": {"type": record_type, "title": title}
        }
        params.record_owner_cache[rec_uid] = types.SimpleNamespace(owner=True)
        if folder_uid:
            params.nested_share_folder_records.setdefault(folder_uid, set()).add(rec_uid)
        return {"record_uid": rec_uid, "status": "RS_SUCCESS", "success": True}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=_create_folder,
        create_record=_create_record,
        sync_down=lambda _p: None,
    )
    provider = _Provider()
    provider._get_keeper_params = lambda: params_obj
    plan = _plan(
        _change(
            ChangeKind.CREATE,
            "keeper-drive:folders:x",
            "keeper_drive_folder",
            after={"name": "Shared"},
        ),
        _change(
            ChangeKind.CREATE,
            "keeper-drive:files:x",
            "keeper_drive_file",
            after={"name": "Shared.pdf", "folder_uid_ref": "keeper-drive:folders:x"},
        ),
    )
    outcomes = provider.apply_keeper_drive_m_plan(plan, dry_run=False)
    assert [o.action for o in outcomes] == ["create", "create"]
    assert [o.keeper_uid for o in outcomes] == [fld_uid, rec_uid]
    assert file_folders == [fld_uid]
    assert params_obj.nested_share_folder_records[fld_uid] == {rec_uid}

    # Preflight rejects wrong-namespace prefix and duplicate share canonical uid_ref before writes.
    folder_calls = 0

    def _fail_create_folder(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal folder_calls
        folder_calls += 1
        return {"folder_uid": fld_uid, "status": "SUCCESS", "success": True}

    _install_keeper_drive_module(
        monkeypatch,
        create_folder=_fail_create_folder,
        create_record=lambda *_a, **_k: pytest.fail("unexpected record create"),
        sync_down=lambda _p: None,
    )
    wrong_ns_plan = _plan(
        _change(
            ChangeKind.CREATE,
            "keeper-drive:files:wrong",
            "keeper_drive_folder",
            after={"name": "Wrong"},
        )
    )
    with pytest.raises(CapabilityError, match="does not match resource kind"):
        provider.apply_keeper_drive_m_plan(wrong_ns_plan, dry_run=False)
    assert folder_calls == 0

    dup_share_plan = _plan(
        _change(
            ChangeKind.CREATE,
            "keeper-drive:shares:s1",
            "keeper_drive_share",
            after={"file_uid_ref": "keeper-drive:files:x", "grantee": "a@example.com"},
        ),
        _change(
            ChangeKind.CREATE,
            "s1",
            "keeper_drive_share",
            after={"file_uid_ref": "keeper-drive:files:x", "grantee": "b@example.com"},
        ),
    )
    with pytest.raises(CapabilityError, match="duplicate canonical share uid_ref"):
        provider.apply_keeper_drive_m_plan(dup_share_plan, dry_run=False)
    assert folder_calls == 0
