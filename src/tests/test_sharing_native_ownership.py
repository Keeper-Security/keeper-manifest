"""Sharing ownership proof uses native state, never declarative payloads."""

from __future__ import annotations

import json
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from keepercommander.params import KeeperParams
from keepercommander.proto import SyncDown_pb2
from keepercommander.subfolder import RootFolderNode, SharedFolderNode, UserFolderNode

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.vault_sharing_plan import _live_rows_by_type
from keeper_manifest.providers._commander_handlers.sharing import SharingHandler

UID = "MTIzNDU2Nzg5MGFiY2RlZg"
ACCOUNT = b"native-account"


def _case(monkeypatch, *, shared=False, raw_owner=ACCOUNT, folder_uid: str | None = "META"):
    from keepercommander import api, rest_api
    from keepercommander.commands.folder import FolderRenameCommand
    from keepercommander.commands.register import ShareFolderCommand

    params = KeeperParams()
    params.account_uid_bytes = ACCOUNT
    params.user = "signed-in@example.invalid"
    params.root_folder = RootFolderNode()
    params.root_folder.subfolders = [UID, "META"]
    target = SharedFolderNode() if shared else UserFolderNode()
    target.uid, target.name, target.parent_uid = UID, "Existing", ""
    metadata = UserFolderNode()
    metadata.uid, metadata.name, metadata.parent_uid = "META", "Metadata", ""
    params.folder_cache = {UID: target, "META": metadata}
    params.subfolder_record_cache = {"META": {"SIDE"}, UID: set()}
    params.shared_folder_cache = (
        {
            UID: {
                "shared_folder_uid": UID,
                "owner_account_uid": "synthesized-current-account",
                "owner_username": params.user,
                "users": [],
                "teams": [],
            }
        }
        if shared
        else {}
    )
    snapshot = SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR)
    if shared:
        snapshot.sharedFolders.add(
            sharedFolderUid=b"1234567890abcdef",  # pragma: allowlist secret
            ownerAccountUid=raw_owner,
        )
    sync = Mock()
    raw_read = Mock(return_value=snapshot)
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(api, "sync_down", sync)
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: api)
    monkeypatch.setattr(api, "communicate_rest", raw_read)
    monkeypatch.setattr(rest_api, "execute_rest", lambda *a, **k: pytest.fail("live transport"))
    rtype = "sharing_shared_folder" if shared else "sharing_folder"
    marker = encode_marker(uid_ref="folder", manifest="owner", resource_type=rtype)
    payload = {
        "uid_ref": "folder",
        "keeper_uid": UID,
        "path": "Existing",
        "_native_owner_verified": True,
    }
    # Use the actual sidecar label, not a test-only provider shortcut.
    from keeper_manifest.providers.commander_cli import _SHARING_PAYLOAD_FIELD_LABEL

    record = LiveRecord(
        "SIDE",
        "Sidecar",
        "login",
        folder_uid,
        {_SHARING_PAYLOAD_FIELD_LABEL: json.dumps(payload)},
        marker,
    )
    writes = Mock(return_value="")

    def _apply_rename(_self, active, **kw):
        node = active.folder_cache.get(kw.get("folder"))
        if node is not None:
            if kw.get("name") is not None:
                node.name = kw["name"]
            if kw.get("color") is not None:
                node.color = kw["color"]
        return writes(active, kw)

    def _apply_share(_self, active, **kw):
        sf = active.shared_folder_cache.get((kw.get("folder") or [None])[0])
        if isinstance(sf, dict) and kw.get("record") == ["*"]:
            if kw.get("can_edit") is not None:
                sf["default_can_edit"] = kw["can_edit"] == "on"
            if kw.get("can_share") is not None:
                sf["default_can_share"] = kw["can_share"] == "on"
        return writes(active, kw)

    monkeypatch.setattr(FolderRenameCommand, "execute", _apply_rename)
    monkeypatch.setattr(ShareFolderCommand, "execute", _apply_share)
    owner = SimpleNamespace(
        _get_keeper_params=lambda: params, _with_keeper_session_refresh=lambda fn: fn()
    )
    handler = SharingHandler(
        run_cmd=Mock(side_effect=lambda args: pytest.fail("unverified generic command path")),
        get_folder_uid=lambda: folder_uid,
        ensure_operator_project_folder=Mock(),
        create_user_folder=Mock(return_value=UID),
        create_shared_folder=Mock(return_value=UID),
        delete_folder=Mock(),
        discover_marker_records=lambda: [record],
        vault_add_login_record=Mock(return_value="SIDE"),
        write_marker=Mock(),
        batch_commands_scope=nullcontext,
        ensure_keepercommander_version_for_apply=lambda: None,
        sharing_upsert_sidecar_route=Mock(),
        sharing_delete_sidecar_route=Mock(),
        get_manifest_name=lambda: "owner",
        state_owner=owner,
    )
    handler._journal_manifest_name = "owner"
    change = Change(
        ChangeKind.UPDATE,
        "folder",
        rtype,
        "Folder",
        keeper_uid=UID,
        manifest_name="owner",
        after={"color": "blue", "_native_owner_verified": True},
    )
    return handler, params, change, writes, sync, raw_read


@pytest.mark.parametrize(
    "damage", ["shared-parent", "missing-parent", "cycle", "wrong-uid", "unlinked-root"]
)
def test_personal_discovery_overwrites_forged_proof(monkeypatch, damage):
    handler, params, change, writes, sync, raw = _case(monkeypatch)
    target = params.folder_cache[UID]
    if damage == "shared-parent":
        ancestor = SharedFolderNode()
        ancestor.uid = "PARENT"
        ancestor.subfolders = [UID]
        params.folder_cache["PARENT"] = ancestor
        target.parent_uid = "PARENT"
    elif damage == "missing-parent":
        target.parent_uid = "MISSING"
    elif damage == "cycle":
        target.parent_uid = UID
    elif damage == "wrong-uid":
        target.uid = "OTHER"
    else:
        params.root_folder.subfolders.remove(UID)
    row = handler._discover_sharing_sidecars()[0]
    assert row.payload["_native_owner_verified"] is False
    assert handler._owns_sharing_row(row, change) is False
    writes.assert_not_called()


def test_personal_proof_survives_normalization_but_is_not_persisted(monkeypatch):
    handler, params, change, writes, sync, raw = _case(monkeypatch)
    row = handler._discover_sharing_sidecars()[0]
    assert row.payload["_native_owner_verified"] is True
    assert (
        _live_rows_by_type([row])["sharing_folder"][0]["payload"]["_native_owner_verified"] is True
    )
    sync.assert_called()
    raw.assert_not_called()
    handler._sharing_upsert_sidecar(payload=row.payload, marker=row.marker, title="Folder")
    created = handler._vault_add_login_record.call_args.args[0]
    assert "_native_owner_verified" not in json.dumps(created)


@pytest.mark.parametrize("raw_owner,expected", [(ACCOUNT, True), (b"", False), (b"foreign", False)])
def test_classic_shared_folder_requires_explicit_raw_owner(monkeypatch, raw_owner, expected):
    handler, params, change, writes, sync, raw = _case(
        monkeypatch, shared=True, raw_owner=raw_owner
    )
    # Both cached values can be synthesized by Commander, including this UID.
    from keepercommander.utils import base64_url_encode

    params.shared_folder_cache[UID]["owner_account_uid"] = base64_url_encode(ACCOUNT)
    row = handler._discover_sharing_sidecars()[0]
    assert row.payload["_native_owner_verified"] is expected
    assert handler._owns_sharing_row(row, change) is expected
    raw.assert_called()


@pytest.mark.parametrize("kind", [ChangeKind.UPDATE, ChangeKind.DELETE])
@pytest.mark.parametrize("shared", [False, True])
def test_mutation_revalidates_instead_of_trusting_prior_payload(monkeypatch, kind, shared):
    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared)
    prior = handler._discover_sharing_sidecars()[0]
    assert prior.payload["_native_owner_verified"] is True
    handler._journal_prior = prior
    change.kind = kind
    if shared:
        raw.return_value.sharedFolders[0].ownerAccountUid = b"foreign"
    else:
        params.folder_cache[UID].type = "shared_folder_folder"
    with pytest.raises(CapabilityError, match="native ownership"):
        if kind is ChangeKind.UPDATE:
            handler._sharing_apply_create_or_update(change)
        else:
            handler._sharing_apply_delete(change)
    writes.assert_not_called()
    handler._create_user_folder.assert_not_called()
    handler._create_shared_folder.assert_not_called()
    handler._delete_folder.assert_not_called()
    handler._sharing_upsert_sidecar_route.assert_not_called()
    handler._sharing_delete_sidecar_route.assert_not_called()


def test_personal_update_uses_pinned_uid_edit_not_mkdir(monkeypatch):
    handler, params, change, writes, sync, raw = _case(monkeypatch, folder_uid=None)
    handler._sharing_apply_create_or_update(change)
    assert writes.call_args.args == (
        params,
        {"name": None, "color": "blue", "quiet": True, "folder": UID},
    )
    handler._run_cmd.assert_not_called()
    handler._create_user_folder.assert_not_called()


def test_native_folder_rename_sends_exact_uid_folder_update(monkeypatch):
    """Execute the real SDK verb, with only the outbound transport stubbed."""
    from keepercommander.commands import folder
    from keepercommander.enforcement import MasterPasswordReentryEnforcer

    real_execute = folder.FolderRenameCommand.execute
    handler, params, change, writes, sync, raw = _case(monkeypatch, folder_uid=None)
    monkeypatch.setattr(folder.FolderRenameCommand, "execute", real_execute)
    params.subfolder_cache = {UID: {"type": "user_folder", "folder_key_unencrypted": b"\x01" * 32}}
    monkeypatch.setattr(MasterPasswordReentryEnforcer, "check_and_enforce", lambda *args: True)
    monkeypatch.setattr(
        folder, "try_resolve_path", lambda *args, **kwargs: pytest.fail("path-based edit")
    )
    posts = []

    def _fake_comm(p, request):
        posts.append(request)
        if (
            request.get("command") == "folder_update"
            and request.get("folder_uid") in p.folder_cache
        ):
            p.folder_cache[request["folder_uid"]].name = "Renamed"
            p.folder_cache[request["folder_uid"]].color = "blue"

    monkeypatch.setattr(folder.api, "communicate", _fake_comm)

    change.after = {"path": "Renamed", "color": "blue"}
    handler._sharing_apply_create_or_update(change)
    assert len(posts) == 1
    assert posts[0]["command"] == "folder_update"
    assert posts[0]["folder_uid"] == UID
    assert posts[0]["folder_type"] == "user_folder"
    handler._run_cmd.assert_not_called()


@pytest.mark.parametrize("failure", ["transport", "incremental", "wrong-folder", "wrong-account"])
def test_shared_owner_unavailable_or_wrong_identity_refuses_without_effects(monkeypatch, failure):
    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=True)
    if failure == "transport":
        raw.side_effect = RuntimeError("offline unavailable")
    elif failure == "incremental":
        raw.return_value.cacheStatus = SyncDown_pb2.KEEP
    elif failure == "wrong-folder":
        raw.return_value.sharedFolders[0].sharedFolderUid = b"other-folder-uid"
    else:
        params.account_uid_bytes = b""
    row = handler._discover_sharing_sidecars()[0]
    assert row.payload["_native_owner_verified"] is False
    with pytest.raises(CapabilityError, match="native ownership"):
        handler._sharing_apply_create_or_update(change)
    writes.assert_not_called()
    handler._sharing_upsert_sidecar_route.assert_not_called()


def test_shared_owned_update_preserved_with_raw_owner_proof(monkeypatch):
    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=True, folder_uid=None)
    keys = ("manage_records", "manage_users", "can_edit", "can_share")
    for key in keys:
        params.shared_folder_cache[UID]["default_" + key] = False
    handler._read_native_shared_folder_defaults = lambda uid: {
        "default_" + key: False for key in keys
    }
    change.after = {"default_can_edit": True}
    handler._sharing_apply_create_or_update(change)
    assert writes.call_args.args[0] is params
    assert writes.call_args.args[1]["folder"] == [UID]
    assert writes.call_args.args[1]["record"] == ["*"]
    assert writes.call_args.args[1]["can_edit"] == "on"
    handler._run_cmd.assert_not_called()
    raw.assert_called()
    handler._create_shared_folder.assert_not_called()
    stored = handler._sharing_upsert_sidecar_route.call_args.kwargs["payload"]
    assert "_native_owner_verified" not in stored


def test_shared_owner_proof_reads_later_page_without_reusing_session_token(monkeypatch):
    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=True)
    params.sync_down_token = b"existing-session-token"
    first = SyncDown_pb2.SyncDownResponse(
        cacheStatus=SyncDown_pb2.CLEAR, hasMore=True, continuationToken=b"next-page"
    )
    second = raw.return_value
    second.cacheStatus = SyncDown_pb2.KEEP
    tokens = []

    def read(p, request, endpoint, **kwargs):
        assert p is params and endpoint == "vault/sync_down"
        tokens.append(bytes(request.continuationToken))
        return first if len(tokens) == 1 else second

    raw.side_effect = read
    row = handler._discover_sharing_sidecars()[0]
    assert row.payload["_native_owner_verified"] is True
    assert tokens == [b"", b"next-page"]
    assert params.sync_down_token == b"existing-session-token"
    writes.assert_not_called()


def test_duplicate_raw_folder_uid_never_proves_owner(monkeypatch):
    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=True)
    raw.return_value.sharedFolders.add(
        sharedFolderUid=b"1234567890abcdef",  # pragma: allowlist secret
        ownerAccountUid=ACCOUNT,
    )
    assert handler._discover_sharing_sidecars()[0].payload["_native_owner_verified"] is False
    with pytest.raises(CapabilityError, match="native ownership"):
        handler._sharing_apply_delete(change)
    handler._delete_folder.assert_not_called()
    writes.assert_not_called()


@pytest.mark.parametrize("path", ["Renamed", "New Parent/Existing"])
def test_personal_rename_is_uid_bound_and_parent_move_refuses(monkeypatch, path):
    handler, params, change, writes, sync, raw = _case(monkeypatch, folder_uid=None)
    change.after = {"path": path}
    if "/" in path:
        with pytest.raises(CapabilityError, match="parent moves"):
            handler._sharing_apply_create_or_update(change)
        writes.assert_not_called()
        handler._sharing_upsert_sidecar_route.assert_not_called()
    else:
        handler._sharing_apply_create_or_update(change)
        assert writes.call_args.args[0] is params
        assert writes.call_args.args[1] == {
            "name": "Renamed",
            "color": None,
            "quiet": True,
            "folder": UID,
        }
        handler._run_cmd.assert_not_called()
        handler._sharing_upsert_sidecar_route.assert_called_once()
    handler._create_user_folder.assert_not_called()


@pytest.mark.parametrize(
    "after",
    [
        {"path": "/"},
        {"parent_folder_uid_ref": "keeper-vault-sharing:folders:new-parent"},
    ],
)
def test_personal_update_refuses_root_name_or_parent_reference_move(monkeypatch, after):
    handler, params, change, writes, sync, raw = _case(monkeypatch)
    change.after = after
    with pytest.raises(CapabilityError):
        handler._sharing_apply_create_or_update(change)
    writes.assert_not_called()
    handler._sharing_upsert_sidecar_route.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_uid_update_rechecks_native_owner_after_preflight_before_write(monkeypatch, shared):
    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared)
    if shared:
        change.after = {"default_can_edit": True}
        handler._read_native_shared_folder_defaults = lambda uid: {
            "default_" + key: False
            for key in ("manage_records", "manage_users", "can_edit", "can_share")
        }
    original = handler._require_owned_sharing_folder

    def lose_owner_after_preflight(c):
        prior = original(c)
        if shared:
            raw.return_value.sharedFolders[0].ownerAccountUid = b"foreign-account"
        else:
            params.folder_cache[UID].type = "shared_folder_folder"
        return prior

    handler._require_owned_sharing_folder = lose_owner_after_preflight
    with pytest.raises(CapabilityError, match="native ownership"):
        handler._sharing_apply_create_or_update(change)
    writes.assert_not_called()
    handler._sharing_upsert_sidecar_route.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_uid_update_refresh_retry_requires_new_owner_proof(monkeypatch, shared):
    from keeper_manifest.providers._commander.provider_helpers import _KeeperSessionExpiredError

    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared)
    if shared:
        change.after = {"default_can_edit": True}
        handler._read_native_shared_folder_defaults = lambda uid: {
            "default_" + key: False
            for key in ("manage_records", "manage_users", "can_edit", "can_share")
        }
    original = handler._require_owned_sharing_folder
    phases = []

    def begin_write_after_preflight(c):
        prior = original(c)

        def first_read_expires(p):
            phases.append("read")
            if len(phases) == 1:
                raise _KeeperSessionExpiredError("expired")

        sync.side_effect = first_read_expires
        return prior

    def refresh(fn):
        try:
            return fn()
        except _KeeperSessionExpiredError:
            phases.append("refresh")
            if shared:
                raw.return_value.sharedFolders[0].ownerAccountUid = b"foreign-account"
            else:
                params.folder_cache[UID].type = "shared_folder_folder"
            return fn()

    handler._require_owned_sharing_folder = begin_write_after_preflight
    handler._state_owner._with_keeper_session_refresh = refresh
    with pytest.raises(CapabilityError, match="native ownership"):
        handler._sharing_apply_create_or_update(change)
    assert phases == ["read", "refresh", "read"]
    writes.assert_not_called()
    handler._sharing_upsert_sidecar_route.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_create_never_adopts_existing_path_or_returned_existing_uid(monkeypatch, shared):
    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared)
    change.kind = ChangeKind.CREATE
    change.keeper_uid = None
    change.after = {"path": "Existing"}
    with pytest.raises(CapabilityError, match="existing|ambiguous"):
        handler._sharing_apply_create_or_update(change)
    handler._create_user_folder.assert_not_called()
    handler._create_shared_folder.assert_not_called()
    handler._sharing_upsert_sidecar_route.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_create_rejects_unproven_uid_after_native_create(monkeypatch, shared):
    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared)
    change.kind = ChangeKind.CREATE
    change.keeper_uid = None
    change.after = {"path": "New"}
    with pytest.raises(CapabilityError, match="native creation|native ownership"):
        handler._sharing_apply_create_or_update(change)
    handler._sharing_upsert_sidecar_route.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_create_binds_real_pinned_command_response_uid_to_owned_cache(monkeypatch, shared):
    """Only the UID returned by the SDK folder_add may be persisted as identity."""
    from keepercommander import api

    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared)
    params.data_key = b"\x01" * 32
    params.current_folder = ""
    change.kind = ChangeKind.CREATE
    change.keeper_uid = None
    change.after = {"path": "New"}
    new_uid = "YWJjZGVmZ2hpamtsbW5vcA"
    posts = []
    monkeypatch.setattr(api, "generate_record_uid", lambda: new_uid)

    def send(p, request):
        assert p is params
        posts.append(request)
        node = SharedFolderNode() if shared else UserFolderNode()
        node.uid, node.name, node.parent_uid = new_uid, "New", ""
        params.folder_cache[new_uid] = node
        params.root_folder.subfolders.append(new_uid)
        if shared:
            params.shared_folder_cache[new_uid] = {
                "shared_folder_uid": new_uid,
                "default_manage_records": bool(request.get("manage_records", False)),
                "default_manage_users": bool(request.get("manage_users", False)),
                "default_can_edit": bool(request.get("can_edit", False)),
                "default_can_share": bool(request.get("can_share", False)),
            }
            raw.return_value.sharedFolders.add(
                sharedFolderUid=b"abcdefghijklmnop", ownerAccountUid=ACCOUNT
            )
        return {"result": "success"}

    monkeypatch.setattr(api, "communicate", send)
    created = handler._sharing_apply_create_or_update(change)
    assert created == new_uid
    assert len(posts) == 1
    assert posts[0]["command"] == "folder_add"
    assert posts[0]["folder_uid"] == new_uid
    assert posts[0]["folder_type"] == ("shared_folder" if shared else "user_folder")
    stored = handler._sharing_upsert_sidecar_route.call_args.kwargs["payload"]
    assert stored["keeper_uid"] == new_uid
    assert "_native_owner_verified" not in stored
    handler._run_cmd.assert_not_called()


def test_create_refresh_retry_rechecks_parent_owner_before_command(monkeypatch):
    from keepercommander.commands.folder import FolderMakeCommand

    from keeper_manifest.providers._commander.provider_helpers import _KeeperSessionExpiredError

    handler, params, change, writes, sync, raw = _case(monkeypatch)
    change.kind = ChangeKind.CREATE
    change.keeper_uid = None
    change.after = {"path": "Existing/New"}
    create = Mock(return_value="UNSAFE")
    monkeypatch.setattr(FolderMakeCommand, "execute", create)
    phases = []

    def sync_then_expire(p):
        phases.append("read")
        if len(phases) == 1:
            raise _KeeperSessionExpiredError("expired")

    def refresh(fn):
        try:
            return fn()
        except _KeeperSessionExpiredError:
            phases.append("refresh")
            params.folder_cache[UID].type = "shared_folder_folder"
            return fn()

    sync.side_effect = sync_then_expire
    handler._state_owner._with_keeper_session_refresh = refresh
    with pytest.raises(CapabilityError, match="parent ownership"):
        handler._sharing_apply_create_or_update(change)
    assert phases == ["read", "refresh", "read"]
    create.assert_not_called()
    handler._sharing_upsert_sidecar_route.assert_not_called()


def test_create_parent_ref_resolution_cannot_invalidate_later_native_proof(monkeypatch):
    from keepercommander.commands.folder import FolderMakeCommand

    handler, params, change, writes, sync, raw = _case(monkeypatch)
    change.kind = ChangeKind.CREATE
    change.keeper_uid = None
    change.after = {
        "path": "Existing/New",
        "parent_folder_uid_ref": "keeper-vault-sharing:folders:parent",
    }
    create = Mock(return_value="UNSAFE")
    monkeypatch.setattr(FolderMakeCommand, "execute", create)

    def resolve_parent(ref, *, expected_resource_type):
        assert ref == "keeper-vault-sharing:folders:parent"
        assert expected_resource_type == "sharing_folder"
        params.folder_cache[UID].type = "shared_folder_folder"
        return UID

    handler._route_resolve_ref = resolve_parent
    with pytest.raises(CapabilityError, match="parent ownership"):
        handler._sharing_apply_create_or_update(change)
    create.assert_not_called()
    handler._sharing_upsert_sidecar_route.assert_not_called()


@pytest.mark.parametrize("outcome", ["existing-uid", "duplicate-after-create"])
def test_create_refuses_uid_reuse_or_post_create_path_race(monkeypatch, outcome):
    from keepercommander.commands.folder import FolderMakeCommand

    handler, params, change, writes, sync, raw = _case(monkeypatch)
    change.kind = ChangeKind.CREATE
    change.keeper_uid = None
    change.after = {"path": "New"}

    def native_create(_command, active, **parsed):
        assert active is params and parsed["folder"] == "New"
        if outcome == "existing-uid":
            return UID
        for uid in ("CREATED", "FOREIGN"):
            node = UserFolderNode()
            node.uid, node.name, node.parent_uid = uid, "New", ""
            params.folder_cache[uid] = node
            params.root_folder.subfolders.append(uid)
        return "CREATED"

    monkeypatch.setattr(FolderMakeCommand, "execute", native_create)
    with pytest.raises(CapabilityError, match="creation outcome uncertain"):
        handler._sharing_apply_create_or_update(change)
    handler._sharing_upsert_sidecar_route.assert_not_called()
    handler._run_cmd.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_folder_delete_rechecks_owner_after_preflight_before_native_command(monkeypatch, shared):
    from keepercommander.commands.folder import FolderRemoveCommand

    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared)
    change.kind = ChangeKind.DELETE
    handler._journal_prior = handler._discover_sharing_sidecars()[0]
    native_delete = Mock()
    monkeypatch.setattr(FolderRemoveCommand, "execute", native_delete)
    original = handler._require_owned_sharing_folder

    def lose_owner(change):
        result = original(change)
        if shared:
            raw.return_value.sharedFolders[0].ownerAccountUid = b"foreign"
        else:
            params.folder_cache[UID].type = "shared_folder_folder"
        return result

    handler._require_owned_sharing_folder = lose_owner
    with pytest.raises(CapabilityError, match="native ownership"):
        handler._sharing_apply_delete(change)
    native_delete.assert_not_called()
    handler._delete_folder.assert_not_called()
    handler._sharing_delete_sidecar_route.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_folder_delete_refresh_retry_requires_fresh_owner_proof(monkeypatch, shared):
    from keepercommander.commands.folder import FolderRemoveCommand

    from keeper_manifest.providers._commander.provider_helpers import _KeeperSessionExpiredError

    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared)
    native_delete = Mock()
    monkeypatch.setattr(FolderRemoveCommand, "execute", native_delete)
    phases = []

    def sync_then_expire(p):
        phases.append("sync")
        if len(phases) == 1:
            raise _KeeperSessionExpiredError("expired")

    def refresh(fn):
        try:
            return fn()
        except _KeeperSessionExpiredError:
            phases.append("refresh")
            if shared:
                raw.return_value.sharedFolders[0].ownerAccountUid = b"foreign"
            else:
                params.folder_cache[UID].type = "shared_folder_folder"
            return fn()

    sync.side_effect = sync_then_expire
    handler._state_owner._with_keeper_session_refresh = refresh
    with pytest.raises(CapabilityError, match="native ownership"):
        handler._run_owned_sharing_update(
            UID,
            change.resource_type,
            ["rmdir", "-f", "-q", UID],
        )
    assert phases == ["sync", "refresh", "sync"]
    native_delete.assert_not_called()
    handler._sharing_delete_sidecar_route.assert_not_called()


@pytest.mark.parametrize(
    "operation",
    ["grantee", "revoke", "record", "default-record"],
)
def test_acl_native_write_refuses_foreign_owner_without_generic_fallback(monkeypatch, operation):
    from keepercommander.commands.register import ShareFolderCommand

    handler, params, change, writes, sync, raw = _case(
        monkeypatch, shared=True, raw_owner=b"foreign"
    )
    native_write = Mock()
    monkeypatch.setattr(ShareFolderCommand, "execute", native_write)
    if operation == "grantee":

        def invoke():
            handler._share_folder_to_grantee(
                shared_folder_uid=UID,
                grantee_kind="user",
                identifier="recipient@example.invalid",
                manage_records=False,
                manage_users=False,
            )
    elif operation == "revoke":

        def invoke():
            handler._revoke_folder_grantee(
                shared_folder_uid=UID,
                grantee_kind="user",
                identifier="recipient@example.invalid",
            )
    elif operation == "record":

        def invoke():
            handler._share_record_to_shared_folder(
                shared_folder_uid=UID,
                record_uid="REC",
                can_edit=False,
                can_share=False,
            )
    else:

        def invoke():
            handler._set_shared_folder_default_record_share(
                shared_folder_uid=UID, can_edit=False, can_share=False
            )

    with pytest.raises(CapabilityError, match="native ownership"):
        invoke()
    native_write.assert_not_called()
    handler._run_cmd.assert_not_called()


def test_acl_refresh_retry_rechecks_raw_owner_before_write(monkeypatch):
    from keepercommander.commands.register import ShareFolderCommand

    from keeper_manifest.providers._commander.provider_helpers import _KeeperSessionExpiredError

    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=True)
    native_write = Mock()
    monkeypatch.setattr(ShareFolderCommand, "execute", native_write)
    sync.side_effect = [
        _KeeperSessionExpiredError("expired"),
        None,
    ]
    attempts = []

    def refresh(fn):
        try:
            return fn()
        except _KeeperSessionExpiredError:
            attempts.append("refresh")
            raw.return_value.sharedFolders[0].ownerAccountUid = b"foreign"
            return fn()

    handler._state_owner._with_keeper_session_refresh = refresh
    with pytest.raises(CapabilityError, match="native ownership"):
        handler._share_folder_to_grantee(
            shared_folder_uid=UID,
            grantee_kind="user",
            identifier="recipient@example.invalid",
            manage_records=False,
            manage_users=False,
        )
    assert attempts == ["refresh"]
    native_write.assert_not_called()
    handler._run_cmd.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_owned_folder_or_acl_command_failure_is_never_implicitly_replayed(monkeypatch, shared):
    from keepercommander.commands.folder import FolderRemoveCommand
    from keepercommander.commands.register import ShareFolderCommand

    from keeper_manifest.providers._commander.provider_helpers import _KeeperSessionExpiredError

    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared, folder_uid=None)
    attempts = Mock(side_effect=_KeeperSessionExpiredError("expired after native write"))
    refresh_retries = []

    def refresh(fn):
        try:
            return fn()
        except _KeeperSessionExpiredError:
            refresh_retries.append("retry")
            return fn()

    handler._state_owner._with_keeper_session_refresh = refresh
    if shared:
        monkeypatch.setattr(ShareFolderCommand, "execute", attempts)

        def invoke():
            handler._share_folder_to_grantee(
                shared_folder_uid=UID,
                grantee_kind="user",
                identifier="recipient@example.invalid",
                manage_records=False,
                manage_users=False,
            )
    else:
        change.kind = ChangeKind.DELETE
        handler._journal_prior = handler._discover_sharing_sidecars()[0]
        params.subfolder_record_cache = {UID: set()}
        monkeypatch.setattr(FolderRemoveCommand, "execute", attempts)

        def invoke():
            handler._sharing_apply_delete(change)

    with pytest.raises(CapabilityError, match="uncertain"):
        invoke()
    attempts.assert_called_once()
    assert refresh_retries == []
    handler._sharing_delete_sidecar_route.assert_not_called()


@pytest.mark.parametrize("shared", [False, True])
def test_real_pinned_folder_delete_sends_only_owned_uid_and_requires_absence(monkeypatch, shared):
    from keepercommander import api
    from keepercommander.enforcement import MasterPasswordReentryEnforcer

    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=shared, folder_uid=None)
    change.kind = ChangeKind.DELETE
    params.current_folder = ""
    params.subfolder_record_cache = {UID: set()}
    posts = []
    monkeypatch.setattr(MasterPasswordReentryEnforcer, "check_and_enforce", lambda *a: True)

    def send(active, request):
        assert active is params
        posts.append(request)
        if request["command"] == "pre_delete":
            return {
                "result": "success",
                "pre_delete_response": {
                    "would_delete": {"deletion_summary": []},
                    "pre_delete_token": "OFFLINE",
                },
            }
        assert request == {"command": "delete", "pre_delete_token": "OFFLINE"}
        params.folder_cache.pop(UID)
        params.shared_folder_cache.pop(UID, None)
        params.root_folder.subfolders.remove(UID)
        return {"result": "success"}

    monkeypatch.setattr(api, "communicate", send)
    handler._sharing_apply_delete(change)
    assert [post["command"] for post in posts] == ["pre_delete", "delete"]
    assert posts[0]["objects"] == [
        {
            "delete_resolution": "unlink",
            "object_uid": UID,
            "object_type": "shared_folder" if shared else "user_folder",
            "from_type": "user_folder",
        }
    ]
    handler._delete_folder.assert_not_called()
    handler._sharing_delete_sidecar_route.assert_called_once_with("folder", change.resource_type)


def test_folder_delete_nonempty_or_missing_absence_never_removes_sidecar(monkeypatch):
    from keepercommander.commands.folder import FolderRemoveCommand

    handler, params, change, writes, sync, raw = _case(monkeypatch, folder_uid=None)
    change.kind = ChangeKind.DELETE
    params.subfolder_record_cache = {UID: {"RECORD"}}
    native_delete = Mock()
    monkeypatch.setattr(FolderRemoveCommand, "execute", native_delete)
    with pytest.raises(CapabilityError, match="empty exact folder"):
        handler._sharing_apply_delete(change)
    native_delete.assert_not_called()

    params.subfolder_record_cache[UID].clear()
    with pytest.raises(CapabilityError, match="uncertain"):
        handler._sharing_apply_delete(change)
    native_delete.assert_called_once()
    handler._sharing_delete_sidecar_route.assert_not_called()


def test_native_sole_owner_revoke_defers_only_for_pending_parent_delete(monkeypatch):
    from keepercommander.commands.register import ShareFolderCommand
    from keepercommander.error import CommandError

    handler, params, change, writes, sync, raw = _case(monkeypatch, shared=True, folder_uid=None)
    message = (
        "Cannot remove yourself from this shared folder: no other participant "
        "has manage users and manage records permission."
    )
    attempts = Mock(side_effect=CommandError("share-folder", message))
    monkeypatch.setattr(ShareFolderCommand, "execute", attempts)
    payload = {
        "kind": "grantee",
        "shared_folder_uid": UID,
        "grantee": {"kind": "user", "user_email": params.user},
    }
    change.kind = ChangeKind.DELETE
    change.uid_ref = "self"
    handler._state_owner._pending_deleted_sf_uids = {UID}
    handler._state_owner._deferred_sole_owner_revokes = set()
    handler._sharing_revoke_share_folder_acl(payload, change=change)
    assert handler._state_owner._deferred_sole_owner_revokes == {"self"}
    attempts.assert_called_once()
    handler._run_cmd.assert_not_called()

    handler._state_owner._pending_deleted_sf_uids = set()
    with pytest.raises(CapabilityError, match="no other participant"):
        handler._sharing_revoke_share_folder_acl(payload, change=change)
    assert attempts.call_count == 2


@pytest.mark.parametrize(
    "share_mode",
    [
        "flag",
        "sf_records_dict",
        "sf_records_str",
        "sfr_cache_key",
        "sfr_cache_set",
        "subfolder_in_sf_cache",
        "subfolder_type_shared",
        "sidecar_folder_shared",
    ],
)
def test_discover_sharing_sidecars_rejects_shared_sidecar(monkeypatch, share_mode):
    from keepercommander.params import RecordOwner

    handler, params, change, writes, sync, raw = _case(monkeypatch)
    params.record_cache["SIDE"] = {"record_uid": "SIDE"}
    params.record_owner_cache["SIDE"] = RecordOwner(True, ACCOUNT)
    if share_mode == "flag":
        params.record_cache["SIDE"]["shared"] = True
    elif share_mode == "sf_records_dict":
        params.shared_folder_cache = {"SF_SIDE": {"records": [{"record_uid": "SIDE"}]}}
    elif share_mode == "sf_records_str":
        params.shared_folder_cache = {"SF_SIDE": {"records": ["SIDE"]}}
    elif share_mode == "sfr_cache_key":
        params.shared_folder_record_cache = {"SIDE": "SF_SIDE"}
    elif share_mode == "sfr_cache_set":
        params.shared_folder_record_cache = {"SF_SIDE": {"SIDE"}}
    elif share_mode == "subfolder_in_sf_cache":
        params.shared_folder_cache = {"SF_SIDE": {}}
        params.subfolder_record_cache = {"SF_SIDE": {"SIDE"}}
    elif share_mode == "subfolder_type_shared":
        sf_node = SharedFolderNode()
        sf_node.uid, sf_node.parent_uid = "SF_SIDE", ""
        params.folder_cache["SF_SIDE"] = sf_node
        sub_node = UserFolderNode()
        sub_node.uid, sub_node.parent_uid = "SUB_SIDE", "SF_SIDE"
        params.folder_cache["SUB_SIDE"] = sub_node
        params.subfolder_record_cache = {"SUB_SIDE": {"SIDE"}}
    elif share_mode == "sidecar_folder_shared":
        params.shared_folder_cache = {"META": {"shared_folder_uid": "META", "records": []}}

    with pytest.raises(CapabilityError, match="sharing sidecar record is shared"):
        handler._discover_sharing_sidecars()


@pytest.mark.parametrize(
    "share_mode",
    ["flag", "sf_records_str", "sfr_cache_set", "subfolder_in_sf_cache"],
)
def test_verify_sidecar_record_owned_refuses_shared_sidecar_before_rm(monkeypatch, share_mode):
    from keepercommander.params import RecordOwner

    handler, params, change, writes, sync, raw = _case(monkeypatch)
    params.record_cache["SIDE"] = {"record_uid": "SIDE"}
    params.record_owner_cache["SIDE"] = RecordOwner(True, ACCOUNT)
    if share_mode == "flag":
        params.record_cache["SIDE"]["shared"] = True
    elif share_mode == "sf_records_str":
        params.shared_folder_cache = {"SF_SIDE": {"records": ["SIDE"]}}
    elif share_mode == "sfr_cache_set":
        params.shared_folder_record_cache = {"SF_SIDE": {"SIDE"}}
    elif share_mode == "subfolder_in_sf_cache":
        params.shared_folder_cache = {"SF_SIDE": {}}
        params.subfolder_record_cache = {"SF_SIDE": {"SIDE"}}

    with pytest.raises(CapabilityError, match="sharing sidecar record is shared"):
        handler._verify_sidecar_record_owned(
            "SIDE", uid_ref="folder", resource_type="sharing_folder"
        )
    handler._run_cmd.assert_not_called()
