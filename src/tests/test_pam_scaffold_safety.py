"""Offline regressions for PAM scaffold identity and ownership boundaries."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from keeper_manifest.core import Change, ChangeKind, Plan
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.providers._commander_cli_helpers import (
    _assert_pam_scaffold_shared_folder,
    _entry_uid_by_name,
    _pam_shared_folder_owner_uids,
)
from keeper_manifest.providers._commander_handlers._pam_core_apply import _PamCoreApplyMixin
from keeper_manifest.providers._commander_handlers._pam_core_gateway import _PamCoreGatewayMixin


def _node(uid: str, name: str, parent: str = "", kind: str = "user_folder"):
    return SimpleNamespace(uid=uid, name=name, parent_uid=parent, type=kind)


def _install_pam_discovery_scope(monkeypatch, provider, nodes, params=None):
    """Supply native folders and an independent server-owner response offline."""
    params = params if params is not None else SimpleNamespace()
    params.user = "owner@example.test"
    params.account_uid_bytes = b"owner"
    params.folder_cache = {node.uid: node for node in nodes}
    params.shared_folder_cache = {
        node.uid: {
            "shared_folder_uid": node.uid,
            "users": [{"username": params.user}],
            "teams": [],
        }
        for node in nodes
        if node.type == "shared_folder"
    }
    params.server_owner_uids = dict.fromkeys(params.shared_folder_cache, "b3duZXI")
    provider._keeper_params = params
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_enrich_pam_remote_browser_dag_options", lambda _records: None)
    api = SimpleNamespace(sync_down=Mock())
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.keeper_api_module", lambda: api
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_gateway._pam_shared_folder_owner_uids",
        lambda active, _api: dict(active.server_owner_uids),
    )
    return params


def _scaffold(monkeypatch):
    params = SimpleNamespace(
        server_owner_uids={"res": "b3duZXI", "usr": "b3duZXI"},
        user="owner@example.test",
        account_uid_bytes=b"owner",
        folder_cache={
            "root": _node("root", "PAM Environments"),
            "project": _node("project", "Project", "root"),
            "res": _node("res", "Project - Resources", "project", "shared_folder"),
            "usr": _node("usr", "Project - Users", "project", "shared_folder"),
        },
        shared_folder_cache={
            uid: {
                "shared_folder_uid": uid,
                "owner_account_uid": "b3duZXI",
                "owner_username": "owner@example.test",
                "users": [{"username": "owner@example.test"}],
                "teams": [],
            }
            for uid in ("res", "usr")
        },
    )
    handler = _PamCoreGatewayMixin()
    handler._get_keeper_params = lambda: params
    handler._with_keeper_session_refresh = lambda operation: operation()
    handler._run_cmd = Mock(return_value="")
    handler._ensure_folder_exists = Mock()
    handler._ensure_shared_folder_exists = Mock()
    handler._share_folder_to_ksm_app = Mock()
    handler._set_folder_uid = Mock()
    handler._set_last_resolved_folder_uid = Mock()
    handler._set_resolved_resources_folder_uid = Mock()
    handler._set_last_resolved_users_folder_uid = Mock()
    api = SimpleNamespace(sync_down=Mock())
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.keeper_api_module", lambda: api
    )
    for module in ("_pam_core_gateway", "_pam_core_apply"):
        monkeypatch.setattr(
            f"keeper_manifest.providers._commander_handlers.{module}._pam_shared_folder_owner_uids",
            lambda active, _api: dict(active.server_owner_uids),
        )
    return handler, params


@pytest.mark.parametrize("raw_owner", [b"", b"foreign"])
def test_scaffold_rejects_both_synthesized_owner_fields(monkeypatch, raw_owner):
    """Neither sync_down's fallback UID nor its derived username is proof."""
    from keepercommander.proto import SyncDown_pb2

    handler, params = _scaffold(monkeypatch)
    uid = "Zm9sZGVy"
    params.folder_cache[uid] = _node(uid, "Shared in", kind="shared_folder")
    params.shared_folder_cache[uid] = {
        "shared_folder_uid": uid,
        "owner_account_uid": "b3duZXI",
        "owner_username": params.user,
        "users": [{"username": params.user, "manage_users": True}],
        "teams": [],
    }
    response = SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR)
    response.sharedFolders.add(sharedFolderUid=b"folder", ownerAccountUid=raw_owner)
    api = SimpleNamespace(communicate_rest=Mock(return_value=response))
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module", lambda: api
    )
    with pytest.raises((OwnershipError, CapabilityError), match="owner"):
        _assert_pam_scaffold_shared_folder(params, uid)
    handler._run_cmd.assert_not_called()
    handler._share_folder_to_ksm_app.assert_not_called()


def test_raw_server_owner_snapshot_is_paginated_read_only_and_explicit():
    from keepercommander.proto import SyncDown_pb2

    params = SimpleNamespace(sync_down_token=b"existing-session-token")
    pages = [
        SyncDown_pb2.SyncDownResponse(
            cacheStatus=SyncDown_pb2.CLEAR, hasMore=True, continuationToken=b"next"
        ),
        SyncDown_pb2.SyncDownResponse(),
    ]
    pages[0].sharedFolders.add(sharedFolderUid=b"owned", ownerAccountUid=b"owner")
    # Absence is retained as unknown, never inferred from the session.
    pages[1].sharedFolders.add(sharedFolderUid=b"unknown")
    tokens = []

    def read(active, request, endpoint, *, rs_type):
        assert active is params
        assert endpoint == "vault/sync_down"
        assert rs_type is SyncDown_pb2.SyncDownResponse
        tokens.append(request.continuationToken)
        return pages[len(tokens) - 1]

    assert _pam_shared_folder_owner_uids(params, SimpleNamespace(communicate_rest=read)) == {
        "b3duZWQ": "b3duZXI",
        "dW5rbm93bg": "",
    }
    assert tokens == [b"", b"next"]
    assert params.sync_down_token == b"existing-session-token"


def test_raw_server_owner_snapshot_rejects_later_clear_reset():
    from keepercommander.proto import SyncDown_pb2

    pages = [
        SyncDown_pb2.SyncDownResponse(
            cacheStatus=SyncDown_pb2.CLEAR, hasMore=True, continuationToken=b"next"
        ),
        SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR),
    ]
    pages[0].sharedFolders.add(sharedFolderUid=b"owned", ownerAccountUid=b"owner")
    params = SimpleNamespace(sync_down_token=b"existing-session-token")
    api = SimpleNamespace(communicate_rest=Mock(side_effect=pages))
    with pytest.raises(CapabilityError, match="authoritative server ownership"):
        _pam_shared_folder_owner_uids(params, api)
    assert api.communicate_rest.call_count == 2
    assert params.sync_down_token == b"existing-session-token"


@pytest.mark.parametrize(
    "unsafe", ["incremental", "no_token", "repeated_token", "duplicate", "rpc"]
)
def test_raw_server_owner_snapshot_refuses_incomplete_or_conflicting_evidence(unsafe):
    from keepercommander.proto import SyncDown_pb2

    response = SyncDown_pb2.SyncDownResponse(cacheStatus=SyncDown_pb2.CLEAR)
    response.sharedFolders.add(sharedFolderUid=b"folder", ownerAccountUid=b"owner")
    if unsafe == "incremental":
        response.cacheStatus = SyncDown_pb2.KEEP
    elif unsafe == "duplicate":
        response.sharedFolders.add(sharedFolderUid=b"folder", ownerAccountUid=b"other")
    elif unsafe in {"no_token", "repeated_token"}:
        response.hasMore = True
        if unsafe == "repeated_token":
            response.continuationToken = b"repeat"
            response.sharedFolders.clear()
    api = SimpleNamespace(
        communicate_rest=Mock(
            return_value=response,
            side_effect=RuntimeError("transport") if unsafe == "rpc" else None,
        )
    )
    with pytest.raises(CapabilityError, match="authoritative server ownership"):
        _pam_shared_folder_owner_uids(SimpleNamespace(), api)
    assert api.communicate_rest.call_count <= 2


@pytest.mark.parametrize("raw_owner", ["", "foreign"])
@pytest.mark.parametrize("operation", ["plan", "apply", "discover"])
def test_synthesized_cache_cannot_authorize_scaffold_operation(
    monkeypatch, caplog, raw_owner, operation
):
    handler, params = _scaffold(monkeypatch)
    # Both cache owner fields still match self, including a self-only user list.
    params.server_owner_uids["usr"] = raw_owner
    caplog.set_level("INFO", logger="keeper_manifest.providers.commander_cli")
    with pytest.raises(OwnershipError, match="ownership is unproven"):
        if operation == "plan":
            handler.resolve_project_scaffold_folders("Project")
        elif operation == "apply":
            handler.ensure_reference_project_scaffold(project_name="Project", gateway_app_uid="app")
        else:
            handler.validate_pam_discovery_folders(["res", "usr"])
    assert "PAM selected" not in caplog.text
    handler._run_cmd.assert_not_called()
    handler._set_folder_uid.assert_not_called()
    handler._share_folder_to_ksm_app.assert_not_called()


@pytest.mark.parametrize("operation", ["plan", "apply", "discover"])
def test_verified_scaffold_selection_logs_only_safe_target_proof(monkeypatch, caplog, operation):
    handler, params = _scaffold(monkeypatch)
    params.folder_cache["nested"] = _node(
        "nested", "Secret nested folder", "res", "shared_folder_folder"
    )
    params.folder_cache["nested"].shared_folder_uid = "res"
    caplog.set_level("INFO", logger="keeper_manifest.providers.commander_cli")
    if operation == "plan":
        handler.resolve_project_scaffold_folders("Project")
    elif operation == "apply":
        handler.ensure_reference_project_scaffold(project_name="Project", gateway_app_uid="app")
    else:
        handler.validate_pam_discovery_folders(["res", "usr"])
    messages = [
        record.getMessage() for record in caplog.records if "PAM selected" in record.message
    ]
    assert len(messages) == 2
    for uid in ("res", "usr"):
        assert any(
            f"folder_uid='{uid}' type=shared_folder owner_proof=server_ownerAccountUid" in message
            for message in messages
        )
    assert params.user not in caplog.text
    assert "nested" not in caplog.text
    assert "b3duZXI" not in caplog.text


def test_personal_only_discovery_needs_no_shared_owner_snapshot(monkeypatch, caplog):
    handler, params = _scaffold(monkeypatch)
    params.folder_cache["personal"] = _node("personal", "Private records")
    read = Mock(side_effect=AssertionError("unrelated shared folders need no owner RPC"))
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_gateway._pam_shared_folder_owner_uids",
        read,
    )
    caplog.set_level("INFO", logger="keeper_manifest.providers.commander_cli")
    active, verified = handler.validate_pam_discovery_folders(["personal"])
    assert active is params and verified == frozenset({"personal"})
    read.assert_not_called()
    assert "type=user_folder owner_proof=personal_ancestry_to_root" in caplog.text


@pytest.mark.parametrize(
    "entries",
    [
        [{"name": "Resources", "uid": "one"}, {"name": "Resources", "uid": "two"}],
        [{"name": "Resources", "uid": "one"}, {"title": "Resources"}],
        [{"name": "Resources", "uid": "one"}, {"name": "resources", "uid": "two"}],
    ],
)
def test_folder_name_lookup_refuses_ambiguous_or_incomplete_matches(entries):
    with pytest.raises(OwnershipError, match="ambiguous|missing"):
        _entry_uid_by_name(entries, "Resources")


def test_folder_name_lookup_does_not_select_record_with_same_title():
    assert (
        _entry_uid_by_name(
            [
                {"type": "record", "title": "Resources", "uid": "record"},
                {"type": "folder", "name": "Resources", "uid": "folder"},
            ],
            "Resources",
        )
        == "folder"
    )


@pytest.mark.parametrize("level", ["root", "project", "res", "usr"])
def test_scaffold_refuses_duplicate_names_before_any_effect(monkeypatch, level):
    handler, params = _scaffold(monkeypatch)
    node = params.folder_cache[level]
    params.folder_cache["duplicate"] = _node("duplicate", node.name, node.parent_uid, node.type)
    with pytest.raises((OwnershipError, CapabilityError), match="ambiguous"):
        handler.ensure_reference_project_scaffold(project_name="Project", gateway_app_uid="app")
    handler._run_cmd.assert_not_called()
    handler._share_folder_to_ksm_app.assert_not_called()
    handler._set_folder_uid.assert_not_called()


@pytest.mark.parametrize("unsafe", ["foreign", "unknown", "user", "team", "wrong_type"])
def test_scaffold_refuses_foreign_shared_or_unproven_folders_before_effects(monkeypatch, unsafe):
    handler, params = _scaffold(monkeypatch)
    cached = params.shared_folder_cache["usr"]
    if unsafe == "foreign":
        cached["owner_account_uid"] = "other"
    elif unsafe == "unknown":
        cached.pop("owner_account_uid")
        cached.pop("owner_username")
        params.server_owner_uids["usr"] = ""
    elif unsafe == "user":
        cached["users"].append({"username": "other@example.test"})
    elif unsafe == "team":
        cached["teams"].append({"team_uid": "team"})
    else:
        params.folder_cache["usr"].type = "user_folder"
    with pytest.raises((OwnershipError, CapabilityError)):
        handler.ensure_reference_project_scaffold(project_name="Project", gateway_app_uid="app")
    handler._run_cmd.assert_not_called()
    handler._share_folder_to_ksm_app.assert_not_called()
    handler._set_folder_uid.assert_not_called()


def test_scaffold_resolves_owned_private_folders_by_uid(monkeypatch):
    handler, params = _scaffold(monkeypatch)
    # Same title elsewhere must not affect exact parent-scoped lookup.
    params.folder_cache["elsewhere"] = _node("elsewhere", "Project", "unrelated")
    result = handler.ensure_reference_project_scaffold(
        project_name="Project", gateway_app_uid="app"
    )
    assert result["resources_uid"] == "res"
    assert result["users_uid"] == "usr"
    assert handler._share_folder_to_ksm_app.call_args_list == [
        ((), {"folder_uid": "res", "app_uid": "app"}),
        ((), {"folder_uid": "usr", "app_uid": "app"}),
    ]
    handler._run_cmd.assert_not_called()


def test_resolve_scaffold_checks_both_folders_before_caching(monkeypatch):
    handler, params = _scaffold(monkeypatch)
    params.shared_folder_cache["usr"]["owner_account_uid"] = "other"
    with pytest.raises((OwnershipError, CapabilityError)):
        handler.resolve_project_scaffold_folders("Project")
    handler._set_folder_uid.assert_not_called()


def test_scaffold_missing_metadata_never_falls_back_to_path_mutations(monkeypatch):
    handler, params = _scaffold(monkeypatch)
    del params.folder_cache
    with pytest.raises(CapabilityError, match="scaffold"):
        handler.ensure_reference_project_scaffold(project_name="Project", gateway_app_uid="app")
    handler._ensure_folder_exists.assert_not_called()
    handler._ensure_shared_folder_exists.assert_not_called()


@pytest.mark.parametrize("uid", ["root", "project", "res"])
def test_scaffold_missing_parent_metadata_is_not_private_root_proof(monkeypatch, uid):
    handler, params = _scaffold(monkeypatch)
    del params.folder_cache[uid].parent_uid
    with pytest.raises((OwnershipError, CapabilityError)):
        handler.resolve_project_scaffold_folders("Project")
    handler._set_folder_uid.assert_not_called()


@pytest.mark.parametrize("name", ["", ".", "..", "bad\x00name"])
def test_scaffold_rejects_path_control_components(monkeypatch, name):
    handler, _ = _scaffold(monkeypatch)
    with pytest.raises((OwnershipError, CapabilityError)):
        handler.ensure_reference_project_scaffold(project_name=name, gateway_app_uid="app")
    handler._run_cmd.assert_not_called()


def test_scaffold_creation_escapes_slashes_and_uses_absolute_paths(monkeypatch):
    handler, params = _scaffold(monkeypatch)
    params.folder_cache.clear()
    params.shared_folder_cache.clear()
    paths = []

    def mkdir(argv):
        assert argv[0] == "mkdir"
        paths.append(argv[-1])
        index = len(paths) - 1
        uid = ["root", "project", "res", "usr"][index]
        parent = ["", "root", "project", "project"][index]
        name = ["PAM Environments", "OT/Plant", "OT/Plant - Resources", "OT/Plant - Users"][index]
        kind = "user_folder" if index < 2 else "shared_folder"
        params.folder_cache[uid] = _node(uid, name, parent, kind)
        if index >= 2:
            params.shared_folder_cache[uid] = {
                "shared_folder_uid": uid,
                "owner_username": params.user,
                "users": [],
                "teams": [],
            }

    handler._run_cmd.side_effect = mkdir
    result = handler.ensure_reference_project_scaffold(
        project_name="OT/Plant", gateway_app_uid="app"
    )
    assert result["resources_uid"] == "res"
    assert paths == [
        "/PAM Environments",
        "/root/OT//Plant",
        "/project/OT//Plant - Resources",
        "/project/OT//Plant - Users",
    ]


def test_scaffold_does_not_treat_command_errors_as_missing_folders(monkeypatch):
    handler, params = _scaffold(monkeypatch)
    params.folder_cache.clear()
    handler._run_cmd.side_effect = CapabilityError(reason="permission denied")
    with pytest.raises(CapabilityError, match="permission denied"):
        handler.ensure_reference_project_scaffold(project_name="Project", gateway_app_uid="app")
    assert handler._run_cmd.call_count == 1
    handler._share_folder_to_ksm_app.assert_not_called()


def test_commander_creation_resolves_uid_anchor_without_name_first_match(monkeypatch):
    from keepercommander.commands.folder import FolderMakeCommand

    _, params = _scaffold(monkeypatch)
    params.current_folder = ""
    params.root_folder = _node("", "", kind="/")
    params.root_folder.subfolders = ["root", "duplicate"]
    params.folder_cache["duplicate"] = _node("duplicate", "PAM Environments")
    params.folder_cache["project"].subfolders = []
    parent, leaf, exists = FolderMakeCommand._resolve_parent_for_creation(
        params, "/project/OT//Plant - Resources"
    )
    assert parent.uid == "project"
    assert leaf == "OT/Plant - Resources"
    assert exists is False


def test_synced_native_cache_omits_empty_membership_collections(monkeypatch):
    handler, params = _scaffold(monkeypatch)
    for cached in params.shared_folder_cache.values():
        cached.pop("users")
        cached.pop("teams")
    assert handler.resolve_project_scaffold_folders("Project") == {
        "resources_uid": "res",
        "users_uid": "usr",
    }


@pytest.mark.parametrize("unsafe", ["foreign", "shared", "same_uid", "partial"])
def test_explicit_folder_uids_do_not_bypass_apply_ownership_checks(monkeypatch, tmp_path, unsafe):
    gateway, params = _scaffold(monkeypatch)
    if unsafe == "foreign":
        params.shared_folder_cache["usr"]["owner_account_uid"] = "foreign"
    elif unsafe == "shared":
        params.shared_folder_cache["usr"]["teams"] = [{"team_uid": "team"}]
    handler = _PamCoreApplyMixin()
    source = {
        "pam_configurations": [{"mode": "reference_existing", "keeper_uid": "config"}],
    }
    handler._get_manifest_source = lambda: source
    handler._to_pam_import_json = lambda src: {}
    handler._all_gateways_reference_existing = lambda: False
    handler._get_keeper_params = lambda: params
    handler._resolve_pam_config_by_keeper_uid = lambda uid: {
        "config_uid": "config",
        "config_name": "cfg",
        "existing_resources_folder_uid": "res",
        "existing_users_folder_uid": (
            "res" if unsafe == "same_uid" else "" if unsafe == "partial" else "usr"
        ),
    }
    handler._set_folder_uid = Mock()
    handler._run_cmd = Mock()
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.tempfile.mkdtemp",
        lambda **kw: str(tmp_path),
    )
    change = Change(ChangeKind.CREATE, "machine", "pam_machine", "Machine")
    if unsafe == "shared":
        # Explicitly UID-pinned, server-owner-verified PAM folders allow shared members.
        handler._set_last_resolved_folder_uid = Mock()
        handler._set_resolved_resources_folder_uid = Mock()
        handler._set_last_resolved_users_folder_uid = Mock()
        handler._get_last_resolved_folder_uid = lambda: "res"
        handler._get_last_resolved_users_folder_uid = lambda: "usr"
        handler._run_cmd = Mock(return_value="ok")
        handler._discover = Mock(side_effect=[[], CapabilityError(reason="post-apply stop")])
        handler._pam_apply_manifest_shared_folder_permissions = Mock()
        with pytest.raises(CapabilityError, match="post-apply stop"):
            handler._apply_pam_import_or_extend(
                Plan("Project", [change], ["machine"]),
                [change],
                dry_run=False,
                checkpoint=None,
                outcomes=[],
            )
        handler._set_folder_uid.assert_called_once_with("res")
        handler._run_cmd.assert_called_once()
        return
    with pytest.raises((OwnershipError, CapabilityError)):
        handler._apply_pam_import_or_extend(
            Plan("Project", [change], ["machine"]),
            [change],
            dry_run=False,
            checkpoint=None,
            outcomes=[],
        )
    handler._run_cmd.assert_not_called()
    handler._set_folder_uid.assert_not_called()
    gateway._share_folder_to_ksm_app.assert_not_called()


@pytest.mark.parametrize(
    "nested_role",
    ["resource", "user", "machine_user", "default_resource", "default_user"],
)
def test_uid_pinned_extend_never_routes_nested_records_by_duplicate_root_name(
    monkeypatch, nested_role
):
    from keepercommander.commands.pam_import.extend import process_folder_paths

    gateway, params = _scaffold(monkeypatch)
    role = "users" if nested_role in {"user", "machine_user", "default_user"} else "resources"
    root_name = f"Project - {role.title()}"
    selected_uid = "usr" if role == "users" else "res"
    owned = {"uid": selected_uid, "name": root_name, "folder_tree": {}}
    foreign = {"uid": "foreign", "name": root_name, "folder_tree": {}}
    good, bad = process_folder_paths([f"{root_name}/Prod"], [owned, foreign])
    assert good and not bad
    assert "Prod" not in owned["folder_tree"]
    assert "Prod" in foreign["folder_tree"]  # pinned Commander silently selects last name

    resources = [{"uid_ref": "machine", "type": "pamMachine", "title": "Machine"}]
    users = [{"uid_ref": "user", "type": "pamUser", "title": "User"}]
    shared_folders = {
        "resources": {"keeper_uid": "res", "name": "Project - Resources"},
        "users": {"keeper_uid": "usr", "name": "Project - Users"},
    }
    if nested_role == "resource":
        resources[0]["subfolder_path"] = "Prod"
    elif nested_role == "user":
        users[0]["subfolder_path"] = "Prod"
    elif nested_role == "machine_user":
        resources[0]["users"] = [{**users[0], "subfolder_path": "Prod"}]
        users = []
    else:
        shared_folders[role]["subfolder_path"] = "Prod"
    source = {
        "pam_configurations": [{"mode": "reference_existing", "keeper_uid": "config"}],
        "shared_folders": shared_folders,
        "resources": resources if role == "resources" or nested_role == "machine_user" else [],
        "users": users if role == "users" and nested_role != "machine_user" else [],
    }
    handler = _PamCoreApplyMixin()
    handler._get_manifest_source = lambda: source
    handler._to_pam_import_json = lambda _: {
        "shared_folder_resources": shared_folders["resources"],
        "shared_folder_users": shared_folders["users"],
        "pam_data": {"resources": source["resources"], "users": source["users"]},
    }
    handler._all_gateways_reference_existing = lambda: False
    handler._get_keeper_params = lambda: params
    handler._resolve_pam_config_by_keeper_uid = lambda _: {
        "config_name": "Config",
        "app_uid": "app",
        "existing_resources_folder_uid": "res",
        "existing_users_folder_uid": "usr",
        "existing_resources_folder_title": "Project - Resources",
        "existing_users_folder_title": "Project - Users",
    }
    handler._set_folder_uid = Mock()
    handler._set_last_resolved_folder_uid = Mock()
    handler._set_resolved_resources_folder_uid = Mock()
    handler._set_last_resolved_users_folder_uid = Mock()
    handler._run_cmd = Mock(side_effect=AssertionError("unsafe Commander name routing reached"))
    monkeypatch.setenv("KEEPER_MANIFEST_PAM_FAST_BATCH", "0")
    change = Change(ChangeKind.CREATE, "machine", "pamMachine", "Machine")
    with pytest.raises(CapabilityError, match="nested.*UID"):
        handler._apply_pam_import_or_extend(
            Plan("Project", [change], ["machine"]),
            [change],
            dry_run=False,
            checkpoint=None,
            outcomes=[],
        )
    handler._run_cmd.assert_not_called()
    handler._set_folder_uid.assert_not_called()
    gateway._share_folder_to_ksm_app.assert_not_called()


@pytest.mark.parametrize("unsafe", ["ambiguous", "foreign", "shared"])
def test_project_import_preflights_existing_scaffold_before_command(monkeypatch, tmp_path, unsafe):
    handler, params = _scaffold(monkeypatch)
    if unsafe == "ambiguous":
        params.folder_cache["duplicate"] = _node("duplicate", "PAM Environments")
    elif unsafe == "foreign":
        params.shared_folder_cache["res"]["owner_account_uid"] = "foreign"
    else:
        params.shared_folder_cache["usr"]["teams"] = [{"team_uid": "team"}]
    apply = _PamCoreApplyMixin()
    apply._discover = lambda: []
    apply._get_manifest_source = lambda: {}
    apply._to_pam_import_json = lambda src: {}
    apply._all_gateways_reference_existing = lambda: False
    apply._existing_gateway_for_import_payload = lambda *args, **kw: None
    apply._pam_scaffold_folders = handler._pam_scaffold_folders
    apply._run_cmd = Mock(side_effect=AssertionError("project import must not run"))
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.tempfile.mkdtemp",
        lambda **kw: str(tmp_path),
    )
    change = Change(ChangeKind.CREATE, "config", "pam_configuration", "Config")
    with pytest.raises((OwnershipError, CapabilityError)):
        apply._apply_pam_import_or_extend(
            Plan("Project", [change], ["config"]),
            [change],
            dry_run=False,
            checkpoint=None,
            outcomes=[],
        )
    apply._run_cmd.assert_not_called()


def _discovery_provider(monkeypatch):
    from keeper_manifest.providers.commander_cli import CommanderCliProvider

    _, params = _scaffold(monkeypatch)
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._manifest_source = {"name": "Project"}
    provider._manifest_name = "Project"
    provider._folder_uid = None
    provider._resolved_resources_folder_uid = None
    provider.last_resolved_folder_uid = None
    provider.last_resolved_users_folder_uid = None
    provider._keeper_params = params
    provider._last_in_process_params = None
    provider._service_mode = False
    provider._get_keeper_params = lambda: params
    provider._get_cached_keeper_params = lambda: params
    provider._run_cmd = Mock(return_value="[]")
    provider._synthetic_reference_configuration_record = lambda: None
    provider._keeper_uid_reference_pam_config_records = lambda: []
    provider._enrich_pam_remote_browser_dag_options = lambda records: None
    provider._enrich_pam_user_rotation_settings = lambda records: None
    return provider, params


@pytest.mark.parametrize("origin", ["resolved_cache", "last_resolved", "reference_config"])
@pytest.mark.parametrize("unsafe", ["foreign", "shared", "unknown"])
def test_plan_diff_folder_selection_revalidates_cached_and_reference_uids(
    monkeypatch, origin, unsafe
):
    provider, params = _discovery_provider(monkeypatch)
    cached = params.shared_folder_cache["res"]
    if unsafe == "foreign":
        cached["owner_account_uid"] = "foreign"
    elif unsafe == "shared":
        cached["teams"] = [{"team_uid": "team"}]
    else:
        del params.shared_folder_cache["res"]
    if origin == "resolved_cache":
        provider._resolved_resources_folder_uid = "res"
    elif origin == "last_resolved":
        provider.last_resolved_folder_uid = "res"
    else:
        provider._manifest_source["pam_configurations"] = [
            {"mode": "reference_existing", "keeper_uid": "config"}
        ]
        provider._resolve_pam_config_by_keeper_uid = lambda uid: {
            "existing_resources_folder_uid": "res",
            "existing_users_folder_uid": "usr",
        }
    if unsafe == "shared":
        assert provider._maybe_resolve_project_resources_folder("Project") == "res"
        return
    with pytest.raises((OwnershipError, CapabilityError)):
        provider._maybe_resolve_project_resources_folder("Project")
    assert provider._folder_uid is None
    provider._run_cmd.assert_not_called()


@pytest.mark.parametrize("unsafe", ["foreign", "shared", "unknown"])
def test_plan_diff_discovery_validates_manifest_folder_uids_before_reading(monkeypatch, unsafe):
    provider, params = _discovery_provider(monkeypatch)
    params.folder_cache["extra"] = _node("extra", "External", kind="shared_folder")
    params.shared_folder_cache["extra"] = {
        "shared_folder_uid": "extra",
        "owner_account_uid": "b3duZXI",
        "users": [],
        "teams": [],
    }
    if unsafe == "foreign":
        params.shared_folder_cache["extra"]["owner_account_uid"] = "foreign"
    elif unsafe == "shared":
        params.shared_folder_cache["extra"]["teams"] = [{"team_uid": "team"}]
    else:
        del params.shared_folder_cache["extra"]
    provider._manifest_source["shared_folders"] = {"resources": {"keeper_uid": "extra"}}
    if unsafe == "shared":
        params.server_owner_uids["extra"] = "b3duZXI"
        provider.discover()
        provider._run_cmd.assert_called()
        return
    with pytest.raises((OwnershipError, CapabilityError)):
        provider.discover()
    provider._run_cmd.assert_not_called()


def test_validate_pam_discovery_folders_refreshes_on_expired_session(monkeypatch) -> None:
    provider, params = _discovery_provider(monkeypatch)
    stale_params = SimpleNamespace(folder_cache={})
    sync_calls: list[object] = []
    invalidated: list[str] = []

    def fake_sync(p):
        sync_calls.append(p)
        if p is stale_params:
            raise RuntimeError("session_token_expired")

    state = {"params": stale_params}

    def get_params():
        return state["params"]

    def with_refresh(fn):
        try:
            return fn()
        except RuntimeError:
            invalidated.append("refreshed")
            state["params"] = params
            return fn()

    provider._get_keeper_params = get_params
    provider._with_keeper_session_refresh = with_refresh
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.keeper_api_module",
        lambda: SimpleNamespace(sync_down=fake_sync),
    )
    resolved_params, seen = provider._pam_core_handler().validate_pam_discovery_folders(["res"])
    assert resolved_params is params
    assert "res" in seen
    assert invalidated == ["refreshed"]
    assert sync_calls == [stale_params, params]


@pytest.mark.parametrize("level", ["root", "project", "res", "usr"])
@pytest.mark.parametrize("cached", [False, True])
def test_plan_diff_discovery_refuses_ambiguous_native_scaffold_without_creating(
    monkeypatch, level, cached
):
    provider, params = _discovery_provider(monkeypatch)
    if cached:
        provider._resolved_resources_folder_uid = "res"
        provider.last_resolved_users_folder_uid = "usr"
    node = params.folder_cache[level]
    params.folder_cache["duplicate"] = _node("duplicate", node.name, node.parent_uid, node.type)
    with pytest.raises(OwnershipError, match="ambiguous"):
        provider.discover()
    provider._run_cmd.assert_not_called()


def test_plan_diff_discovery_missing_scaffold_never_creates(monkeypatch):
    provider, params = _discovery_provider(monkeypatch)
    params.folder_cache.clear()
    with pytest.raises(CapabilityError, match="no folder_uid"):
        provider.discover()
    provider._run_cmd.assert_not_called()


def test_plan_diff_discovery_owned_scaffold_is_read_only(monkeypatch):
    provider, _ = _discovery_provider(monkeypatch)
    assert provider.discover() == []
    assert provider._run_cmd.call_args_list == [
        ((["ls", "res", "--format", "json"],), {}),
        ((["ls", "usr", "--format", "json"],), {}),
    ]


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize("unsafe", ["foreign", "shared", "unknown"])
def test_discovery_proves_linked_descendants_before_cli_or_native_reads(
    monkeypatch, native, unsafe
):
    provider, params = _discovery_provider(monkeypatch)
    params.folder_cache["res"].subfolders = ["linked"]
    params.folder_cache["linked"] = _node("linked", "Linked", kind="shared_folder")
    params.shared_folder_cache["linked"] = {
        "shared_folder_uid": "linked",
        "owner_account_uid": "foreign" if unsafe == "foreign" else "b3duZXI",
        "users": [],
        "teams": [{"team_uid": "team"}] if unsafe == "shared" else [],
    }
    if unsafe == "unknown":
        del params.shared_folder_cache["linked"]
    command = provider._run_cmd
    if native:
        del provider._run_cmd
    native_read = Mock(return_value=[])
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_discover."
        "_discover_folder_tree_in_memory",
        native_read,
    )
    with pytest.raises((OwnershipError, CapabilityError)):
        provider.discover()
    command.assert_not_called()
    native_read.assert_not_called()


def test_discovery_refuses_new_unproven_cli_child_before_reading_it(monkeypatch):
    provider, _ = _discovery_provider(monkeypatch)
    provider._run_cmd.return_value = '[{"type":"folder","uid":"new-child","name":"New"}]'
    with pytest.raises(CapabilityError, match="identity"):
        provider.discover()
    assert provider._run_cmd.call_args_list == [
        ((["ls", "res", "--format", "json"],), {}),
    ]


def test_discovery_accepts_owned_native_shared_subfolders(monkeypatch):
    provider, params = _discovery_provider(monkeypatch)
    params.folder_cache["nested"] = _node("nested", "Nested", kind="shared_folder_folder")
    params.folder_cache["nested"].shared_folder_uid = "res"
    provider._manifest_source["shared_folders"] = {"resources": {"keeper_uid": "nested"}}
    assert provider.discover() == []
    assert provider._run_cmd.call_args_list[-1] == (
        (["ls", "nested", "--format", "json"],),
        {},
    )


def test_discovery_refuses_known_owned_child_outside_verified_subtree(monkeypatch):
    provider, params = _discovery_provider(monkeypatch)
    params.folder_cache["unrelated"] = _node("unrelated", "Other private records")
    provider._run_cmd.return_value = '[{"type":"folder","uid":"unrelated","name":"Other"}]'
    with pytest.raises(CapabilityError, match="outside verified scope"):
        provider.discover()
    assert provider._run_cmd.call_count == 1


def test_reference_discovery_failure_cannot_fall_back_to_unrelated_project(monkeypatch):
    provider, _ = _discovery_provider(monkeypatch)
    provider._manifest_source["pam_configurations"] = [
        {"mode": "reference_existing", "keeper_uid": "config"}
    ]
    provider._resolve_pam_config_by_keeper_uid = Mock(
        side_effect=CapabilityError(reason="reference unavailable")
    )
    provider._resolve_project_resources_folder = Mock(return_value="unrelated")
    with pytest.raises(CapabilityError, match="reference unavailable"):
        provider._maybe_resolve_project_resources_folder("Project")
    provider._resolve_project_resources_folder.assert_not_called()
    assert provider._folder_uid is None


def test_reference_discovery_refuses_multiple_configuration_roots(monkeypatch):
    provider, _ = _discovery_provider(monkeypatch)
    provider._manifest_source["pam_configurations"] = [
        {"mode": "reference_existing", "keeper_uid": uid} for uid in ("one", "two")
    ]
    provider._resolve_pam_config_by_keeper_uid = Mock()
    with pytest.raises(OwnershipError, match="ambiguous"):
        provider._maybe_resolve_project_resources_folder("Project")
    provider._resolve_pam_config_by_keeper_uid.assert_not_called()
