"""Regression tests for PAM core, discovery, policy-artifact, and diff security fixes.

Covers review findings #4, #9, #12, #16, #22, #24, and #26.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from keeper_manifest.core import Change, ChangeKind, Plan
from keeper_manifest.core._diff_classify import _classify_orphans
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import MANAGER_NAME, MARKER_VERSION, encode_marker
from keeper_manifest.providers._commander_handlers._pam_core_apply import _PamCoreApplyMixin
from keeper_manifest.providers._commander_handlers._pam_core_gateway import _PamCoreGatewayMixin
from keeper_manifest.providers._commander_mixins import policy_artifacts
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _node(uid: str, name: str, parent: str = "", kind: str = "user_folder") -> SimpleNamespace:
    return SimpleNamespace(uid=uid, name=name, parent_uid=parent, type=kind)


def _owned_pam_params(
    *,
    res_uid: str = "RES_UID_1",
    usr_uid: str = "USR_UID_1",
    cfg_uid: str = "CFG_UID_1",
    cfg_title: str = "Shared Title",
    res_owner: str = "b3duZXI",
    usr_owner: str = "b3duZXI",
) -> SimpleNamespace:
    return SimpleNamespace(
        session_token="tok",
        user="owner@example.test",
        account_uid_bytes=b"owner",
        server_owner_uids={res_uid: res_owner, usr_uid: usr_owner},
        folder_cache={
            "root": _node("root", "PAM Environments"),
            "project": _node("project", "Proj", "root"),
            res_uid: _node(res_uid, "Proj - Resources", "project", "shared_folder"),
            usr_uid: _node(usr_uid, "Proj - Users", "project", "shared_folder"),
        },
        shared_folder_cache={
            res_uid: {
                "shared_folder_uid": res_uid,
                "owner_account_uid": res_owner,
                "owner_username": "owner@example.test",
                "users": [{"username": "owner@example.test"}],
                "teams": [],
            },
            usr_uid: {
                "shared_folder_uid": usr_uid,
                "owner_account_uid": usr_owner,
                "owner_username": "owner@example.test",
                "users": [{"username": "owner@example.test"}],
                "teams": [],
            },
        },
        record_cache={
            cfg_uid: {
                "record_uid": cfg_uid,
                "version": 6,
                "data_unencrypted": json.dumps({"title": cfg_title, "type": "pamDirectory"}),
            }
        },
        record_owner_cache={cfg_uid: SimpleNamespace(owner=True)},
    )


# ── #4: PAM folder-owner proof lost on login retry ──────────────────────────


def test_sec04_mutating_pam_extend_never_replays_on_session_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keepercommander.api as kc_api
    import keepercommander.commands.pam_import.extend as extend_mod
    import keepercommander.commands.pam_import.record_loader as record_loader_mod
    import keepercommander.vault as kc_vault

    params = _owned_pam_params()

    class _FakeTypedRecord:
        version = 6
        record_uid = "CFG_UID_1"

    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(kc_vault, "TypedRecord", _FakeTypedRecord)
    monkeypatch.setattr(record_loader_mod, "load_pam_record", lambda _p, _u: _FakeTypedRecord())
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins._transport_exec._pam_shared_folder_owner_uids",
        lambda active, _api=None: dict(active.server_owner_uids),
    )

    calls: list[str] = []

    class _FailingExtend:
        def execute(self, _params, **_kwargs):
            calls.append("extend")
            raise RuntimeError("session_token_expired")

    monkeypatch.setattr(extend_mod, "PAMProjectExtendCommand", _FailingExtend)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    refresh = Mock(side_effect=AssertionError("must not replay mutating extend"))
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", refresh)

    with pytest.raises(CapabilityError, match="session_token_expired"):
        provider._run_pam_project_in_process(
            [
                "pam",
                "project",
                "extend",
                "--config",
                "CFG_UID_1",
                "--file",
                "/tmp/p.json",
                "--resources-folder",
                "RES_UID_1",
                "--users-folder",
                "USR_UID_1",
            ]
        )
    assert calls == ["extend"]
    refresh.assert_not_called()


def test_sec04_mutating_pam_extend_reproves_folder_ownership_on_actual_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keepercommander.api as kc_api
    import keepercommander.commands.pam_import.extend as extend_mod

    # Simulate ownership flipping to foreign before execution attempt.
    params = _owned_pam_params(usr_owner="Zm9yZWlnbg")
    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins._transport_exec._pam_shared_folder_owner_uids",
        lambda active, _api=None: dict(active.server_owner_uids),
    )

    exec_mock = Mock(side_effect=AssertionError("foreign destination must never be written"))
    monkeypatch.setattr(
        extend_mod, "PAMProjectExtendCommand", lambda: SimpleNamespace(execute=exec_mock)
    )

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)

    with pytest.raises(OwnershipError, match="ownership is unproven"):
        provider._run_pam_project_in_process(
            [
                "pam",
                "project",
                "extend",
                "--config",
                "CFG_UID_1",
                "--file",
                "/tmp/p.json",
                "--resources-folder",
                "RES_UID_1",
                "--users-folder",
                "USR_UID_1",
            ]
        )
    exec_mock.assert_not_called()


def test_sec04_mutating_pam_import_reproves_existing_scaffold_and_skips_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keepercommander.api as kc_api
    import keepercommander.commands.pam_import.edit as edit_mod

    params = _owned_pam_params(res_owner="Zm9yZWlnbg")
    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins._transport_exec._pam_shared_folder_owner_uids",
        lambda active, _api=None: dict(active.server_owner_uids),
    )

    exec_mock = Mock(side_effect=AssertionError("foreign scaffold must block import"))
    monkeypatch.setattr(
        edit_mod, "PAMProjectImportCommand", lambda: SimpleNamespace(execute=exec_mock)
    )

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    refresh = Mock(side_effect=AssertionError("must not wrap mutating import in refresh"))
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", refresh)

    with pytest.raises(OwnershipError, match="ownership is unproven"):
        provider._run_pam_project_in_process(
            ["pam", "project", "import", "--name", "Proj", "--file", "/tmp/p.json"]
        )
    exec_mock.assert_not_called()
    refresh.assert_not_called()


# ── #9: PAM scaffolding honors declared false flags / least privilege ───────


@pytest.mark.parametrize(
    "shared_folders,expected_res_flags,expected_usr_flags",
    [
        ({}, [], []),
        (
            {
                "resources": {
                    "manage_users": False,
                    "manage_records": False,
                    "can_edit": False,
                    "can_share": False,
                },
                "users": {
                    "manage_users": False,
                    "manage_records": False,
                    "can_edit": False,
                    "can_share": False,
                },
            },
            [],
            [],
        ),
        (
            {
                "resources": {"can_edit": True, "manage_users": False},
                "users": {"can_share": True, "manage_records": False},
            },
            ["--can-edit"],
            ["--can-share"],
        ),
    ],
)
def test_sec09_scaffold_mkdir_defaults_to_least_privilege(
    monkeypatch: pytest.MonkeyPatch,
    shared_folders: dict,
    expected_res_flags: list[str],
    expected_usr_flags: list[str],
) -> None:
    params = SimpleNamespace(
        server_owner_uids={"res": "b3duZXI", "usr": "b3duZXI"},
        user="owner@example.test",
        account_uid_bytes=b"owner",
        folder_cache={},
        shared_folder_cache={},
    )
    handler = _PamCoreGatewayMixin()
    handler._get_keeper_params = lambda: params
    handler._get_manifest_source = lambda: {"shared_folders": shared_folders}
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.keeper_api_module",
        lambda: SimpleNamespace(sync_down=Mock()),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_gateway._pam_shared_folder_owner_uids",
        lambda active, _api: dict(active.server_owner_uids),
    )

    mkdir_calls: list[list[str]] = []

    def fake_run(argv: list[str]) -> str:
        mkdir_calls.append(list(argv))
        idx = len(mkdir_calls) - 1
        uid = ["root", "project", "res", "usr"][idx]
        parent = ["", "root", "project", "project"][idx]
        name = ["PAM Environments", "Proj", "Proj - Resources", "Proj - Users"][idx]
        kind = "user_folder" if idx < 2 else "shared_folder"
        params.folder_cache[uid] = _node(uid, name, parent, kind)
        if idx >= 2:
            params.shared_folder_cache[uid] = {
                "shared_folder_uid": uid,
                "owner_account_uid": "b3duZXI",
                "owner_username": params.user,
                "users": [],
                "teams": [],
            }
        return ""

    handler._run_cmd = fake_run
    handler._pam_scaffold_folders(
        "Proj", resources_name="Proj - Resources", users_name="Proj - Users", create=True
    )

    res_argv = mkdir_calls[2]
    usr_argv = mkdir_calls[3]
    all_flags = {"--manage-users", "--manage-records", "--can-edit", "--can-share"}
    assert [f for f in res_argv if f in all_flags] == expected_res_flags
    assert [f for f in usr_argv if f in all_flags] == expected_usr_flags


# ── #12: Explicit PAM config UID never converted back to title ──────────────


def test_sec12_pam_config_resolution_refuses_duplicates() -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._manifest_source = {}
    provider._pam_gateway_rows = lambda: [  # type: ignore[method-assign]
        {"gateway_uid": "GW1", "gateway_name": "gw", "app_uid": "APP1"}
    ]
    provider._pam_config_rows = lambda: [  # type: ignore[method-assign]
        {"config_uid": "DUP_UID", "config_name": "Same", "gateway_uid": "GW1"},
        {"config_uid": "DUP_UID", "config_name": "Same", "gateway_uid": "GW1"},
    ]
    with pytest.raises(OwnershipError, match="multiple rows"):
        provider._resolve_pam_config_by_keeper_uid("DUP_UID")

    provider._pam_config_rows = lambda: [  # type: ignore[method-assign]
        {"config_uid": "UID_A", "config_name": "Same", "gateway_uid": "GW1"},
        {"config_uid": "UID_B", "config_name": "Same", "gateway_uid": "GW1"},
    ]
    with pytest.raises(OwnershipError, match="ambiguous"):
        provider._resolve_reference_configuration(
            {"pam_configuration": {"title": "Same", "gateway_name": "gw"}}
        )


def test_sec12_extend_refuses_missing_config_uid_and_passes_uid_not_title(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    params = _owned_pam_params()
    handler = _PamCoreApplyMixin()
    handler._get_manifest_source = lambda: {
        "pam_configurations": [{"mode": "reference_existing", "keeper_uid": "CFG_UID_1"}]
    }
    handler._to_pam_import_json = lambda _s: {}
    handler._all_gateways_reference_existing = lambda: False
    handler._rotation_apply_is_enabled = lambda: False
    handler._get_keeper_params = lambda: params
    handler._set_folder_uid = Mock()
    handler._set_last_resolved_folder_uid = Mock()
    handler._set_resolved_resources_folder_uid = Mock()
    handler._set_last_resolved_users_folder_uid = Mock()
    handler._get_last_resolved_folder_uid = lambda: "RES_UID_1"
    handler._get_last_resolved_users_folder_uid = lambda: "USR_UID_1"
    handler._pam_apply_manifest_shared_folder_permissions = Mock()
    handler._discover = Mock(side_effect=CapabilityError(reason="stop"))
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers._pam_core_apply._pam_shared_folder_owner_uids",
        lambda active, _a=None: dict(active.server_owner_uids),
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.tempfile.mkdtemp",
        lambda **_kw: str(tmp_path),
    )
    change = Change(ChangeKind.CREATE, "m1", "pamMachine", "M1")

    # Missing config_uid refuses live extend.
    handler._resolve_pam_config_by_keeper_uid = lambda _u: {
        "config_name": "Shared Title",
        "existing_resources_folder_uid": "RES_UID_1",
        "existing_users_folder_uid": "USR_UID_1",
    }
    handler._run_cmd = Mock(side_effect=AssertionError("must not extend by title"))
    with pytest.raises(CapabilityError, match="verified configuration UID"):
        handler._apply_pam_import_or_extend(
            Plan("Proj", [change], ["m1"]), [change], dry_run=False, checkpoint=None, outcomes=[]
        )

    # With config_uid present, --config carries UID, never title.
    seen_argvs: list[list[str]] = []
    handler._resolve_pam_config_by_keeper_uid = lambda _u: {
        "config_uid": "CFG_UID_1",
        "config_name": "Shared Title",
        "existing_resources_folder_uid": "RES_UID_1",
        "existing_users_folder_uid": "USR_UID_1",
    }
    handler._run_cmd = lambda argv: seen_argvs.append(list(argv)) or ""
    with pytest.raises(CapabilityError, match="stop"):
        handler._apply_pam_import_or_extend(
            Plan("Proj", [change], ["m1"]), [change], dry_run=False, checkpoint=None, outcomes=[]
        )
    assert len(seen_argvs) == 1
    assert seen_argvs[0][seen_argvs[0].index("--config") + 1] == "CFG_UID_1"


def test_sec12_in_process_extend_rejects_title_selector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keepercommander.api as kc_api
    import keepercommander.commands.pam_import.extend as extend_mod

    params = _owned_pam_params(cfg_uid="CFG_UID_1", cfg_title="Shared Title")
    monkeypatch.setattr(kc_api, "sync_down", lambda _p: None)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins._transport_exec._pam_shared_folder_owner_uids",
        lambda active, _api=None: dict(active.server_owner_uids),
    )
    exec_mock = Mock(side_effect=AssertionError("title fallback must not execute"))
    monkeypatch.setattr(
        extend_mod, "PAMProjectExtendCommand", lambda: SimpleNamespace(execute=exec_mock)
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)

    with pytest.raises(CapabilityError, match="refusing name-only lookup"):
        provider._run_pam_project_in_process(
            [
                "pam",
                "project",
                "extend",
                "--config",
                "Shared Title",
                "--file",
                "/tmp/p.json",
                "--resources-folder",
                "RES_UID_1",
                "--users-folder",
                "USR_UID_1",
            ]
        )
    exec_mock.assert_not_called()


# ── #16: PAM DELETE rejects foreign-owned record ────────────────────────────


@pytest.mark.parametrize("mode", ["owner_false", "missing_owner_cache", "live_owned_false"])
def test_sec16_journal_preobserve_refuses_foreign_delete(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    params = SimpleNamespace(record_cache={"REC1": {"record_uid": "REC1"}})
    if mode == "owner_false":
        params.record_owner_cache = {"REC1": SimpleNamespace(owner=False)}
    elif mode == "live_owned_false":
        params.record_owner_cache = {"REC1": SimpleNamespace(owner=True)}

    handler = _PamCoreGatewayMixin()
    handler._journal_manifest_name = "proj"
    handler._get_keeper_params = lambda: params
    handler._discover = lambda: [
        LiveRecord(
            "REC1",
            "Machine",
            "pamMachine",
            "FOLDER",
            {"title": "Machine", "_vault_owner_verified": mode != "live_owned_false"},
            encode_marker(uid_ref="m1", manifest="proj", resource_type="pamMachine"),
            owned=mode != "live_owned_false",
        )
    ]
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )

    change = Change(ChangeKind.DELETE, "m1", "pamMachine", "Machine", keeper_uid="REC1")
    with pytest.raises(OwnershipError):
        handler._journal_preobserve(change)


def test_sec16_pam_apply_delete_refuses_foreign_owned_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    params = SimpleNamespace(
        record_cache={"REC1": {"record_uid": "REC1"}},
        record_owner_cache={"REC1": SimpleNamespace(owner=False)},
    )
    handler = _PamCoreApplyMixin()
    handler._get_manifest_source = lambda: {}
    handler._get_apply_manifest_path = lambda: None
    handler._get_keeper_params = lambda: params
    handler._get_provider_attr = lambda _n: None
    handler._manifest_source_is_ai_agent = lambda *_a: False
    handler._manifest_source_is_nhi = lambda *_a: False
    handler._rotation_apply_is_enabled = lambda: False
    handler._detect_unsupported_capabilities = lambda *_a, **_kw: []
    handler._ensure_keepercommander_version_for_apply = lambda: None
    handler._observe_journal_row = lambda *_a, **_kw: None
    handler._run_cmd = Mock(
        side_effect=AssertionError("must not call rm --force on foreign record")
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_handlers.pam_core.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )

    change = Change(ChangeKind.DELETE, "m1", "pamMachine", "Machine", keeper_uid="REC1")
    with pytest.raises(OwnershipError, match="ownership is unproven"):
        handler.apply_plan(Plan("proj", [change], ["m1"], allow_delete=True))
    handler._run_cmd.assert_not_called()


# ── #22: Enterprise discovery propagates ownership-authority failures ───────


@pytest.mark.parametrize("owner", [False, None])
def test_sec22_discover_enterprise_propagates_sidecar_owner_failure(
    monkeypatch: pytest.MonkeyPatch, owner: bool | None
) -> None:
    from keepercommander.params import RecordOwner

    sidecar_payload = {
        "title": "km_sidecar_index::enterprise::358221::my-ent",
        "notes": json.dumps({"managed": {"users": {}}}),
    }
    params = SimpleNamespace(
        session_token="live-tok",
        enterprise={"enterprise_id": 358221},
        record_cache={"SIDECAR1": {"data_unencrypted": json.dumps(sidecar_payload)}},
        record_owner_cache=({"SIDECAR1": RecordOwner(owner, "self")} if owner is not None else {}),
    )
    prov = CommanderCliProvider(
        manifest_source={"schema": "keeper-enterprise.v1", "name": "my-ent"}
    )
    prov._get_keeper_params = lambda: params  # type: ignore[method-assign]
    prov._run_enterprise_info_cmd = lambda args, **_kw: json.dumps(  # type: ignore[method-assign]
        [{"node_id": 1001, "name": "Root"}] if "-n" in args else []
    )

    with pytest.raises(CapabilityError, match="ownership is unproven"):
        prov.discover_enterprise()


def test_sec22_discover_enterprise_propagates_sync_down_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keepercommander.api as kc_api

    params = SimpleNamespace(
        session_token="live-tok",
        enterprise={"enterprise_id": 358221},
        record_cache={},
        record_owner_cache={},
    )
    monkeypatch.setattr(kc_api, "sync_down", Mock(side_effect=RuntimeError("vault down")))
    prov = CommanderCliProvider(
        manifest_source={"schema": "keeper-enterprise.v1", "name": "my-ent"}
    )
    prov._get_keeper_params = lambda: params  # type: ignore[method-assign]
    prov._run_enterprise_info_cmd = lambda args, **_kw: json.dumps(  # type: ignore[method-assign]
        [{"node_id": 1001, "name": "Root"}] if "-n" in args else []
    )

    with pytest.raises(CapabilityError, match="hydrate native vault sidecar cache"):
        prov.discover_enterprise()


def test_sec22_discover_enterprise_propagates_get_keeper_params_failure() -> None:
    prov = CommanderCliProvider(
        manifest_source={"schema": "keeper-enterprise.v1", "name": "my-ent"}
    )
    prov._run_enterprise_info_cmd = lambda args, **_kw: json.dumps(  # type: ignore[method-assign]
        [{"node_id": 1001, "name": "Root"}] if "-n" in args else []
    )
    prov._get_keeper_params = Mock(side_effect=RuntimeError("auth exploded"))  # type: ignore[method-assign]
    with pytest.raises(CapabilityError, match="authenticated session params"):
        prov.discover_enterprise()

    prov._get_keeper_params = lambda: None  # type: ignore[method-assign]
    with pytest.raises(CapabilityError, match="authenticated session params"):
        prov.discover_enterprise()


# ── #24: Vault policy artifacts require native record & folder ownership ────


def _policy_marker(
    manifest: str = "mine", uid_ref: str = "rule", family: str = "agentic-skill-policy.v1"
) -> dict:
    return {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "family": family,
        "manifest": manifest,
        "target_mc": "",
        "uid_ref": uid_ref,
        "payload": {"uid_ref": uid_ref, "name": "Stored", "enabled": False},
        "enforcement": False,
    }


@pytest.mark.parametrize("owner_state", ["false", "missing_entry", "missing_cache"])
def test_sec24_policy_artifact_discover_rejects_unowned_marker_record(owner_state: str) -> None:
    cached = {
        "data_unencrypted": json.dumps(
            {
                "type": "login",
                "custom": [
                    {"label": "keeper_manifest_policy", "value": [json.dumps(_policy_marker())]}
                ],
            }
        )
    }
    params = SimpleNamespace(
        record_cache={"UID1": cached},
        subfolder_record_cache={"SCOPE": {"UID1"}},
        folder_cache={"SCOPE": _node("SCOPE", "Artifacts", "", "user_folder")},
    )
    if owner_state == "false":
        params.record_owner_cache = {"UID1": SimpleNamespace(owner=False)}
    elif owner_state == "missing_entry":
        params.record_owner_cache = {}
    provider = SimpleNamespace(_folder_uid="SCOPE", _get_keeper_params=lambda: params)
    source = {"schema": "agentic-skill-policy.v1", "name": "mine", "policies": []}

    with pytest.raises(CapabilityError, match="ownership"):
        policy_artifacts.discover(provider, source, "policies", ("uid_ref",))


def test_sec24_policy_artifact_apply_reproves_ownership_on_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cached = {
        "data_unencrypted": json.dumps(
            {
                "type": "login",
                "custom": [
                    {"label": "keeper_manifest_policy", "value": [json.dumps(_policy_marker())]}
                ],
            }
        )
    }
    params = SimpleNamespace(
        record_cache={"UID1": cached},
        subfolder_record_cache={"SCOPE": {"UID1"}},
        folder_cache={"SCOPE": _node("SCOPE", "Artifacts", "", "user_folder")},
        record_owner_cache={"UID1": SimpleNamespace(owner=True)},
    )
    sync_count = {"n": 0}

    def flipping_sync(p: SimpleNamespace) -> None:
        sync_count["n"] += 1
        # Ownership flips to false between preflight and actual write.
        p.record_owner_cache["UID1"] = SimpleNamespace(owner=False)

    update_mock = Mock(side_effect=AssertionError("foreign artifact must not be updated"))
    modules = {
        "keepercommander.vault": SimpleNamespace(
            TypedRecord=object,
            KeeperRecord=SimpleNamespace(load=Mock(side_effect=AssertionError("must not load"))),
            TypedField=SimpleNamespace(new_field=Mock()),
        ),
        "keepercommander.record_management": SimpleNamespace(
            add_record_to_folder=Mock(),
            update_record=update_mock,
        ),
        "keepercommander.api": SimpleNamespace(sync_down=flipping_sync),
        "keepercommander.utils": SimpleNamespace(
            generate_uid=lambda: "NEW", generate_aes_key=lambda: b"k"
        ),
    }
    monkeypatch.setattr(policy_artifacts.importlib, "import_module", lambda name: modules[name])
    provider = SimpleNamespace(
        _folder_uid="SCOPE",
        _get_keeper_params=lambda: params,
        _run_cmd=Mock(side_effect=AssertionError("must not run rm")),
    )
    change = Change(
        ChangeKind.UPDATE,
        "rule",
        "policy",
        "Rule",
        keeper_uid="UID1",
        after={"enabled": True},
    )
    with pytest.raises(CapabilityError, match="ownership is unproven"):
        policy_artifacts.apply(provider, Plan("mine", [change]), "agentic-skill-policy.v1", False)
    assert sync_count["n"] == 1
    update_mock.assert_not_called()


# ── #26: Generic orphan diff respects explicit LiveRecord.owned=False ───────


def test_sec26_orphan_diff_treats_explicit_owned_false_as_conflict() -> None:
    marker = encode_marker(uid_ref="orphan-1", manifest="proj", resource_type="pamMachine")
    foreign_orphan = LiveRecord(
        keeper_uid="UID_FOREIGN",
        title="Foreign Orphan",
        resource_type="pamMachine",
        payload={"title": "Foreign Orphan"},  # No _vault_owner_verified sideband.
        marker=marker,
        owned=False,
    )
    owned_orphan = LiveRecord(
        keeper_uid="UID_OWNED",
        title="Owned Orphan",
        resource_type="pamMachine",
        payload={"title": "Owned Orphan"},
        marker=encode_marker(uid_ref="orphan-2", manifest="proj", resource_type="pamMachine"),
        owned=True,
    )
    changes = _classify_orphans(
        [foreign_orphan, owned_orphan],
        matched=set(),
        allow_delete=True,
        manifest_name="proj",
    )
    by_uid = {c.keeper_uid: c for c in changes}
    assert by_uid["UID_FOREIGN"].kind is ChangeKind.CONFLICT
    assert by_uid["UID_OWNED"].kind is ChangeKind.DELETE
