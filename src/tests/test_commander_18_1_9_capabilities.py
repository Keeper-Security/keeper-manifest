"""Unit tests for Commander 18.1.9 capabilities (Milestone M1, Features F1-F9)."""

from __future__ import annotations

import json
import types
from typing import Any

import pytest
from pydantic import ValidationError

from keeper_manifest.core.diff import Change, ChangeKind, _pam_remote_browser_settings_equivalent
from keeper_manifest.core.domains.pam.models_connection_profile import RdpConnectionOptions
from keeper_manifest.core.domains.pam.models_secrets_sync import load_secrets_sync_manifest
from keeper_manifest.core.domains.pam.secrets_sync_diff import compute_secrets_sync_diff
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models import ConnectionBase, RbiConnection
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.providers import commander_cli, commander_version
from keeper_manifest.providers._commander.saas import _saas_config_kwargs, _saas_list_kwargs
from keeper_manifest.providers._commander.uss import _uss_add_kwargs, _uss_edit_kwargs
from keeper_manifest.providers._commander_cli_helpers import _parse_pam_project_args
from keeper_manifest.providers._commander_handlers.keeper_drive import KeeperDriveHandler
from keeper_manifest.providers.commander_cli import CommanderCliProvider, _build_pam_rbi_edit_argv
from keeper_manifest.providers.commander_library_provider import _CommanderSdkAdapter

# ── F4 (KC-1517): RBI allow_supply_user & clipboard_buffer_size ──────────────


def test_rbi_connection_model_and_schema_accept_18_1_9_fields() -> None:
    conn = RbiConnection(
        protocol="http",
        allow_supply_user=True,
        clipboard_buffer_size="10mb",
    )
    assert conn.allow_supply_user is True
    assert conn.clipboard_buffer_size == "10mb"

    with pytest.raises(ValidationError):
        RbiConnection(protocol="http", clipboard_buffer_size="100mb")  # type: ignore[arg-type]

    manifest_doc = {
        "schema": "pam-environment.v1",
        "version": "1",
        "name": "rbi-test",
        "gateways": [
            {
                "uid_ref": "gw-1",
                "name": "GW 1",
                "mode": "create",
                "ksm_application_name": "GW App",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg-1",
                "title": "Config 1",
                "environment": "local",
                "gateway_uid_ref": "gw-1",
            }
        ],
        "resources": [
            {
                "uid_ref": "rbi-1",
                "type": "pamRemoteBrowser",
                "title": "RBI 1",
                "pam_configuration_uid_ref": "cfg-1",
                "url": "https://portal.example.com",
                "pam_settings": {
                    "connection": {
                        "protocol": "http",
                        "allow_supply_user": True,
                        "clipboard_buffer_size": "50mb",
                    }
                },
            }
        ],
    }
    assert validate_manifest(manifest_doc) == "pam-environment.v1"


def test_build_pam_rbi_edit_argv_includes_allow_supply_user_and_clipboard_buffer_size() -> None:
    argv = _build_pam_rbi_edit_argv(
        "RBIUID1234567890123456",
        {
            "type": "pamRemoteBrowser",
            "pam_settings": {
                "connection": {
                    "protocol": "http",
                    "allow_supply_user": True,
                    "clipboard_buffer_size": "10mb",
                }
            },
        },
        {},
    )
    assert argv is not None
    assert "--allow-supply-user" in argv
    idx_asu = argv.index("--allow-supply-user")
    assert argv[idx_asu + 1] == "on"
    assert "--clipboard-buffer-size" in argv
    idx_cbs = argv.index("--clipboard-buffer-size")
    assert argv[idx_cbs + 1] == "10mb"

    argv_off = _build_pam_rbi_edit_argv(
        "RBIUID1234567890123456",
        {
            "type": "pamRemoteBrowser",
            "pam_settings": {
                "connection": {
                    "protocol": "http",
                    "allow_supply_user": False,
                }
            },
        },
        {},
    )
    assert argv_off is not None
    idx_off = argv_off.index("--allow-supply-user")
    assert argv_off[idx_off + 1] == "off"


def test_build_pam_rbi_edit_argv_includes_url_when_present() -> None:
    argv = _build_pam_rbi_edit_argv(
        "RBIUID1234567890123456",
        {
            "type": "pamRemoteBrowser",
            "url": "https://app.example.com/login",
            "pam_settings": {"connection": {"protocol": "http"}},
        },
        {},
    )
    assert argv is not None
    assert "--url" in argv
    assert argv[argv.index("--url") + 1] == "https://app.example.com/login"


def test_pam_remote_browser_settings_equivalent_for_18_1_9_fields() -> None:
    desired = {
        "connection": {
            "protocol": "https",
            "allow_supply_user": True,
            "clipboard_buffer_size": "default",
        }
    }
    live_omitted_default = {
        "connection": {
            "protocol": "https",
            "allow_supply_user": True,
        }
    }
    assert _pam_remote_browser_settings_equivalent(desired, live_omitted_default) is True

    live_different_buffer = {
        "connection": {
            "protocol": "https",
            "allow_supply_user": True,
            "clipboard_buffer_size": "10mb",
        }
    }
    assert (
        _pam_remote_browser_settings_equivalent(
            {
                "connection": {
                    "protocol": "https",
                    "allow_supply_user": True,
                    "clipboard_buffer_size": "1mb",
                }
            },
            live_different_buffer,
        )
        is False
    )

    live_different_supply = {
        "connection": {
            "protocol": "https",
            "allow_supply_user": False,
        }
    }
    assert _pam_remote_browser_settings_equivalent(desired, live_different_supply) is False


# ── F5 (KC-1524): RDP drive_redirection_path ─────────────────────────────────


def test_rdp_drive_redirection_path_models_and_schema() -> None:
    for mode in ("none", "user", "resource"):
        cb = ConnectionBase(protocol="rdp", drive_redirection_path=mode)  # type: ignore[arg-type]
        assert cb.drive_redirection_path == mode
        rdp_opts = RdpConnectionOptions(drive_redirection_path=mode)  # type: ignore[arg-type]
        assert rdp_opts.drive_redirection_path == mode

    with pytest.raises(ValidationError):
        ConnectionBase(protocol="rdp", drive_redirection_path="invalid")  # type: ignore[arg-type]

    with pytest.raises(ValidationError):
        RdpConnectionOptions(drive_redirection_path="invalid")  # type: ignore[arg-type]

    manifest_doc = {
        "schema": "pam-environment.v1",
        "version": "1",
        "name": "rdp-test",
        "gateways": [
            {
                "uid_ref": "gw-1",
                "name": "GW 1",
                "mode": "create",
                "ksm_application_name": "GW App",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg-1",
                "title": "Config 1",
                "environment": "local",
                "gateway_uid_ref": "gw-1",
            }
        ],
        "resources": [
            {
                "uid_ref": "win-1",
                "type": "pamMachine",
                "title": "Windows Host",
                "pam_configuration_uid_ref": "cfg-1",
                "host": "10.0.0.10",
                "pam_settings": {
                    "connection": {
                        "protocol": "rdp",
                        "port": 3389,
                        "drive_redirection_path": "user",
                    }
                },
            }
        ],
    }
    assert validate_manifest(manifest_doc) == "pam-environment.v1"


# ── F6 (KC-1491): pam project extend --resources-folder / --users-folder ─────


def test_parse_pam_project_args_parses_extend_folders() -> None:
    parsed = _parse_pam_project_args(
        [
            "--config",
            "MyConfig",
            "--file",
            "/tmp/bundle.json",
            "--resources-folder",
            "RES_UID_123",
            "--users-folder=USR_UID_456",
            "--dry-run",
        ]
    )
    assert parsed == {
        "config": "MyConfig",
        "file": "/tmp/bundle.json",
        "resources_folder": "RES_UID_123",
        "users_folder": "USR_UID_456",
        "dry_run": True,
    }


def test_run_pam_project_in_process_forwards_extend_folders(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = types.SimpleNamespace(
        session_token="tok",
        user="owner@example.test",
        account_uid_bytes=b"owner",
        server_owner_uids={"RES_FOLDER_1": "b3duZXI", "USR_FOLDER_2": "b3duZXI"},
        folder_cache={
            "RES_FOLDER_1": types.SimpleNamespace(
                uid="RES_FOLDER_1", name="Res", parent_uid="", type="shared_folder"
            ),
            "USR_FOLDER_2": types.SimpleNamespace(
                uid="USR_FOLDER_2", name="Usr", parent_uid="", type="shared_folder"
            ),
        },
        shared_folder_cache={
            "RES_FOLDER_1": {
                "shared_folder_uid": "RES_FOLDER_1",
                "owner_account_uid": "b3duZXI",
                "owner_username": "owner@example.test",
                "users": [],
                "teams": [],
            },
            "USR_FOLDER_2": {
                "shared_folder_uid": "USR_FOLDER_2",
                "owner_account_uid": "b3duZXI",
                "owner_username": "owner@example.test",
                "users": [],
                "teams": [],
            },
        },
        record_cache={"Cfg1": {"record_uid": "Cfg1", "version": 6}},
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    calls: list[dict[str, Any]] = []

    class FakePAMProjectExtendCommand:
        def execute(self, params_arg: Any, **kwargs: Any) -> None:
            calls.append({"params": params_arg, **kwargs})

    class FakeTypedRecord:
        version = 6
        record_uid = "Cfg1"

    import keepercommander.api as api_mod
    import keepercommander.commands.pam_import.extend as extend_mod
    import keepercommander.commands.pam_import.record_loader as record_loader_mod
    import keepercommander.vault as vault_mod

    monkeypatch.setattr(api_mod, "sync_down", lambda _p: None)
    monkeypatch.setattr(vault_mod, "TypedRecord", FakeTypedRecord)
    monkeypatch.setattr(record_loader_mod, "load_pam_record", lambda _p, _u: FakeTypedRecord())
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_mixins._transport_exec._pam_shared_folder_owner_uids",
        lambda active, _api=None: dict(active.server_owner_uids),
    )
    monkeypatch.setattr(extend_mod, "PAMProjectExtendCommand", FakePAMProjectExtendCommand)

    provider._run_pam_project_in_process(
        [
            "pam",
            "project",
            "extend",
            "--config",
            "Cfg1",
            "--file",
            "/tmp/p.json",
            "--resources-folder",
            "RES_FOLDER_1",
            "--users-folder",
            "USR_FOLDER_2",
        ]
    )
    assert calls == [
        {
            "params": params,
            "config": "Cfg1",
            "file_name": "/tmp/p.json",
            "dry_run": False,
            "resources_folder": "RES_FOLDER_1",
            "users_folder": "USR_FOLDER_2",
        }
    ]


def test_library_provider_apply_pam_project_forwards_extend_folders(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lib_provider = _CommanderSdkAdapter(config_file=None, timeout=10)
    params = types.SimpleNamespace(session_token="tok")
    monkeypatch.setattr(lib_provider, "_params_or_login", lambda: params)

    calls: list[dict[str, Any]] = []

    class FakeExtendCmd:
        def execute(self, params_arg: Any, **kwargs: Any) -> dict[str, Any]:
            calls.append({"params": params_arg, **kwargs})
            return {"status": "ok"}

    import keeper_manifest.providers.commander_library_provider as lib_mod

    monkeypatch.setattr(lib_mod, "pam_project_extend_command_class", lambda: FakeExtendCmd)
    monkeypatch.setattr(lib_mod, "_first_pam_config_name", lambda payload: "CfgLib")
    monkeypatch.setattr(
        lib_mod,
        "to_pam_import_json",
        lambda src: {"pam_configurations": [{"title": "CfgLib"}]},
    )

    plan = Plan(manifest_name="proj-lib", changes=[], order=[])
    res = lib_provider._apply_pam_project(
        plan,
        {},
        dry_run=True,
        has_existing=True,
        resources_folder="RES_LIB_1",
        users_folder="USR_LIB_2",
    )
    assert res == {"status": "ok"}
    assert len(calls) == 1
    assert calls[0]["config"] == "CfgLib"
    assert calls[0]["dry_run"] is True
    assert calls[0]["resources_folder"] == "RES_LIB_1"
    assert calls[0]["users_folder"] == "USR_LIB_2"


def test_pam_core_apply_bundle_extend_appends_resources_and_users_folders(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_mixins import pam_core as pam_core_mixin

    monkeypatch.setattr(pam_core_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(pam_core_mixin, "_detect_unsupported_capabilities", lambda *_a, **_kw: [])
    monkeypatch.setattr(commander_version, "supports_pam_project_extend_folders", lambda: True)

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._folder_uid = "folder-uid"
    provider.last_resolved_folder_uid = None
    provider.last_resolved_users_folder_uid = None
    provider._manifest_source = {
        "version": "1",
        "name": "pam-extend-folders",
        "shared_folders": {
            "resources": {"keeper_uid": "SF_RES_UID"},
            "users": {"keeper_uid": "SF_USR_UID"},
        },
        "gateways": [
            {
                "uid_ref": "gw.existing",
                "name": "Existing Gateway",
                "mode": "reference",
                "keeper_uid": "existing-gw-uid",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.1",
                "title": "Config One",
                "environment": "local",
                "gateway_uid_ref": "gw.existing",
            }
        ],
    }

    calls: list[list[str]] = []
    monkeypatch.setattr(
        provider,
        "_pam_gateway_rows",
        lambda: [
            {
                "gateway_uid": "existing-gw-uid",
                "gateway_name": "Existing Gateway",
                "app_uid": "app-uid",
                "app_title": "Gateway App",
            }
        ],
    )
    monkeypatch.setattr(provider, "_pam_config_rows", lambda: [])
    monkeypatch.setattr(provider, "_run_cmd", lambda args: calls.append(list(args)) or "")

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="cfg.1",
        resource_type="pam_configuration",
        title="Config One",
        after={"uid_ref": "cfg.1", "title": "Config One"},
    )
    plan = Plan("pam-extend-folders", [change], ["cfg.1"])
    provider.apply_plan(plan, dry_run=True)

    extend_calls = [c for c in calls if c[:3] == ["pam", "project", "extend"]]
    assert len(extend_calls) == 1
    assert "--resources-folder" in extend_calls[0]
    assert extend_calls[0][extend_calls[0].index("--resources-folder") + 1] == "SF_RES_UID"
    assert "--users-folder" in extend_calls[0]
    assert extend_calls[0][extend_calls[0].index("--users-folder") + 1] == "SF_USR_UID"


# ── F7: USS --object-storage-bucket ──────────────────────────────────────────


def test_uss_object_storage_bucket_schema_model_diff_and_kwargs() -> None:
    net_uid = "NET123_AAAAAAAAAAAAAAA"
    manifest = load_secrets_sync_manifest(
        {
            "schema": "keeper-secrets-sync.v1",
            "name": "uss-demo",
            "configs": [
                {
                    "uid_ref": "aws-sync",
                    "network_uid": net_uid,
                    "enabled": True,
                    "dry_run": False,
                    "vault_name": "prod-vault",
                    "object_storage_bucket": "s3://keeper-uss-bucket",
                }
            ],
        }
    )
    assert manifest.name == "uss-demo"
    assert manifest.sync_configs[0].object_storage_bucket == "s3://keeper-uss-bucket"

    # Matching live -> NOOP
    live_match = {
        net_uid: {
            "record_uid": net_uid,
            "enabled": True,
            "dry_run_enabled": False,
            "vault_name": "prod-vault",
            "object_storage_bucket": "s3://keeper-uss-bucket",
        }
    }
    changes_noop = compute_secrets_sync_diff(manifest, live_match)
    assert [c.kind for c in changes_noop] == [ChangeKind.NOOP]

    # Drifted live -> UPDATE
    live_drift = {
        net_uid: {
            "record_uid": net_uid,
            "enabled": True,
            "dry_run_enabled": False,
            "vault_name": "prod-vault",
            "object_storage_bucket": "s3://old-bucket",
        }
    }
    changes_update = compute_secrets_sync_diff(manifest, live_drift)
    assert [c.kind for c in changes_update] == [ChangeKind.UPDATE]
    assert changes_update[0].before["object_storage_bucket"] == "s3://old-bucket"
    assert changes_update[0].after["object_storage_bucket"] == "s3://keeper-uss-bucket"

    # Kwargs builder
    add_kw = _uss_add_kwargs(changes_update[0])
    edit_kw = _uss_edit_kwargs(changes_update[0])
    assert add_kw["object_storage_bucket"] == "s3://keeper-uss-bucket"
    assert edit_kw["object_storage_bucket"] == "s3://keeper-uss-bucket"


# ── F8 (KC-1489): pam action saas config --format json ───────────────────────


def test_saas_list_kwargs_and_discover_stdout_json_capture(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(commander_version, "supports_saas_config_format_json", lambda: True)
    assert _saas_list_kwargs("GW-1") == {
        "gateway": "GW-1",
        "do_list": True,
        "format": "json",
    }

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="rot.okta",
        resource_type="saas_rotation_config",
        title="Okta",
        after={"gateway": "GW-1", "provider": "okta", "format": "json"},
    )
    assert _saas_config_kwargs(change)["format"] == "json"

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    params = object()
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())

    calls: list[tuple[object, dict[str, Any]]] = []

    class FakeSaasConfigStdoutCommand:
        def execute(self, params_arg: object, **kwargs: Any) -> None:
            calls.append((params_arg, kwargs))
            # Upstream PAMActionSaasConfigCommand._list_to_json prints JSON to stdout and returns None
            print(
                json.dumps(
                    [
                        {
                            "config_uid": "CFG_STDOUT_1",
                            "name": "Okta",
                            "type": "catalog",
                            "installed": True,
                        }
                    ]
                )
            )
            return None

    import keepercommander.commands.pam_saas.config as saas_cfg_mod

    monkeypatch.setattr(saas_cfg_mod, "PAMActionSaasConfigCommand", FakeSaasConfigStdoutCommand)

    live = provider.discover_saas_rotation(
        {"rotations": [{"uid_ref": "okta", "gateway_uid": "GW-STDOUT-1"}]}
    )
    assert calls == [(params, {"gateway": "GW-STDOUT-1", "do_list": True, "format": "json"})]
    assert "CFG_STDOUT_1" in live
    assert live["CFG_STDOUT_1"]["name"] == "Okta"


# ── F9 (KC-1442): nsf-convert ────────────────────────────────────────────────


def test_vault_and_keeper_drive_nsf_convert(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    recorded_cmds: list[list[str]] = []

    def fake_run_cmd(args: list[str]) -> str:
        recorded_cmds.append(list(args))
        return "converted"

    monkeypatch.setattr(provider, "_run_cmd", fake_run_cmd)
    monkeypatch.setattr(
        provider,
        "_get_keeper_params",
        lambda: (_ for _ in ()).throw(CapabilityError(reason="offline")),
    )
    monkeypatch.setattr(commander_version, "supports_nsf_convert", lambda: True)

    rec1 = "ClassicRecordUid000001"
    rec2 = "ClassicRecordUid000002"
    rec3 = "ClassicRecordUid000003"
    fld_nsf = "NsfFolderUid0000000001"
    out = provider._convert_records_to_v3([rec1, rec2], folder_uid=fld_nsf)
    assert out == "converted"
    assert recorded_cmds[-1] == [
        "nsf-convert",
        "--force",
        "--folder",
        fld_nsf,
        "--",
        rec1,
        rec2,
    ]

    out2 = provider._nsf_convert([rec3])
    assert out2 == "converted"
    assert recorded_cmds[-1] == ["nsf-convert", "--force", "--", rec3]

    # KeeperDriveHandler in-process execution
    in_proc_calls: list[dict[str, Any]] = []

    class FakeNestedShareConvertCommand:
        def execute(self, params_arg: Any, **kwargs: Any) -> dict[str, Any]:
            in_proc_calls.append({"params": params_arg, **kwargs})
            return {"converted": kwargs.get("records")}

    import keepercommander.commands.nested_share_folder as conv_mod

    monkeypatch.setattr(conv_mod, "NestedShareConvertCommand", FakeNestedShareConvertCommand)
    rec_kd = "DriveRecordUid00000001"
    fld_kd = "DriveFolderUid00000001"
    kd_params = types.SimpleNamespace(
        record_owner_cache={rec_kd: types.SimpleNamespace(owner=True)}
    )
    kd_handler = KeeperDriveHandler(get_keeper_params=lambda: kd_params)
    kd_res = kd_handler.nsf_convert([rec_kd], folder_uid=fld_kd)
    assert kd_res == {"converted": [rec_kd]}
    assert in_proc_calls == [
        {
            "params": kd_params,
            "records": [rec_kd],
            "force": True,
            "folder_uid": fld_kd,
        }
    ]

    # Empty record_uids raises CapabilityError
    with pytest.raises(CapabilityError, match="at least one record UID"):
        provider._convert_records_to_v3([])

    # Unsupported Commander raises CapabilityError
    monkeypatch.setattr(commander_version, "supports_nsf_convert", lambda: False)
    with pytest.raises(CapabilityError, match="requires keepercommander 18.1.7"):
        provider._convert_records_to_v3([rec1])
    with pytest.raises(CapabilityError, match="requires keepercommander 18.1.7"):
        kd_handler.convert_records_to_v3([rec1])


@pytest.mark.parametrize(
    "module_name",
    [
        "keepercommander.commands.nested_share_folder",
        "keepercommander.commands.nested_share_folder.conversion.conversion_commands",
        "keepercommander.commands.nested_share_folder.conversion_commands",
    ],
)
def test_keeper_drive_nsf_convert_supports_commander_module_layouts(
    monkeypatch: pytest.MonkeyPatch, module_name: str
) -> None:
    import importlib

    real_import_module = importlib.import_module
    calls: list[dict[str, Any]] = []

    class NestedShareConvertCommand:
        def execute(self, params: Any, **kwargs: Any) -> str:
            calls.append({"params": params, **kwargs})
            return "converted"

    def fake_import_module(name, package=None):
        if name.startswith("keepercommander.commands.nested_share_folder"):
            if name == module_name:
                return types.SimpleNamespace(NestedShareConvertCommand=NestedShareConvertCommand)
            raise ImportError(name)
        return real_import_module(name, package)

    monkeypatch.setattr(commander_version, "supports_nsf_convert", lambda: True)
    monkeypatch.setattr(importlib, "import_module", fake_import_module)
    rec_kd = "DriveRecordUid00000001"
    fld_kd = "DriveFolderUid00000001"
    kd_params = types.SimpleNamespace(
        record_owner_cache={rec_kd: types.SimpleNamespace(owner=True)}
    )
    handler = KeeperDriveHandler(get_keeper_params=lambda: kd_params)
    assert handler.nsf_convert([rec_kd], folder_uid=fld_kd) == "converted"
    assert calls == [
        {"params": kd_params, "records": [rec_kd], "force": True, "folder_uid": fld_kd}
    ]
